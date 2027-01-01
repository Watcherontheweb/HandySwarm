package egresswizard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testAdmin is a synthetic admin name. No real names are used anywhere.
const testAdmin = "admin-1"

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func signAdmin(t *testing.T, priv ed25519.PrivateKey, admin, reason string) SignedAdmin {
	t.Helper()
	return SignedAdmin{Admin: admin, Sig: ed25519.Sign(priv, skipPreimage(admin, reason))}
}

func signUndo(t *testing.T, priv ed25519.PrivateKey, admin string) SignedAdmin {
	t.Helper()
	return SignedAdmin{Admin: admin, Sig: ed25519.Sign(priv, undoPreimage(admin))}
}

type memJournal struct {
	entries []string
}

func (j *memJournal) Record(kind, signer, reason string) error {
	j.entries = append(j.entries, kind+"|"+signer+"|"+reason)
	return nil
}

func adminKeyFor(pub ed25519.PublicKey) AdminKey {
	return func(admin string) (ed25519.PublicKey, bool) {
		if admin == testAdmin {
			return pub, true
		}
		return nil, false
	}
}

func mustRead(t *testing.T, fs embed.FS, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(name)
	if err != nil {
		t.Fatalf("read embedded: %v", err)
	}
	return b
}

// docsPath resolves the repo-relative docs file. It walks up from this test
// file's own directory and from the working directory, so the equality check
// never depends on how the test was started.
func docsPath(t *testing.T) string {
	t.Helper()
	var roots []string
	if _, thisFile, _, ok := runtime.Caller(0); ok {
		roots = append(roots, filepath.Dir(thisFile))
	}
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	for _, root := range roots {
		dir := root
		for i := 0; i < 8; i++ {
			p := filepath.Join(dir, "docs", "egress-hardening.md")
			if _, err := os.Stat(p); err == nil {
				return p
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	t.Fatal("docs/egress-hardening.md was not found from the test file or the working directory")
	return ""
}

func TestG3EgressWizard_WhyAndAllOSPresent(t *testing.T) {
	raw, err := os.ReadFile(docsPath(t))
	if err != nil {
		t.Fatalf("read docs file: %v", err)
	}
	if string(raw) != string(mustRead(t, instructionsFS, instructionsName)) {
		t.Fatal("embedded instructions.md is not equal to docs/egress-hardening.md")
	}
	step := Step("linux")
	if step.Why == "" {
		t.Fatal("why text is empty")
	}
	for _, want := range []string{"Linux", "Windows", "macOS"} {
		if !strings.Contains(step.Instructions, want) && !strings.Contains(string(raw), want) {
			t.Fatalf("OS section %q missing", want)
		}
	}
	for _, ph := range []string{"<model-user>", "<model-cgroup>", "<proxy-port>", "<program-path>"} {
		if !strings.Contains(string(raw), ph) {
			t.Fatalf("placeholder %q missing", ph)
		}
	}
}

func TestG3EgressWizard_StepUnknownOSReturnsAll(t *testing.T) {
	step := Step("plan9")
	if !step.AllOS {
		t.Fatal("unknown OS should return all three")
	}
	for _, want := range []string{"Linux", "Windows", "macOS"} {
		if !strings.Contains(step.Instructions, want) {
			t.Fatalf("all-OS instructions missing %q", want)
		}
	}
}

func TestG3EgressWizard_CheckPassesOnlyWhenDirectBlockedAndProxyWorks(t *testing.T) {
	ctx := context.Background()
	ok := func(context.Context) error { return nil }
	fail := func(context.Context) error { return errors.New("blocked") }

	res := Check(ctx, fail, ok)
	if res.State != InPlace || !res.DirectBlocked || !res.ProxyReachable {
		t.Fatalf("expected InPlace, got %+v", res)
	}
}

func TestG3EgressWizard_DirectNotBlockedIsNotInPlace(t *testing.T) {
	ctx := context.Background()
	ok := func(context.Context) error { return nil }
	res := Check(ctx, ok, ok)
	if res.State != NotInPlace || res.DirectBlocked {
		t.Fatalf("expected NotInPlace, got %+v", res)
	}
}

func TestG3EgressWizard_ProxyFailingIsNotInPlace(t *testing.T) {
	ctx := context.Background()
	fail := func(context.Context) error { return errors.New("blocked") }
	res := Check(ctx, fail, fail)
	if res.State != NotInPlace || !res.DirectBlocked || res.ProxyReachable {
		t.Fatalf("expected NotInPlace, got %+v", res)
	}
}

func TestG3EgressWizard_WarningPersistentWhileNotInPlace(t *testing.T) {
	pub, _ := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	first := w.Warning()
	if first == "" {
		t.Fatal("expected a warning while NotInPlace")
	}
	if !strings.Contains(first, "not in place") {
		t.Fatalf("expected a not-in-place warning, got %q", first)
	}
	// Repeated reads and state queries do not change the state or the warning.
	for i := 0; i < 5; i++ {
		if w.Warning() != first {
			t.Fatal("warning changed without a state change")
		}
		if w.State() != NotInPlace {
			t.Fatal("state changed without a state change")
		}
	}
}

func TestG3EgressWizard_SkipByNonAdminRefused(t *testing.T) {
	pub, priv := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	signed := signAdmin(t, priv, "not-an-admin", "reason")
	if err := w.Skip(signed, "reason"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("expected ErrNotAdmin, got %v", err)
	}
}

func TestG3EgressWizard_SkipUnsignedRefused(t *testing.T) {
	pub, _ := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	if err := w.Skip(SignedAdmin{Admin: testAdmin}, "reason"); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("expected ErrUnsigned, got %v", err)
	}
}

func TestG3EgressWizard_SkipEmptyReasonRefused(t *testing.T) {
	pub, priv := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	signed := signAdmin(t, priv, testAdmin, "")
	if err := w.Skip(signed, ""); !errors.Is(err, ErrEmptyReason) {
		t.Fatalf("expected ErrEmptyReason, got %v", err)
	}
}

func TestG3EgressWizard_SkipBadSignatureRefused(t *testing.T) {
	pub, _ := newTestKey(t)
	_, other := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	signed := SignedAdmin{Admin: testAdmin, Sig: ed25519.Sign(other, skipPreimage(testAdmin, "reason"))}
	if err := w.Skip(signed, "reason"); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}
}

func TestG3EgressWizard_AdminSkipJournaled(t *testing.T) {
	pub, priv := newTestKey(t)
	j := &memJournal{}
	w := New(adminKeyFor(pub), j)
	signed := signAdmin(t, priv, testAdmin, "admin chose to skip")
	if err := w.Skip(signed, "admin chose to skip"); err != nil {
		t.Fatalf("skip: %v", err)
	}
	if w.State() != SkippedByAdmin {
		t.Fatalf("expected SkippedByAdmin, got %v", w.State())
	}
	if len(j.entries) != 1 || !strings.Contains(j.entries[0], KindSkip) || !strings.Contains(j.entries[0], testAdmin) || !strings.Contains(j.entries[0], "admin chose to skip") {
		t.Fatalf("journal entry wrong: %v", j.entries)
	}
	if !strings.Contains(w.Warning(), "skipped by admin") {
		t.Fatalf("expected a skipped-by-admin warning, got %q", w.Warning())
	}
}

func TestG3EgressWizard_UndoSkip(t *testing.T) {
	pub, priv := newTestKey(t)
	j := &memJournal{}
	w := New(adminKeyFor(pub), j)
	if err := w.Skip(signAdmin(t, priv, testAdmin, "reason"), "reason"); err != nil {
		t.Fatalf("skip: %v", err)
	}
	if err := w.UndoSkip(signUndo(t, priv, testAdmin)); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if w.State() != NotInPlace {
		t.Fatalf("expected NotInPlace after undo, got %v", w.State())
	}
	found := false
	for _, e := range j.entries {
		if strings.Contains(e, KindUndo) {
			found = true
		}
	}
	if !found {
		t.Fatal("undo was not journaled")
	}
}

func TestG3EgressWizard_UndoUnsignedRefused(t *testing.T) {
	pub, _ := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	if err := w.UndoSkip(SignedAdmin{Admin: testAdmin}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("expected ErrUnsigned, got %v", err)
	}
}

func TestG3EgressWizard_TimeDoesNotChangeState(t *testing.T) {
	pub, _ := newTestKey(t)
	w := New(adminKeyFor(pub), &memJournal{})
	// There is no clock in this package. Repeated reads must not move the
	// state, and Confirm with a failed result must leave it NotInPlace.
	w.Confirm(Result{State: NotInPlace})
	if w.State() != NotInPlace {
		t.Fatalf("expected NotInPlace, got %v", w.State())
	}
	w.Confirm(Result{State: InPlace})
	if w.State() != InPlace {
		t.Fatalf("expected InPlace after a confirmed check, got %v", w.State())
	}
}

func TestG3EgressWizard_NoExecOfSudoOrFirewallTools(t *testing.T) {
	dir := "."
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)
		for _, bad := range []string{"os/exec", "exec.Command", "sudo", "nft ", "iptables", "pfctl", "netsh"} {
			if strings.Contains(src, bad) {
				t.Fatalf("non-test source %s contains forbidden token %q", name, bad)
			}
		}
	}
}
