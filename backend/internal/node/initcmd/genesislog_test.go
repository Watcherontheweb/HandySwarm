package initcmd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/initflow"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
)

// ---- a machine with the real Genesis adapter and fakes for the rest

type fx11Embedded struct{ dir string }

func (e fx11Embedded) Identity() ([]byte, bool) {
	b, err := os.ReadFile(filepath.Join(e.dir, "embedded-node.id"))
	return b, err == nil
}
func (e fx11Embedded) Up(prompt func() (string, error)) ([]byte, error) {
	if _, err := prompt(); err != nil {
		return nil, err
	}
	id := []byte("node-fx11")
	return id, os.WriteFile(filepath.Join(e.dir, "embedded-node.id"), id, 0o600)
}

type fx11Passkey struct{ n *int }

func (p fx11Passkey) Register() ([]byte, error) {
	*p.n++
	return bytes.Repeat([]byte{byte(*p.n)}, 77), nil
}

type fx11Display struct{}

func (fx11Display) Show([]string) error            { return nil }
func (fx11Display) ReadBack([]string, []int) error { return nil }

type fx11Confirm struct{}

func (fx11Confirm) SheetStored(string) bool { return true }

// fx11Verifier accepts an owner assertion that is the fixed test marker over the hash; the sheet signature is
// checked for real by genesis.Verify.
type fx11Verifier struct{}

func (fx11Verifier) VerifyEntrySignature(_ entry.Entry, hash string, s entry.Signature) error {
	if string(s.Sig) != "assert:"+hash {
		return errors.New("bad assertion")
	}
	return nil
}

func fx11Assert(hash string) (entry.Signature, error) {
	return entry.Signature{Alg: "webauthn", Sig: []byte("assert:" + hash)}, nil
}

type detReader struct{ b byte }

func (r *detReader) Read(p []byte) (int, error) {
	for i := range p {
		r.b++
		p[i] = r.b
	}
	return len(p), nil
}

func newStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fx11Run(t *testing.T, dir string, g initflow.Genesis, tag byte, crashAt initflow.Point) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	n := 0
	env := Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Adapters: Adapters{Embedded: fx11Embedded{dir}, Passkey: fx11Passkey{&n}, Genesis: g, Confirm: fx11Confirm{}},
		Display:  fx11Display{}, PromptAuthKey: func() (string, error) { return "synthetic", nil },
		Random: &detReader{tag}, HouseholdRandom: &detReader{tag + 50}, Positions: &detReader{tag + 100}}
	if crashAt != "" {
		env.Fault = func(p initflow.Point) error {
			if p == crashAt {
				return errors.New("simulated crash")
			}
			return nil
		}
	}
	return Run([]string{"-state", dir}, env), out.String(), errOut.String()
}

func logGenesis(dir string) *LogGenesis {
	return &LogGenesis{StateDir: dir, OwnerID: "owner-1", Assert: fx11Assert, Verifier: fx11Verifier{}, Clock: func() int64 { return 1_700_000_000_000 }}
}

func genesisEntries(t *testing.T, dir string) []entry.Entry {
	t.Helper()
	l, err := authlog.OpenWithClock(dir, func() int64 { return 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	all, err := l.All()
	if err != nil {
		t.Fatal(err)
	}
	var out []entry.Entry
	for _, e := range all {
		if e.Kind == genesis.Kind {
			out = append(out, e)
		}
	}
	return out
}

func marker(dir, name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "init", name))
	return string(b), err == nil
}

func TestG2FX11_LogGenesisCommitsAVerifiedGenesis(t *testing.T) {
	dir := newStateDir(t)
	if code, out, errOut := fx11Run(t, dir, logGenesis(dir), 1, ""); code != 0 || !strings.Contains(out, "init complete") {
		t.Fatalf("exit %d %q %q", code, out, errOut)
	}
	gs := genesisEntries(t, dir)
	if len(gs) != 1 {
		t.Fatalf("%d genesis entries", len(gs))
	}
	if err := genesis.Verify(gs[0], fx11Verifier{}); err != nil {
		t.Fatalf("the logged genesis does not verify: %v", err)
	}
	h, _ := entry.Hash(gs[0])
	if m, _ := marker(dir, "genesis.committed"); m != h {
		t.Fatalf("committed marker %q, log hash %q", m, h)
	}
	st, _ := keystore.Open(dir)
	priv, err := st.LoadNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gs[0].Body), hex.EncodeToString(priv.Public().(ed25519.PublicKey))) {
		t.Fatal("the genesis does not name this node")
	}
}

func TestG2FX11_CommitUncertainWithTheGenesisInTheLogIsAlreadyInitialised(t *testing.T) {
	dir := newStateDir(t)
	if code, _, _ := fx11Run(t, dir, logGenesis(dir), 1, initflow.PointAfterCommit); code != 1 {
		t.Fatalf("crash exit %d", code)
	}
	logged := genesisEntries(t, dir)
	if len(logged) != 1 {
		t.Fatalf("%d genesis entries after the crash", len(logged))
	}
	h, _ := entry.Hash(logged[0])
	code, out, errOut := fx11Run(t, dir, logGenesis(dir), 9, "")
	if code != 0 || !strings.Contains(out, "already initialised") {
		t.Fatalf("re-run: exit %d %q %q", code, out, errOut)
	}
	if m, ok := marker(dir, "genesis.committed"); !ok || m != h {
		t.Fatalf("committed marker %q %v, want the logged hash", m, ok)
	}
	if len(genesisEntries(t, dir)) != 1 {
		t.Fatal("a second genesis was made")
	}
}

func TestG2FX11_CommitUncertainWithoutTheGenesisStartsAgain(t *testing.T) {
	dir := newStateDir(t)
	if code, _, _ := fx11Run(t, dir, logGenesis(dir), 1, initflow.PointAfterMarker6); code != 1 {
		t.Fatalf("crash exit %d", code)
	}
	if len(genesisEntries(t, dir)) != 0 {
		t.Fatal("a genesis is in the log before Commit")
	}
	code, out, errOut := fx11Run(t, dir, logGenesis(dir), 9, "")
	if code != 0 || !strings.Contains(out, initflow.VoidNotice) || !strings.Contains(out, "init complete") {
		t.Fatalf("re-run: exit %d %q %q", code, out, errOut)
	}
	gs := genesisEntries(t, dir)
	if len(gs) != 1 {
		t.Fatalf("%d genesis entries", len(gs))
	}
	h, _ := entry.Hash(gs[0])
	if m, _ := marker(dir, "genesis.committed"); m != h {
		t.Fatal("the committed marker is not the new genesis")
	}
}

// A Genesis adapter that cannot look in the log (the default and devnode adapters) keeps the old refusal.
func TestG2FX11_CommitUncertainWithoutALogLookupStaysRefused(t *testing.T) {
	dir := newStateDir(t)
	g := &fakeGenesisFX11{}
	if code, _, _ := fx11Run(t, dir, g, 1, initflow.PointAfterMarker6); code != 1 {
		t.Fatalf("crash exit %d", code)
	}
	code, _, errOut := fx11Run(t, dir, g, 9, "")
	if code != 2 || !strings.Contains(errOut, "began the genesis commit") {
		t.Fatalf("exit %d %q", code, errOut)
	}
}

func TestG2FX11_MalformedCommittingMarkerIsRefused(t *testing.T) {
	dir := newStateDir(t)
	if code, _, _ := fx11Run(t, dir, logGenesis(dir), 1, initflow.PointAfterMarker6); code != 1 {
		t.Fatalf("crash exit %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "init", "genesis.committing"), []byte("not a hash"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := fx11Run(t, dir, logGenesis(dir), 9, "")
	if code == 0 {
		t.Fatal("a malformed marker was resolved")
	}
	if m, ok := marker(dir, "genesis.committing"); !ok || m != "not a hash" {
		t.Fatal("the marker was changed")
	}
	if _, ok := marker(dir, "genesis.committed"); ok {
		t.Fatal("a committed marker was written")
	}
}

func TestG2FX11_LogGenesisRefusals(t *testing.T) {
	dir := newStateDir(t)
	g := logGenesis(dir)
	if err := g.SignPasskey([]byte{1}); err == nil {
		t.Fatal("signed before Build")
	}
	if err := g.Commit(); err == nil {
		t.Fatal("committed before Build")
	}
	bad := logGenesis(dir)
	bad.Assert = func(string) (entry.Signature, error) { return entry.Signature{}, errors.New("no passkey") }
	if code, _, _ := fx11Run(t, dir, bad, 1, ""); code == 0 {
		t.Fatal("a failed assertion committed")
	}
	if len(genesisEntries(t, dir)) != 0 {
		t.Fatal("a genesis was logged without the owner signature")
	}
	dir2 := newStateDir(t)
	wrong := logGenesis(dir2)
	wrong.Assert = func(h string) (entry.Signature, error) {
		return entry.Signature{Alg: "webauthn", Sig: []byte("assert:other")}, nil
	}
	if code, _, _ := fx11Run(t, dir2, wrong, 1, ""); code == 0 {
		t.Fatal("a genesis whose assertion does not verify was committed")
	}
	if len(genesisEntries(t, dir2)) != 0 {
		t.Fatal("an unverified genesis was logged")
	}
	for _, g := range []*LogGenesis{{OwnerID: "owner-1", Assert: fx11Assert, Verifier: fx11Verifier{}, Clock: func() int64 { return 1 }},
		{StateDir: dir, Assert: fx11Assert, Verifier: fx11Verifier{}, Clock: func() int64 { return 1 }},
		{StateDir: dir, OwnerID: "owner-1", Verifier: fx11Verifier{}, Clock: func() int64 { return 1 }},
		{StateDir: dir, OwnerID: "owner-1", Assert: fx11Assert, Clock: func() int64 { return 1 }},
		{StateDir: dir, OwnerID: "owner-1", Assert: fx11Assert, Verifier: fx11Verifier{}}} {
		if _, err := g.Build(bytes.Repeat([]byte{1}, 77), nil, "0123456789abcdef0123456789abcdef"); err == nil {
			t.Fatalf("an incomplete adapter built a genesis: %+v", g)
		}
	}
}

// fakeGenesisFX11 commits nothing anywhere and has no log lookup.
type fakeGenesisFX11 struct{}

func (*fakeGenesisFX11) Build([]byte, *sheet.Seed, string) ([]byte, error) {
	return bytes.Repeat([]byte{7}, 32), nil
}
func (*fakeGenesisFX11) SignPasskey([]byte) error { return nil }
func (*fakeGenesisFX11) SignSheet([]byte) error   { return nil }
func (*fakeGenesisFX11) Commit() error            { return nil }
