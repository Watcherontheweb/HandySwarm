package initflow

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errG737 = errors.New("synthetic g737 failure")

type g737ErrReader struct{}

func (g737ErrReader) Read([]byte) (int, error) { return 0, errG737 }

// g737SignGenesis fails one of the two step 5c signatures.
type g737SignGenesis struct {
	*fakeGenesis
	passkeyErr, sheetErr error
}

func (g g737SignGenesis) SignPasskey(hash []byte) error {
	if g.passkeyErr != nil {
		g.c.add("SignPasskey")
		return g.passkeyErr
	}
	return g.fakeGenesis.SignPasskey(hash)
}

func (g g737SignGenesis) SignSheet(hash []byte) error {
	if g.sheetErr != nil {
		g.c.add("SignSheet")
		return g.sheetErr
	}
	return g.fakeGenesis.SignSheet(hash)
}

func g737WantStep(t *testing.T, err error, stepName string, cause error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "initflow: step "+stepName+": ") {
		t.Fatalf("want an error at step %s, got %v", stepName, err)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("step %s error %v does not wrap %v", stepName, err, cause)
	}
}

func TestG737_ValidHousehold(t *testing.T) {
	for id, want := range map[string]bool{
		"0123456789abcdef0123456789abcdef": true,
		"0123456789ABCDEF0123456789ABCDEF": false,
		"0123456789abcdef0123456789abcde":  false,
		"0123456789abcdef0123456789abcdeg": false,
		"":                                 false,
	} {
		if got := validHousehold(id); got != want {
			t.Errorf("%q: got %v, want %v", id, got, want)
		}
	}
}

func TestG737_EmbeddedNodeReturnsNoID(t *testing.T) {
	e := newEnv(t)
	e.emb.id = nil
	_, err := Run(e.deps())
	g737WantStep(t, err, "1", nil)
	if !strings.Contains(err.Error(), "returned no id") {
		t.Fatalf("error %v", err)
	}
	if e.has("embedded.id") {
		t.Fatal("embedded.id written although the node returned no id")
	}
}

func TestG737_PromptFailureStopsStep1(t *testing.T) {
	e := newEnv(t)
	d := e.deps()
	d.PromptAuthKey = func() (string, error) { return "", errG737 }
	_, err := Run(d)
	g737WantStep(t, err, "1", errG737)
}

func TestG737_RestartWithoutNodeKeyFails(t *testing.T) {
	e := newEnv(t)
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"genesis.committed", "genesis.committing"} {
		if err := os.Remove(filepath.Join(e.initDir(), m)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(e.dir, "node.key")); err != nil {
		t.Fatal(err)
	}
	_, err := Run(e.deps())
	g737WantStep(t, err, "1", nil)
}

func TestG737_SeedSourceFailureStopsStep2(t *testing.T) {
	e := newEnv(t)
	d := e.deps()
	d.Random = g737ErrReader{}
	_, err := Run(d)
	g737WantStep(t, err, "2", errG737)
}

func TestG737_HouseholdRandomFailureStopsBeforeTheWords(t *testing.T) {
	e := newEnv(t)
	d := e.deps()
	d.HouseholdRandom = io.LimitReader(strings.NewReader("short"), 3)
	_, err := Run(d)
	g737WantStep(t, err, "household", nil)
	if len(e.disp.shown) != 0 {
		t.Fatal("words were shown without a household id")
	}
}

func TestG737_StoredHouseholdIDMustBeValid(t *testing.T) {
	e := newEnv(t)
	e.crashAt(PointAfterHousehold)
	if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
		t.Fatalf("crash: %v", err)
	}
	if err := os.WriteFile(filepath.Join(e.initDir(), "household.id"), []byte("NOT-HEX"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.fault = nil
	_, err := Run(e.deps())
	g737WantStep(t, err, "household", nil)
	if !strings.Contains(err.Error(), "32 lower case hex") {
		t.Fatalf("error %v", err)
	}
}

func TestG737_PositionsFailureStopsStep4(t *testing.T) {
	e := newEnv(t)
	d := e.deps()
	d.Positions = g737ErrReader{}
	_, err := Run(d)
	g737WantStep(t, err, "4", nil)
}

func TestG737_PendingCredentialWriteFailureStopsStep5a(t *testing.T) {
	e := newEnv(t)
	e.pk.err = nil
	d := e.deps()
	d.Passkey = &g737BlockingPasskey{f: e.pk, dir: e.initDir()}
	_, err := Run(d)
	g737WantStep(t, err, "5a", nil)
}

// g737BlockingPasskey registers, then puts a directory where pending.cred must be written.
type g737BlockingPasskey struct {
	f   *fakePasskey
	dir string
}

func (p *g737BlockingPasskey) Register() ([]byte, error) {
	pub, err := p.f.Register()
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(filepath.Join(p.dir, "pending.cred"), 0o700); err != nil {
		return nil, err
	}
	return pub, nil
}

func TestG737_SignatureFailuresStopStep5c(t *testing.T) {
	for name, g := range map[string]func(f *fakeGenesis) Genesis{
		"passkey signature": func(f *fakeGenesis) Genesis { return g737SignGenesis{fakeGenesis: f, passkeyErr: errG737} },
		"sheet signature":   func(f *fakeGenesis) Genesis { return g737SignGenesis{fakeGenesis: f, sheetErr: errG737} },
	} {
		e := newEnv(t)
		d := e.deps()
		d.Genesis = g(e.gen)
		_, err := Run(d)
		if err == nil || !strings.Contains(err.Error(), "initflow: step 5c: ") || !errors.Is(err, errG737) {
			t.Errorf("%s: want step 5c wrapping the failure, got %v", name, err)
		}
		if e.has("genesis.committing") || e.has("genesis.committed") {
			t.Errorf("%s: a commit marker was written after a failed signature", name)
		}
	}
}

func TestG737_CommitFailureLeavesTheCommitUncertain(t *testing.T) {
	e := newEnv(t)
	e.gen.commitErr = errG737
	_, err := Run(e.deps())
	g737WantStep(t, err, "6", errG737)
	if !e.has("genesis.committing") || e.has("genesis.committed") {
		t.Fatal("want genesis.committing and no genesis.committed after a failed commit")
	}
	e.gen.commitErr = nil
	if _, err := Run(e.deps()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("retry: want ErrCommitUncertain, got %v", err)
	}
}

func TestG737_CommittedMarkerWriteFailureStopsStep6(t *testing.T) {
	e := newEnv(t)
	e.fault = func(p Point) error {
		if p == PointAfterCommit {
			return os.Mkdir(filepath.Join(e.initDir(), "genesis.committed"), 0o700)
		}
		return nil
	}
	_, err := Run(e.deps())
	g737WantStep(t, err, "6", nil)
}

func TestG737_InitPathBlockedByAFile(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.initDir(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(e.deps()); err == nil || !strings.Contains(err.Error(), "init directory") {
		t.Fatalf("want an init directory error, got %v", err)
	}
}
