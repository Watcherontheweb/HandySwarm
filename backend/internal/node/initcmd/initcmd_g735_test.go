package initcmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/keystore"
)

// g735Checker is a CommitChecker fake for the uncertain-commit resolution path.
type g735Checker struct {
	ok    bool
	err   error
	got   string
	calls int
}

func (c *g735Checker) Committed(hash string) (bool, error) {
	c.calls++
	c.got = hash
	return c.ok, c.err
}

// g735StateDir returns a state directory that keystore.Open accepts: it exists,
// is private and is its real (non-symlink) path.
func g735StateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if err := os.Chmod(real, 0o700); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	return real
}

// g735InitDir creates the init marker directory the way initflow does before
// resolveCommit reads it.
func g735InitDir(t *testing.T, stateDir string) string {
	t.Helper()
	dir := filepath.Join(stateDir, initDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dir, err)
	}
	return dir
}

func g735MarkerStore(t *testing.T, stateDir string) *keystore.Store {
	t.Helper()
	ks, err := keystore.Open(g735InitDir(t, stateDir))
	if err != nil {
		t.Fatalf("keystore.Open: %v", err)
	}
	return ks
}

func g735WriteMarker(t *testing.T, stateDir, name, content string) {
	t.Helper()
	if err := g735MarkerStore(t, stateDir).AtomicWrite(name, []byte(content), 0o600); err != nil {
		t.Fatalf("AtomicWrite(%s): %v", name, err)
	}
}

func g735MarkerExists(t *testing.T, stateDir, name string) bool {
	t.Helper()
	_, err := g735MarkerStore(t, stateDir).ReadFile(name)
	return err == nil
}

func TestG3InitCmd_EmbeddedNoneRefuses(t *testing.T) {
	id, ok := (EmbeddedNone{}).Identity()
	if ok || id != nil {
		t.Fatalf("Identity() = (%v, %v), want (nil, false)", id, ok)
	}
	got, err := (EmbeddedNone{}).Up(func() (string, error) { return "tailnet-key-1", nil })
	if !errors.Is(err, ErrEmbeddedNotBuilt) {
		t.Fatalf("Up() error = %v, want %v", err, ErrEmbeddedNotBuilt)
	}
	if got != nil {
		t.Fatalf("Up() returned %v, want nil", got)
	}
}

func TestG3InitCmd_TerminalDisplayShowRefusesUnlisted(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader(""), Stdout: &out}
	err := d.Show([]string{"alpha", "beta"})
	if err == nil {
		t.Fatal("Show() on an unlisted terminal returned nil, want a refusal")
	}
	if !strings.Contains(err.Error(), "not in the known list") {
		t.Fatalf("Show() error = %q, want it to name the known list", err)
	}
	if out.Len() != 0 {
		t.Fatalf("Show() wrote %q, want nothing on stdout", out.String())
	}
}

func TestG3InitCmd_TerminalDisplayShowPrintsWords(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader(""), Stdout: &out, AllowUnlisted: true}
	if err := d.Show([]string{"alpha", "beta"}); err != nil {
		t.Fatalf("Show() = %v, want nil", err)
	}
	if got, want := out.String(), "alpha\nbeta\n"; got != want {
		t.Fatalf("Show() wrote %q, want %q", got, want)
	}
}

func TestG3InitCmd_TerminalDisplayReadBackOutOfRange(t *testing.T) {
	words := []string{"alpha", "beta"}
	for _, pos := range [][]int{{2}, {-1}} {
		var out bytes.Buffer
		d := &TerminalDisplay{Stdin: strings.NewReader("alpha\n"), Stdout: &out}
		err := d.ReadBack(words, pos)
		if err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Fatalf("ReadBack(%v) error = %v, want an out-of-range refusal", pos, err)
		}
	}
}

func TestG3InitCmd_TerminalDisplayReadBackMismatch(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader("beta\n"), Stdout: &out}
	err := d.ReadBack([]string{"alpha", "beta"}, []int{0})
	if err == nil || !strings.Contains(err.Error(), "read-back did not match") {
		t.Fatalf("ReadBack() error = %v, want a mismatch refusal", err)
	}
}

func TestG3InitCmd_TerminalDisplayReadBackEOF(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader(""), Stdout: &out}
	err := d.ReadBack([]string{"alpha"}, []int{0})
	if err == nil || !strings.Contains(err.Error(), "read-back failed") {
		t.Fatalf("ReadBack() error = %v, want a read failure", err)
	}
}

func TestG3InitCmd_TerminalDisplayReadBackMatches(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader("beta\n"), Stdout: &out}
	if err := d.ReadBack([]string{"alpha", "beta"}, []int{1}); err != nil {
		t.Fatalf("ReadBack() = %v, want nil", err)
	}
	if !strings.Contains(out.String(), "type word 2: ") {
		t.Fatalf("ReadBack() output = %q, want a prompt for word 2", out.String())
	}
}

func TestG3InitCmd_PromptAuthKeyEmpty(t *testing.T) {
	var errOut bytes.Buffer
	prompt := PromptAuthKey(strings.NewReader("\n"), &errOut)
	key, err := prompt()
	if err == nil || !strings.Contains(err.Error(), "empty auth key") {
		t.Fatalf("PromptAuthKey() error = %v, want an empty-key refusal", err)
	}
	if key != "" {
		t.Fatalf("PromptAuthKey() returned %q, want empty", key)
	}
}

func TestG3InitCmd_PromptAuthKeyEOF(t *testing.T) {
	var errOut bytes.Buffer
	prompt := PromptAuthKey(strings.NewReader(""), &errOut)
	key, err := prompt()
	if err == nil || !strings.Contains(err.Error(), "could not read auth key") {
		t.Fatalf("PromptAuthKey() error = %v, want a read failure", err)
	}
	if key != "" {
		t.Fatalf("PromptAuthKey() returned %q, want empty", key)
	}
}

func TestG3InitCmd_PromptAuthKeyAccepts(t *testing.T) {
	var errOut bytes.Buffer
	prompt := PromptAuthKey(strings.NewReader("tailnet-key-1\n"), &errOut)
	key, err := prompt()
	if err != nil {
		t.Fatalf("PromptAuthKey() = %v, want nil", err)
	}
	if key != "tailnet-key-1" {
		t.Fatalf("PromptAuthKey() = %q, want the key it read", key)
	}
	if !strings.Contains(errOut.String(), "auth key accepted (not stored)") {
		t.Fatalf("PromptAuthKey() output = %q, want an acceptance notice", errOut.String())
	}
	if strings.Contains(errOut.String(), "tailnet-key-1") {
		t.Fatal("PromptAuthKey() wrote the auth key to its output")
	}
}

func TestG3InitCmd_RunMissingState(t *testing.T) {
	var errOut bytes.Buffer
	code := Run(nil, Env{Stdout: io.Discard, Stderr: &errOut})
	if code != 2 {
		t.Fatalf("Run() = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "-state is required") {
		t.Fatalf("Run() stderr = %q, want a missing -state refusal", errOut.String())
	}
}

func TestG3InitCmd_RunUnknownFlag(t *testing.T) {
	var errOut bytes.Buffer
	code := Run([]string{"-not-a-flag"}, Env{Stdout: io.Discard, Stderr: &errOut})
	if code != 2 {
		t.Fatalf("Run() = %d, want 2", code)
	}
}

func TestG3InitCmd_RunBuildNeedsSigningHost(t *testing.T) {
	dir := g735StateDir(t)
	var errOut bytes.Buffer
	called := false
	env := Env{Stdout: io.Discard, Stderr: &errOut, Build: func(o Options, in io.Reader) Adapters {
		called = true
		return Default()
	}}
	code := Run([]string{"-state", dir}, env)
	if code != 2 {
		t.Fatalf("Run() = %d, want 2", code)
	}
	if called {
		t.Fatal("Build() was called without -signing-host")
	}
	if !strings.Contains(errOut.String(), "-signing-host is required") {
		t.Fatalf("Run() stderr = %q, want a missing -signing-host refusal", errOut.String())
	}
}

func TestG3InitCmd_RunBuildReceivesFlags(t *testing.T) {
	dir := g735StateDir(t)
	var errOut, out bytes.Buffer
	var got Options
	env := Env{Stdout: &out, Stderr: &errOut, Build: func(o Options, in io.Reader) Adapters {
		got = o
		return Default()
	}}
	code := Run([]string{"-state", dir, "-signing-host", "node-a.example", "-hostname", "node-a"}, env)
	if got.StateDir != dir {
		t.Fatalf("Options.StateDir = %q, want %q", got.StateDir, dir)
	}
	if got.SigningHost != "node-a.example" {
		t.Fatalf("Options.SigningHost = %q, want node-a.example", got.SigningHost)
	}
	if got.Hostname != "node-a" {
		t.Fatalf("Options.Hostname = %q, want node-a", got.Hostname)
	}
	if w, ok := got.Out.(io.Writer); !ok || w != io.Writer(&out) {
		t.Fatalf("Options.Out = %v, want the stdout writer", got.Out)
	}
	if code == 0 {
		t.Fatal("Run() = 0, want a refusal exit code")
	}
	if !strings.Contains(errOut.String(), ErrEmbeddedNotBuilt.Error()) {
		t.Fatalf("Run() stderr = %q, want the embedded-node refusal", errOut.String())
	}
}

func TestG3InitCmd_RunDefaultAdaptersRefuse(t *testing.T) {
	dir := g735StateDir(t)
	var errOut, out bytes.Buffer
	code := Run([]string{"-state", dir}, Env{Stdout: &out, Stderr: &errOut, Adapters: Default()})
	if code == 0 {
		t.Fatal("Run() = 0, want a refusal exit code")
	}
	if !strings.Contains(errOut.String(), ErrEmbeddedNotBuilt.Error()) {
		t.Fatalf("Run() stderr = %q, want the embedded-node refusal", errOut.String())
	}
	if strings.Contains(out.String(), "init complete") {
		t.Fatalf("Run() stdout = %q, want no success line", out.String())
	}
}

func TestG3InitCmd_RunNilAdaptersExitOne(t *testing.T) {
	dir := g735StateDir(t)
	var errOut bytes.Buffer
	code := Run([]string{"-state", dir}, Env{Stdout: io.Discard, Stderr: &errOut})
	if code != 1 {
		t.Fatalf("Run() = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "skein-node init") {
		t.Fatalf("Run() stderr = %q, want an init error", errOut.String())
	}
}

func TestG3InitCmd_RunStateDirUnusable(t *testing.T) {
	base := g735StateDir(t)
	blocker := filepath.Join(base, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var errOut bytes.Buffer
	code := Run([]string{"-state", filepath.Join(blocker, "state")}, Env{Stdout: io.Discard, Stderr: &errOut, Adapters: Default()})
	if code != 1 {
		t.Fatalf("Run() = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "skein-node init") {
		t.Fatalf("Run() stderr = %q, want an init error", errOut.String())
	}
}

func TestG3InitCmd_ResolveCommitMissingMarker(t *testing.T) {
	dir := g735StateDir(t)
	g735InitDir(t, dir)
	cc := &g735Checker{ok: true}
	if err := resolveCommit(dir, cc); err == nil {
		t.Fatal("resolveCommit() = nil, want an error when the marker is absent")
	}
	if cc.calls != 0 {
		t.Fatalf("Committed() was called %d times, want 0", cc.calls)
	}
}

func TestG3InitCmd_ResolveCommitBadMarker(t *testing.T) {
	dir := g735StateDir(t)
	g735WriteMarker(t, dir, markerCommitting, "not-an-entry-hash")
	cc := &g735Checker{ok: true}
	err := resolveCommit(dir, cc)
	if err == nil || !strings.Contains(err.Error(), "does not hold an entry hash") {
		t.Fatalf("resolveCommit() error = %v, want a marker refusal", err)
	}
	if cc.calls != 0 {
		t.Fatalf("Committed() was called %d times, want 0", cc.calls)
	}
}

func TestG3InitCmd_ResolveCommitUppercaseMarker(t *testing.T) {
	dir := g735StateDir(t)
	g735WriteMarker(t, dir, markerCommitting, strings.Repeat("AB", 32))
	cc := &g735Checker{ok: true}
	err := resolveCommit(dir, cc)
	if err == nil || !strings.Contains(err.Error(), "does not hold an entry hash") {
		t.Fatalf("resolveCommit() error = %v, want a marker refusal for upper case hex", err)
	}
}

func TestG3InitCmd_ResolveCommitCommitted(t *testing.T) {
	dir := g735StateDir(t)
	hash := strings.Repeat("ab", 32)
	g735WriteMarker(t, dir, markerCommitting, hash)
	cc := &g735Checker{ok: true}
	if err := resolveCommit(dir, cc); err != nil {
		t.Fatalf("resolveCommit() = %v, want nil", err)
	}
	if cc.got != hash {
		t.Fatalf("Committed() got %q, want %q", cc.got, hash)
	}
	b, err := g735MarkerStore(t, dir).ReadFile(markerCommitted)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", markerCommitted, err)
	}
	if string(b) != hash {
		t.Fatalf("%s holds %q, want %q", markerCommitted, string(b), hash)
	}
}

func TestG3InitCmd_ResolveCommitNotCommitted(t *testing.T) {
	dir := g735StateDir(t)
	hash := strings.Repeat("cd", 32)
	g735WriteMarker(t, dir, markerCommitting, hash)
	cc := &g735Checker{ok: false}
	if err := resolveCommit(dir, cc); err != nil {
		t.Fatalf("resolveCommit() = %v, want nil", err)
	}
	if cc.got != hash {
		t.Fatalf("Committed() got %q, want %q", cc.got, hash)
	}
	if g735MarkerExists(t, dir, markerCommitting) {
		t.Fatalf("%s still exists, want it removed", markerCommitting)
	}
	if g735MarkerExists(t, dir, markerCommitted) {
		t.Fatalf("%s exists, want no committed marker", markerCommitted)
	}
}

func TestG3InitCmd_ResolveCommitCheckerError(t *testing.T) {
	dir := g735StateDir(t)
	g735WriteMarker(t, dir, markerCommitting, strings.Repeat("ef", 32))
	cc := &g735Checker{err: errors.New("log unavailable")}
	err := resolveCommit(dir, cc)
	if err == nil || !strings.Contains(err.Error(), "could not check the authority log") {
		t.Fatalf("resolveCommit() error = %v, want a log-check error", err)
	}
	if !g735MarkerExists(t, dir, markerCommitting) {
		t.Fatalf("%s was removed, want it left alone", markerCommitting)
	}
}
