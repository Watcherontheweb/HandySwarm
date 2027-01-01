package exittest

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/initcmd"
	"skeinworks/shim/internal/node/initflow"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/term"
)

// initRig is one machine for the init tests: a state directory, an embedded node whose own state survives a crash
// (as the real node's state directory does), and the passkey, genesis, display and confirm adapters, all recording.
// Everything else (flags, the keystore, initflow, exit codes, output) is the real initcmd code.
type initRig struct {
	t        *testing.T
	dir      string
	prompts  int
	shown    [][]string
	seeds    [][]byte // what Genesis.Build was given, per run (the test's copy; never written anywhere)
	creds    [][]byte
	builds   [][]byte
	commits  [][]byte
	signedPK int
	signedSh int
}

func newInitRig(t *testing.T) *initRig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &initRig{t: t, dir: dir}
}

// rigEmbedded keeps its node id in its own file beside the state, like a node that joined stays joined.
type rigEmbedded struct{ r *initRig }

func (e rigEmbedded) idPath() string { return filepath.Join(e.r.dir, "embedded-node.id") }

func (e rigEmbedded) Identity() ([]byte, bool) {
	b, err := os.ReadFile(e.idPath())
	return b, err == nil && len(b) > 0
}

func (e rigEmbedded) Up(prompt func() (string, error)) ([]byte, error) {
	if _, err := prompt(); err != nil {
		return nil, err
	}
	id := []byte("node-" + hex.EncodeToString([]byte(e.r.t.Name()))[:16])
	if err := os.WriteFile(e.idPath(), id, 0o600); err != nil {
		return nil, err
	}
	return id, nil
}

type rigPasskey struct {
	r   *initRig
	ctr *int
}

func (p rigPasskey) Register() ([]byte, error) {
	*p.ctr++
	c := []byte{0x02, byte(*p.ctr), 0x5a, 0x5a}
	p.r.creds = append(p.r.creds, c)
	return c, nil
}

// rigGenesis is initcmd's real Genesis adapter (genesis.Build, both signatures, genesis.Verify, the authority log in
// the state directory), recording what it is given. Only the owner passkey assertion and its verifier are fakes.
type rigGenesis struct {
	r    *initRig
	lg   *initcmd.LogGenesis
	hash []byte
}

func newRigGenesis(r *initRig) *rigGenesis {
	return &rigGenesis{r: r, lg: &initcmd.LogGenesis{StateDir: r.dir, OwnerID: "owner-1", Verifier: rigAssertions{},
		Assert: func(hash string) (entry.Signature, error) {
			return entry.Signature{Alg: "webauthn", Sig: []byte("assert:" + hash)}, nil
		},
		Clock: func() int64 { return 1_700_000_000_000 }}}
}

// rigAssertions accepts exactly the rig's fake owner assertion over the entry hash.
type rigAssertions struct{}

func (rigAssertions) VerifyEntrySignature(_ entry.Entry, hash string, s entry.Signature) error {
	if string(s.Sig) != "assert:"+hash {
		return errors.New("bad owner assertion")
	}
	return nil
}

func (g *rigGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	var copyOf []byte
	seed.Use(func(b []byte) { copyOf = append([]byte(nil), b...) })
	g.r.seeds = append(g.r.seeds, copyOf)
	h, err := g.lg.Build(credPub, seed, household)
	g.hash = h
	g.r.builds = append(g.r.builds, h)
	return h, err
}
func (g *rigGenesis) SignPasskey(h []byte) error { g.r.signedPK++; return g.lg.SignPasskey(h) }
func (g *rigGenesis) SignSheet(h []byte) error   { g.r.signedSh++; return g.lg.SignSheet(h) }
func (g *rigGenesis) Commit() error {
	if err := g.lg.Commit(); err != nil {
		return err
	}
	g.r.commits = append(g.r.commits, g.hash)
	return nil
}
func (g *rigGenesis) Committed(hash string) (bool, error) { return g.lg.Committed(hash) }

type rigDisplay struct{ r *initRig }

func (d rigDisplay) Show(words []string) error {
	d.r.shown = append(d.r.shown, append([]string(nil), words...))
	return nil
}
func (d rigDisplay) ReadBack([]string, []int) error { return nil }

type rigConfirm struct{}

func (rigConfirm) SheetStored(string) bool { return true }

// run runs initcmd once with the seed source tag and an optional crash point. It returns the exit code and stdout.
func (r *initRig) run(tag byte, crashAt initflow.Point) (int, string, string) {
	var out, errOut bytes.Buffer
	passkeys := len(r.creds)
	env := initcmd.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Adapters: initcmd.Adapters{Embedded: rigEmbedded{r}, Passkey: rigPasskey{r, &passkeys}, Genesis: newRigGenesis(r), Confirm: rigConfirm{}},
		Display:  rigDisplay{r},
		PromptAuthKey: func() (string, error) {
			r.prompts++
			return "synthetic-auth-key", nil
		},
		Random: newRand(tag), HouseholdRandom: newRand(tag + 1), Positions: newRand(tag + 2),
	}
	if crashAt != "" {
		env.Fault = func(p initflow.Point) error {
			if p == crashAt {
				return errors.New("simulated crash")
			}
			return nil
		}
	}
	code := initcmd.Run([]string{"-state", r.dir}, env)
	return code, out.String(), errOut.String()
}

// scanForSecrets fails if any file under the state directory holds a seed the rig saw (raw or hex) or any run of
// three consecutive words of any sheet shown.
func (r *initRig) scanForSecrets(seeds [][]byte) {
	r.t.Helper()
	_ = filepath.WalkDir(r.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			r.t.Fatal(err)
		}
		for _, s := range seeds {
			if bytes.Contains(b, s) || bytes.Contains(bytes.ToLower(b), []byte(hex.EncodeToString(s))) {
				r.t.Fatalf("%s holds the seed", path)
			}
		}
		for _, w := range r.shown {
			for i := 0; i+3 <= len(w); i++ {
				if strings.Contains(string(b), strings.Join(w[i:i+3], " ")) || strings.Contains(string(b), strings.Join(w[i:i+3], "\n")) {
					r.t.Fatalf("%s holds sheet words", path)
				}
			}
		}
		return nil
	})
}

// seedOf is the seed a run with tag draws (initflow takes the seed first from Random).
func seedOf(t *testing.T, tag byte) []byte {
	t.Helper()
	s, err := sheet.NewSeed(newRand(tag))
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	s.Use(func(x []byte) { b = append([]byte(nil), x...) })
	s.Zero()
	return b
}

func pointIndex(p initflow.Point) int {
	for i, q := range initflow.Points {
		if q == p {
			return i
		}
	}
	return -1
}

// Exit 3.9: a crash at each init step leaves either no genesis (and says any shown sheet is void) or a resumable
// genesis, and a scan of the whole state directory after each crash finds neither the seed bytes nor their words.
func TestG2Exit_InitCrashAtEveryStepLeavesNoSeedOnDisk(t *testing.T) {
	if len(initflow.Points) < 20 {
		t.Fatalf("only %d crash points", len(initflow.Points))
	}
	for _, p := range initflow.Points {
		t.Run(string(p), func(t *testing.T) {
			r := newInitRig(t)
			code, _, _ := r.run(0x51, p)
			if code == 0 && pointIndex(p) < pointIndex(initflow.PointAfterStep6) {
				t.Fatalf("a crash at %s exited 0", p)
			}
			r.scanForSecrets([][]byte{seedOf(t, 0x51)})
			sheetShown := len(r.shown) > 0
			code2, out2, errOut2 := r.run(0x61, "")
			if code2 != 0 {
				t.Fatalf("re-run after %s: exit %d: %s", p, code2, errOut2)
			}
			// A crash after the genesis reached the log (inside the commit, after it) re-runs to "already initialised":
			// initcmd finds the genesis in the authority log. A crash after genesis.committing but before Commit
			// starts again with the void notice.
			if pointIndex(p) >= pointIndex(initflow.PointAfterCommit) {
				if !strings.Contains(out2, "already initialised") {
					t.Fatalf("re-run after the commit: %q", out2)
				}
			} else if wantVoid := sheetShown || pointIndex(p) >= pointIndex(initflow.PointAfterMarker3); strings.Contains(out2, initflow.VoidNotice) != wantVoid {
				t.Fatalf("re-run after %s: void notice shown %v, want %v", p, !wantVoid, wantVoid)
			}
			r.scanForSecrets([][]byte{seedOf(t, 0x51), seedOf(t, 0x61)})
			if _, err := os.Stat(filepath.Join(r.dir, "init", "genesis.committed")); err != nil {
				t.Fatalf("no committed genesis after the re-run: %v", err)
			}
			if n := r.loggedGeneses(); n != 1 {
				t.Fatalf("re-run after %s: %d genesis entries in the authority log, want 1", p, n)
			}
		})
	}
}

// loggedGeneses counts the genesis entries in the rig's authority log.
func (r *initRig) loggedGeneses() int {
	r.t.Helper()
	l, err := authlog.OpenWithClock(r.dir, func() int64 { return 1_700_000_000_000 })
	if err != nil {
		r.t.Fatal(err)
	}
	defer l.Close()
	all, err := l.All()
	if err != nil {
		r.t.Fatal(err)
	}
	n := 0
	for _, e := range all {
		if e.Kind == genesis.Kind {
			n++
		}
	}
	return n
}

// Exit 3.9: a restart after step 1 asks for no new auth key.
func TestG2Exit_InitRestartAsksForNoNewAuthKey(t *testing.T) {
	for _, p := range []initflow.Point{initflow.PointAfterUp, initflow.PointAfterStep1, initflow.PointAfterStep3, initflow.PointAfterStep5a} {
		t.Run(string(p), func(t *testing.T) {
			r := newInitRig(t)
			if code, _, _ := r.run(0x51, p); code == 0 {
				t.Fatal("the crash exited 0")
			}
			if r.prompts != 1 {
				t.Fatalf("first run asked for the auth key %d times", r.prompts)
			}
			if code, _, errOut := r.run(0x61, ""); code != 0 {
				t.Fatalf("re-run: exit %d: %s", code, errOut)
			}
			if r.prompts != 1 {
				t.Fatalf("the re-run asked for a new auth key (%d prompts in all)", r.prompts)
			}
		})
	}
}

// Exit 3.9: a crash between passkey registration (5a) and the genesis signature (5c) restarts cleanly with a new seed.
func TestG2Exit_InitCrashBetweenPasskeyAndGenesisSignature(t *testing.T) {
	for _, p := range []initflow.Point{initflow.PointAfterStep5a, initflow.PointBeforeStep5b, initflow.PointAfterStep5b, initflow.PointBeforeStep5c, initflow.PointBetween5c} {
		t.Run(string(p), func(t *testing.T) {
			r := newInitRig(t)
			if code, _, _ := r.run(0x51, p); code != 1 {
				t.Fatalf("the crash exited %d, want 1", code)
			}
			if len(r.commits) != 0 {
				t.Fatal("a genesis was committed by the crashed run")
			}
			code, out, errOut := r.run(0x61, "")
			if code != 0 || !strings.Contains(out, initflow.VoidNotice) || !strings.Contains(out, "init complete") {
				t.Fatalf("re-run: exit %d out %q err %q", code, out, errOut)
			}
			if len(r.shown) != 2 || reflect.DeepEqual(r.shown[0], r.shown[1]) {
				t.Fatal("the re-run did not show a new sheet")
			}
			if len(r.creds) != 2 || bytes.Equal(r.creds[0], r.creds[1]) {
				t.Fatalf("the re-run did not register a new passkey: %x", r.creds)
			}
			last := r.seeds[len(r.seeds)-1]
			if !bytes.Equal(last, seedOf(t, 0x61)) || bytes.Equal(last, seedOf(t, 0x51)) {
				t.Fatal("the committed genesis was not built from the new seed")
			}
			if len(r.commits) != 1 || !bytes.Equal(r.commits[0], r.builds[len(r.builds)-1]) {
				t.Fatal("the committed genesis is not the re-run's")
			}
			b, err := os.ReadFile(filepath.Join(r.dir, "init", "genesis.committed"))
			if err != nil || string(b) != hex.EncodeToString(r.commits[0]) {
				t.Fatalf("genesis.committed %q %v", b, err)
			}
			if _, err := os.Stat(filepath.Join(r.dir, "init", "pending.cred")); err == nil {
				if pc, _ := os.ReadFile(filepath.Join(r.dir, "init", "pending.cred")); bytes.Equal(pc, r.creds[0]) {
					t.Fatal("the void attempt's credential is still pending")
				}
			}
			r.scanForSecrets([][]byte{seedOf(t, 0x51), seedOf(t, 0x61)})
		})
	}
}

// Exit 3.9: the sheet words are refused whenever stdout is not a terminal, and nothing at all is written.
func TestG2Exit_SheetWordsRefusedWhenStdoutIsNotATerminal(t *testing.T) {
	seed, err := sheet.NewSeed(newRand(0x41))
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Zero()
	words := sheet.Encode(seed, genesis.SheetGeneration, sheet.HouseholdFingerprint(exHousehold))
	if len(words) == 0 {
		t.Fatal("no words")
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	waited := false
	for _, opts := range []term.Options{
		{WaitDone: func() error { waited = true; return nil }},
		{AllowUnlisted: true, WaitDone: func() error { waited = true; return nil }},
	} {
		if err := term.ShowSheet(term.StdTerminal(pw, "xterm-256color"), words, opts); !errors.Is(err, term.ErrNotTerminal) {
			t.Fatalf("a pipe as stdout: %v, want ErrNotTerminal", err)
		}
	}
	pw.Close()
	out, err := io.ReadAll(pr)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 || waited {
		t.Fatalf("%d bytes were written to a non-terminal (waited %v)", len(out), waited)
	}
}

// Exit 3.9: a wrong read-back refuses to continue, and the positions differ between runs.
func TestG2Exit_WrongReadBackRefusesAndPositionsDiffer(t *testing.T) {
	seed, err := sheet.NewSeed(newRand(0x42))
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Zero()
	words := sheet.Encode(seed, genesis.SheetGeneration, sheet.HouseholdFingerprint(exHousehold))
	first, err := readback.PickPositions(newRand(0x01), 3, len(words))
	if err != nil {
		t.Fatal(err)
	}
	second, err := readback.PickPositions(newRand(0x02), 3, len(words))
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(first, second) {
		t.Fatalf("two runs asked for the same positions %v", first)
	}
	// Right words for the first two positions, a wrong one for the third.
	answers := words[first[0]] + "\n" + words[first[1]] + "\n" + "notaword\n"
	var prompt strings.Builder
	err = term.ReadBack(bufio.NewReader(strings.NewReader(answers)), &prompt, words, first)
	if !errors.Is(err, term.ErrReadbackMismatch) {
		t.Fatalf("a wrong read-back: %v, want ErrReadbackMismatch", err)
	}
	for _, w := range words {
		if strings.Contains(prompt.String(), w) || strings.Contains(err.Error(), w) {
			t.Fatal("the read-back prompt or error shows a sheet word")
		}
	}
	answers = words[first[0]] + "\n" + words[first[1]] + "\n" + words[first[2]] + "\n"
	if err := term.ReadBack(bufio.NewReader(strings.NewReader(answers)), io.Discard, words, first); err != nil {
		t.Fatalf("a right read-back: %v", err)
	}
}

// Exit 3.9: the genesis credential is not pending, and a genesis that says it is gets refused.
func TestG2Exit_GenesisCredentialIsNotPending(t *testing.T) {
	_, k1 := sheetKeys(t, 0x11, 1)
	g := genesisFor(t, "owner-ex", k1)
	st := foldAll(t, g).State()
	c := st.Credentials[exOwnerCred]
	if c == nil || c.Status != fold.CredActive || !fold.CanSign(c, fold.KindPrincipalCreate) {
		t.Fatalf("the genesis credential: %+v", c)
	}
	body := genesis.Body{
		Household:       exHousehold,
		Owner:           genesis.Principal{ID: "owner-ex"},
		OwnerCredential: genesis.Credential{ID: exOwnerCred, PubCOSE: []byte{1, 2, 3}, Alg: -7, Pending: true},
		FirstNode:       genesis.NodeRef{Key: nodeKeyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{nodeKeyHex(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: k1.SignPub, AgeRecipient: k1.Recipient},
	}
	if genesis.Validate(body) == nil {
		t.Fatal("a genesis with a pending credential was accepted")
	}
}
