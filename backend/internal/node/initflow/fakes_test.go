package initflow

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
)

var errCrash = errors.New("injected crash")

// seedN is the seed bytes the n-th NewSeed read of a harness gets (a harness shares one stream across restarts).
func seedN(n int) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("test-seed-stream|%d", n)))
	return sum[:]
}

// seedStream hands out seedN(0), seedN(1), ... 32 bytes per read, and counts the seeds it has given out.
type seedStream struct{ n int }

func (s *seedStream) Read(p []byte) (int, error) {
	if len(p) != 32 {
		return 0, fmt.Errorf("seed stream: unexpected read of %d bytes", len(p))
	}
	copy(p, seedN(s.n))
	s.n++
	return 32, nil
}

// wordsOf is the sheet text of seed number n as the flow shows it for household hh (generation 1).
func wordsOf(t *testing.T, n int, hh string) []string {
	t.Helper()
	sd, err := sheet.NewSeed(bytes.NewReader(seedN(n)))
	if err != nil {
		t.Fatal(err)
	}
	defer sd.Zero()
	return sheet.Encode(sd, 1, sheet.HouseholdFingerprint(hh))
}

// calls records the order in which the fakes were used.
type calls struct{ log []string }

func (c *calls) add(s string) { c.log = append(c.log, s) }
func (c *calls) count(s string) int {
	n := 0
	for _, x := range c.log {
		if x == s {
			n++
		}
	}
	return n
}

type fakeEmbedded struct {
	c         *calls
	id        []byte
	joined    bool
	prompts   int
	upErr     error
	forgetful bool // Identity never knows a node: only the embedded.id marker can stop a second Up
}

func (f *fakeEmbedded) Identity() ([]byte, bool) {
	if f.joined && !f.forgetful {
		return f.id, true
	}
	return nil, false
}

func (f *fakeEmbedded) Up(prompt func() (string, error)) ([]byte, error) {
	f.c.add("Up")
	if f.upErr != nil {
		return nil, f.upErr
	}
	if _, err := prompt(); err != nil {
		return nil, err
	}
	f.joined = true
	return f.id, nil
}

type fakeDisplay struct {
	c         *calls
	shown     [][]string
	positions [][]int
	showErr   error
	readErr   error
	onShow    func()
}

func (f *fakeDisplay) Show(words []string) error {
	f.c.add("Show")
	if f.onShow != nil {
		f.onShow()
	}
	if f.showErr != nil {
		return f.showErr
	}
	f.shown = append(f.shown, append([]string(nil), words...))
	return nil
}

func (f *fakeDisplay) ReadBack(words []string, positions []int) error {
	f.c.add("ReadBack")
	f.positions = append(f.positions, append([]int(nil), positions...))
	return f.readErr
}

type fakePasskey struct {
	c    *calls
	regs int
	err  error
}

func (f *fakePasskey) Register() ([]byte, error) {
	f.c.add("Register")
	if f.err != nil {
		return nil, f.err
	}
	f.regs++
	return []byte(fmt.Sprintf("credential-public-key-%d", f.regs)), nil
}

type fakeGenesis struct {
	c          *calls
	seedBytes  [][]byte      // a copy of each seed handed to Build, for the test's own comparison
	seeds      []*sheet.Seed // the seed objects themselves, to see them zeroed afterwards
	credPubs   [][]byte
	households []string
	hashes     [][]byte
	buildErr   error
	commitErr  error
}

func (f *fakeGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	f.households = append(f.households, household)
	f.c.add("Build")
	if f.buildErr != nil {
		return nil, f.buildErr
	}
	var cp []byte
	seed.Use(func(b []byte) { cp = append([]byte(nil), b...) })
	f.seedBytes = append(f.seedBytes, cp)
	f.seeds = append(f.seeds, seed)
	f.credPubs = append(f.credPubs, append([]byte(nil), credPub...))
	sum := sha256.Sum256(append([]byte("genesis-hash|"), credPub...))
	f.hashes = append(f.hashes, sum[:])
	return sum[:], nil
}
func (f *fakeGenesis) SignPasskey(hash []byte) error { f.c.add("SignPasskey"); return nil }
func (f *fakeGenesis) SignSheet(hash []byte) error   { f.c.add("SignSheet"); return nil }
func (f *fakeGenesis) Commit() error {
	f.c.add("Commit")
	return f.commitErr
}

type fakeConfirm struct {
	c      *calls
	answer bool
	texts  []string
	onAsk  func()
}

func (f *fakeConfirm) SheetStored(text string) bool {
	f.c.add("Confirm")
	f.texts = append(f.texts, text)
	if f.onAsk != nil {
		f.onAsk()
	}
	return f.answer
}

// env is one household's worth of fakes and one state directory, reused across a crash and its restart.
type env struct {
	t        *testing.T
	dir      string
	store    *keystore.Store
	c        *calls
	emb      *fakeEmbedded
	disp     *fakeDisplay
	pk       *fakePasskey
	gen      *fakeGenesis
	conf     *fakeConfirm
	random   *seedStream
	hhRandom *hhStream
	posSeed  uint64
	fault    func(Point) error
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := keystore.Open(dir)
	if err != nil {
		t.Fatalf("keystore.Open: %v", err)
	}
	c := &calls{}
	return &env{
		t: t, dir: dir, store: st, c: c,
		emb:      &fakeEmbedded{c: c, id: []byte("embedded-node-id-1")},
		disp:     &fakeDisplay{c: c},
		pk:       &fakePasskey{c: c},
		gen:      &fakeGenesis{c: c},
		conf:     &fakeConfirm{c: c, answer: true},
		random:   &seedStream{},
		hhRandom: &hhStream{},
		posSeed:  1,
	}
}

func (e *env) prompt() (string, error) {
	e.emb.prompts++
	return "tskey-test-auth-key", nil
}

// deps builds a fresh Deps over the shared fakes. The position source is a seeded generator, so a run is repeatable.
func (e *env) deps() Deps {
	return Deps{
		State:           e.store,
		Embedded:        e.emb,
		PromptAuthKey:   e.prompt,
		Display:         e.disp,
		Passkey:         e.pk,
		Genesis:         e.gen,
		Confirm:         e.conf,
		Random:          e.random,
		HouseholdRandom: e.hhRandom,
		Positions:       rand.NewChaCha8(seedArray(e.posSeed)),
		Fault:           e.fault,
	}
}

func seedArray(n uint64) [32]byte {
	var a [32]byte
	for i := range a {
		a[i] = byte(n) + byte(i)
	}
	return a
}

// crashAt makes the first arrival at p fail with errCrash.
func (e *env) crashAt(p Point) {
	fired := false
	e.fault = func(at Point) error {
		if at == p && !fired {
			fired = true
			return errCrash
		}
		return nil
	}
}

func (e *env) initDir() string { return filepath.Join(e.dir, "init") }

func (e *env) has(name string) bool {
	_, err := os.Lstat(filepath.Join(e.initDir(), name))
	return err == nil
}

// secretHits scans the whole state directory for the seed of seed number n, its words joined by a space and by a
// newline, and its QR payload.
func (e *env) secretHits(n int) []string {
	e.t.Helper()
	words := wordsOf(e.t, n, e.householdMarker())
	needles := [][]byte{seedN(n), []byte(strings.Join(words, " ")), []byte(strings.Join(words, "\n")), []byte(sheet.QRPayload(words))}
	hits, err := keystore.FindSecret(e.dir, needles)
	if err != nil {
		e.t.Fatalf("FindSecret: %v", err)
	}
	return hits
}

func (e *env) noSecrets(upTo int) {
	e.t.Helper()
	for n := 0; n <= upTo; n++ {
		if hits := e.secretHits(n); len(hits) != 0 {
			e.t.Errorf("seed %d, its words or its QR payload were found on disk: %v", n, hits)
		}
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func seedIsZero(s *sheet.Seed) bool {
	z := false
	s.Use(func(b []byte) { z = allZero(b) })
	return z
}

func sortedInts(p []int) bool { return sort.IntsAreSorted(p) }

func failIf(t *testing.T, cond bool, format string, a ...any) {
	t.Helper()
	if cond {
		t.Errorf(format, a...)
	}
}

// hhStream hands out 16 bytes per read, a different value each time, and counts the ids it gave out.
type hhStream struct{ n int }

func (s *hhStream) Read(p []byte) (int, error) {
	s.n++
	for i := range p {
		p[i] = byte(0x40 + s.n*7 + i)
	}
	return len(p), nil
}
