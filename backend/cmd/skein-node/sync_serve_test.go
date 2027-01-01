package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/authlog"
)

// fakeCheckpointWriter records every Next call and returns a fixed checkpoint.
type fakeCheckpointWriter struct {
	calls     int
	lastNonce string
	cp        authlog.Checkpoint
	err       error
}

func (f *fakeCheckpointWriter) Next(nonce string) (authlog.Checkpoint, error) {
	f.calls++
	f.lastNonce = nonce
	if f.err != nil {
		return authlog.Checkpoint{}, f.err
	}
	return f.cp, nil
}

// fakePeers records announcements and heads notices per member.
type fakePeers struct {
	announced []string
	notices   map[string][]string
}

func newFakePeers() *fakePeers { return &fakePeers{notices: map[string][]string{}} }

func (f *fakePeers) AnnounceCheckpoint(_ context.Context, member string, _ authlog.Checkpoint) error {
	f.announced = append(f.announced, member)
	return nil
}

func (f *fakePeers) NoticeHeads(_ context.Context, member string, heads []string) error {
	f.notices[member] = append(f.notices[member], heads...)
	return nil
}

// fakePuller records pulls and signals each one on a buffered channel, so a test waits for a pull without a sleep
// and without reading a clock.
type fakePuller struct {
	mu    sync.Mutex
	pulls int
	sig   chan struct{}
}

func newFakePuller() *fakePuller { return &fakePuller{sig: make(chan struct{}, 64)} }

func (f *fakePuller) Pull(_ context.Context) error {
	f.mu.Lock()
	f.pulls++
	f.mu.Unlock()
	select {
	case f.sig <- struct{}{}:
	default:
	}
	return nil
}

func (f *fakePuller) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pulls
}

// awaitPull blocks until one pull has been signalled. It never sleeps and never reads a wall clock.
func (f *fakePuller) awaitPull(t *testing.T) {
	t.Helper()
	<-f.sig
}

// fakeGate is a restore gate face whose answer the test controls.
type fakeGate struct{ allowed bool }

func (f fakeGate) CheckpointsAllowed() bool { return f.allowed }

// neverTicker is the injected ticker factory whose channel never fires.
func neverTicker() (<-chan struct{}, func()) {
	ch := make(chan struct{})
	return ch, func() {}
}

func testDriver(t *testing.T, cfg syncDriverConfig) *syncDriver {
	t.Helper()
	if cfg.Ticker == nil {
		cfg.Ticker = neverTicker
	}
	return newSyncDriver(cfg)
}

// packageDir is this package's source directory, found from the test file's own path so the source greps below do
// not depend on the working directory the test binary happens to run in.
func packageDir(t *testing.T) string {
	t.Helper()
	if _, file, _, ok := runtime.Caller(0); ok {
		d := filepath.Dir(file)
		if _, err := os.Stat(filepath.Join(d, "sync_serve.go")); err == nil {
			return d
		}
	}
	return "."
}

// internalNodeDir is internal/node, found from this test file's own path first and from the working directory
// second. It returns false when neither reaches the tree.
func internalNodeDir(t *testing.T) (string, bool) {
	t.Helper()
	var cands []string
	if _, file, _, ok := runtime.Caller(0); ok {
		cands = append(cands, filepath.Join(filepath.Dir(file), "..", "..", "internal", "node"))
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "..", "internal", "node"), filepath.Join(wd, "internal", "node"))
	}
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c, true
		}
	}
	return "", false
}

// tickerHits counts ticker constructions in one Go file. Comment lines are ignored: a ticker is a timer, and the
// only one allowed anywhere in the tree is the one in cmd/skein-node/sync_serve.go.
func tickerHits(b []byte) int {
	needle := "time." + "NewTicker"
	needle2 := "time." + "Tick"
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "//") {
			continue
		}
		n += strings.Count(line, needle) + strings.Count(line, needle2)
	}
	return n
}

func TestG3SyncServe_StepIssuesCheckpointAndAnnounces(t *testing.T) {
	w := &fakeCheckpointWriter{cp: authlog.Checkpoint{Heads: []string{"h-1"}}}
	peers := newFakePeers()
	d := testDriver(t, syncDriverConfig{
		Writer:  w,
		Gate:    fakeGate{allowed: true},
		Peers:   peers,
		Members: []string{"node-b", "node-c"},
	})
	if err := d.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}
	if w.calls != 1 {
		t.Fatalf("checkpoint writer called %d times, want 1", w.calls)
	}
	if len(peers.announced) != 2 {
		t.Fatalf("announced to %d peers, want 2", len(peers.announced))
	}
}

func TestG3SyncServe_StepSendsHeadsNotice(t *testing.T) {
	w := &fakeCheckpointWriter{cp: authlog.Checkpoint{Heads: []string{"h-1", "h-2"}}}
	peers := newFakePeers()
	puller := newFakePuller()
	d := testDriver(t, syncDriverConfig{
		Writer:  w,
		Gate:    fakeGate{allowed: true},
		Peers:   peers,
		Puller:  puller,
		Members: []string{"node-b", "node-c"},
	})
	if err := d.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}
	for _, m := range []string{"node-b", "node-c"} {
		if len(peers.notices[m]) == 0 {
			t.Fatalf("peer %s got no heads notice", m)
		}
	}
	// A peer that receives the notice pulls: model the receiver side.
	d.OnHeadsNotice(context.Background())
	if puller.count() != 1 {
		t.Fatalf("receiver pulled %d times, want 1", puller.count())
	}
}

func TestG3SyncServe_HeadsNoticeGrantsNothing(t *testing.T) {
	// A heads notice alone changes no fold state, admission, revocation or freshness result: it only pulls.
	puller := newFakePuller()
	w := &fakeCheckpointWriter{}
	d := testDriver(t, syncDriverConfig{Puller: puller, Writer: w, Gate: fakeGate{allowed: true}})
	d.OnHeadsNotice(context.Background())
	if puller.count() != 1 {
		t.Fatalf("heads notice pulled %d times, want 1", puller.count())
	}
	if w.calls != 0 {
		t.Fatalf("heads notice issued %d checkpoints, want 0", w.calls)
	}
}

func TestG3SyncServe_RefusesCheckpointsWhileRestoreGateClosed(t *testing.T) {
	w := &fakeCheckpointWriter{cp: authlog.Checkpoint{Heads: []string{"h-1"}}}
	peers := newFakePeers()
	d := testDriver(t, syncDriverConfig{
		Writer:  w,
		Gate:    fakeGate{allowed: false},
		Peers:   peers,
		Members: []string{"node-b"},
	})
	err := d.Step(context.Background())
	if err == nil {
		t.Fatal("Step succeeded while the restore gate is closed, want a refusal")
	}
	if w.calls != 0 {
		t.Fatalf("checkpoint writer called %d times while the gate is closed, want 0", w.calls)
	}
	if len(peers.announced) != 0 {
		t.Fatalf("announced to %d peers while the gate is closed, want 0", len(peers.announced))
	}
}

func TestG3SyncServe_PushOnLocalRevocation(t *testing.T) {
	pushed := false
	pusher := pushFunc(func(_ context.Context, _ []string, _ authlogPushEntry) error {
		pushed = true
		return nil
	})
	d := testDriver(t, syncDriverConfig{Pusher: pusher, Members: []string{"node-b"}})
	if err := d.PushRevocation(context.Background(), stubPushEntry{}); err != nil {
		t.Fatalf("PushRevocation: %v", err)
	}
	if !pushed {
		t.Fatal("a local revocation did not push")
	}
}

type pushFunc func(context.Context, []string, authlogPushEntry) error

func (f pushFunc) PushRevocation(ctx context.Context, m []string, e authlogPushEntry) error {
	return f(ctx, m, e)
}

type stubPushEntry struct{}

func (stubPushEntry) Kind() string { return "stub" }

func TestG3SyncServe_PullsOnEventsNotOnTicker(t *testing.T) {
	puller := newFakePuller()
	events := make(chan struct{}, 4)
	d := testDriver(t, syncDriverConfig{Puller: puller, Events: events, Ticker: neverTicker})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)
	// Start-up pull: a node that was asleep pulls when it starts.
	puller.awaitPull(t)
	// Event-driven pulls with a ticker that never fires.
	events <- struct{}{}
	puller.awaitPull(t)
	events <- struct{}{}
	puller.awaitPull(t)
}

func TestG3SyncServe_OnlyOneTickerInPackage(t *testing.T) {
	dir := packageDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	total := 0
	inSyncServe := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		n := tickerHits(b)
		total += n
		if e.Name() == "sync_serve.go" {
			inSyncServe += n
		}
	}
	if total != 1 {
		t.Fatalf("found %d tickers in cmd/skein-node, want exactly 1", total)
	}
	if inSyncServe != 1 {
		t.Fatalf("found %d tickers in sync_serve.go, want the one ticker there", inSyncServe)
	}
}

func TestG3SyncServe_NoTickerInInternalNode(t *testing.T) {
	root, ok := internalNodeDir(t)
	if !ok {
		t.Skip("internal/node is not reachable from this test's source path or working directory; the ticker grep " +
			"runs wherever the tree is present")
	}
	found := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			if info.IsDir() && (info.Name() == "vendor" || info.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		found += tickerHits(b)
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/node: %v", err)
	}
	if found != 0 {
		t.Fatalf("found %d tickers in internal/node, want none", found)
	}
}

func TestG3SyncServe_AllRulesPassWithTickerNeverFiring(t *testing.T) {
	// Every pull the ticker would have triggered still happens on start-up, after a local admission, on a received
	// push or heads notice, and on a nonce challenge: the ticker channel never fires here.
	puller := newFakePuller()
	w := &fakeCheckpointWriter{cp: authlog.Checkpoint{Heads: []string{"h-1"}}}
	events := make(chan struct{}, 8)
	d := testDriver(t, syncDriverConfig{
		Writer:  w,
		Gate:    fakeGate{allowed: true},
		Puller:  puller,
		Events:  events,
		Ticker:  neverTicker,
		Members: []string{"node-b"},
		Peers:   newFakePeers(),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)
	puller.awaitPull(t) // start-up
	d.OnLocalAdmission(ctx)
	puller.awaitPull(t)
	d.OnPush(ctx)
	puller.awaitPull(t)
	d.OnHeadsNotice(ctx)
	puller.awaitPull(t)
	// A manual Step still works with the ticker never firing.
	if err := d.Step(ctx); err != nil {
		t.Fatalf("Step: %v", err)
	}
	if w.calls != 1 {
		t.Fatalf("checkpoint writer called %d times, want 1", w.calls)
	}
}
