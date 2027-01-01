// Package exittest4 holds the Gate 4 exit sweep: real end-to-end checks that run
// the Gate 4 packages together (internal/node/turn, internal/node/runtime and
// internal/node/gateway) and prove one Gate 4 claim each.
//
// Every test here drives the exported API of those packages with in-process
// fakes only: no network, no third-party modules, no files outside a temp dir,
// and no wall clock except the one measured window in
// TestG4Exit_CancelUnderOneSecond, which the slice allows and which stays in
// this file.
//
// Failure paths are checked for prompt leakage: every prompt in this file
// carries promptMarker, and no error text or event text may ever contain it.
package exittest4

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
)

// promptMarker is the string every prompt in this file carries. It must never
// appear in an error text, an event text or a log line.
const promptMarker = "prompt-marker-9c1f"

// promptWithMarker returns a prompt that carries the marker.
func promptWithMarker() string {
	return "please answer with the marker " + promptMarker + " and nothing else"
}

// ---------------------------------------------------------------------------
// Test seams
// ---------------------------------------------------------------------------

// exitFacts is a turn.Facts over maps and one lease lookup. It is the only
// place a test decides what the facts say, so every refusal order below is
// deterministic and no clock is involved.
type exitFacts struct {
	mu       sync.Mutex
	lease    uint64
	ended    map[string]bool
	revoked  map[string]bool
	consumed map[string]bool
	posting  bool
}

func newExitFacts(lease uint64) *exitFacts {
	return &exitFacts{
		lease:    lease,
		ended:    map[string]bool{},
		revoked:  map[string]bool{},
		consumed: map[string]bool{},
	}
}

func (f *exitFacts) endSession(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended[id] = true
}

func (f *exitFacts) Consumed(idempotencyKey string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.consumed[idempotencyKey]
}

func (f *exitFacts) PostedAfter(conversation, requester string, seq uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.posting
}

func (f *exitFacts) CurrentLease(conversation string) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lease
}

func (f *exitFacts) SessionEnded(sessionID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ended[sessionID]
}

func (f *exitFacts) CredentialRevoked(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked[id]
}

func (f *exitFacts) Entitled(requester, conversation string) bool { return true }

// memLeaseStore is a turn.Store that keeps the token map in memory.
type memLeaseStore struct {
	mu     sync.Mutex
	tokens map[string]uint64
}

func (s *memLeaseStore) Load() (map[string]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]uint64, len(s.tokens))
	for k, v := range s.tokens {
		out[k] = v
	}
	return out, nil
}

func (s *memLeaseStore) Save(m map[string]uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = make(map[string]uint64, len(m))
	for k, v := range m {
		s.tokens[k] = v
	}
	return nil
}

// endStreamModel is a model that streams until its context ends: it never
// sends a chunk and closes its channel only when the run is cancelled.
type endStreamModel struct{}

func (endStreamModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	out := make(chan runtime.Chunk)
	go func() {
		defer close(out)
		<-ctx.Done()
	}()
	return out, nil
}

// gatedModel is a model that sends exactly one chunk when the test releases
// it, so the order of a mid-run refusal is deterministic without any sleep.
type gatedModel struct {
	release chan struct{}
}

func (m *gatedModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	out := make(chan runtime.Chunk)
	go func() {
		defer close(out)
		select {
		case <-m.release:
			select {
			case out <- runtime.Chunk{Text: "one chunk"}:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}()
	return out, nil
}

// eraseBackend records every slot erase the gateway asks for.
type eraseBackend struct {
	mu     sync.Mutex
	erased []int
	err    error
}

func (b *eraseBackend) EraseSlot(ctx context.Context, slot int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	b.erased = append(b.erased, slot)
	return nil
}

func (b *eraseBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.erased)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// readStarted reads the first event of a run and requires it to be started.
func readStarted(t *testing.T, run *runtime.Run) runtime.Event {
	t.Helper()
	select {
	case e, ok := <-run.Events():
		if !ok {
			t.Fatalf("run stream closed before the started event")
		}
		if e.Type != runtime.EventStarted {
			t.Fatalf("first event is %q, want %q", e.Type, runtime.EventStarted)
		}
		return e
	case <-time.After(2 * time.Second):
		t.Fatalf("no started event within two seconds")
		return runtime.Event{}
	}
}

// drainEvents collects events until the run stream closes, or fails after two
// seconds. It returns the events in order.
func drainEvents(t *testing.T, run *runtime.Run) []runtime.Event {
	t.Helper()
	done := make(chan []runtime.Event, 1)
	go func() {
		var out []runtime.Event
		for e := range run.Events() {
			out = append(out, e)
		}
		done <- out
	}()
	select {
	case evs := <-done:
		return evs
	case <-time.After(2 * time.Second):
		t.Fatalf("run stream did not close within two seconds")
		return nil
	}
}

// requireTerminal checks that the last event is the wanted terminal event and
// that no event carries the prompt marker.
func requireTerminal(t *testing.T, evs []runtime.Event, want string) {
	t.Helper()
	if len(evs) == 0 {
		t.Fatalf("run produced no events, want a %q terminal event", want)
	}
	last := evs[len(evs)-1]
	if last.Type != want {
		t.Fatalf("terminal event is %q, want %q", last.Type, want)
	}
	for i, e := range evs {
		if strings.Contains(e.Text, promptMarker) || strings.Contains(e.Error, promptMarker) {
			t.Fatalf("event %d carries the prompt marker", i)
		}
	}
}

// requireNoMarker checks that an error text never carries the prompt marker.
func requireNoMarker(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), promptMarker) {
		t.Fatalf("error text carries the prompt marker")
	}
}

// ---------------------------------------------------------------------------
// TestG4Exit_CancelUnderOneSecond
// ---------------------------------------------------------------------------

// TestG4Exit_CancelUnderOneSecond proves the Gate 4 claim that cancelling a
// run ends it fast: the terminal canceled event arrives and the stream channel
// closes within one second of the cancel call. The window is measured with the
// test's own clock around the call, which is the only clock use in this slice.
func TestG4Exit_CancelUnderOneSecond(t *testing.T) {
	facts := newExitFacts(1)
	runner := &runtime.Runner{Model: endStreamModel{}, Facts: facts}

	run, err := runner.Start(context.Background(), turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "sess-1",
		IdempotencyKey: "idem-cancel-1",
		LeaseToken:     1,
	}, promptWithMarker())
	if err != nil {
		requireNoMarker(t, err)
		t.Fatalf("start refused: %v", err)
	}
	readStarted(t, run)

	start := time.Now()
	run.Cancel()
	elapsed := time.Since(start)

	done := make(chan []runtime.Event, 1)
	go func() {
		var out []runtime.Event
		for e := range run.Events() {
			out = append(out, e)
		}
		done <- out
	}()

	select {
	case evs := <-done:
		after := time.Since(start)
		requireTerminal(t, evs, runtime.EventCanceled)
		if after > time.Second {
			t.Fatalf("run ended %v after cancel, want within one second", after)
		}
		if elapsed > time.Second {
			t.Fatalf("cancel call itself took %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("run did not end within two seconds of cancel")
	}
}

// ---------------------------------------------------------------------------
// TestG4Exit_StaleLeaseRefused
// ---------------------------------------------------------------------------

// TestG4Exit_StaleLeaseRefused proves the fencing claim: a start with an old
// lease token is refused with turn.ErrStaleLease, and a run that is already
// going ends failed on its next chunk once a newer lease exists.
func TestG4Exit_StaleLeaseRefused(t *testing.T) {
	store := &memLeaseStore{tokens: map[string]uint64{}}
	table, err := turn.NewTable(store)
	if err != nil {
		t.Fatalf("lease table: %v", err)
	}
	first, err := table.Grant("conv-1", "owner-1")
	if err != nil {
		t.Fatalf("first grant: %v", err)
	}

	facts := newExitFacts(first.Token)
	model := &gatedModel{release: make(chan struct{})}
	runner := &runtime.Runner{Model: model, Facts: facts, Fence: table}

	run, err := runner.Start(context.Background(), turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "sess-1",
		IdempotencyKey: "idem-stale-1",
		LeaseToken:     first.Token,
	}, promptWithMarker())
	if err != nil {
		requireNoMarker(t, err)
		t.Fatalf("start with the current lease refused: %v", err)
	}
	readStarted(t, run)

	// A newer lease on the same conversation.
	if _, err := table.Grant("conv-1", "agent-1"); err != nil {
		t.Fatalf("second grant: %v", err)
	}

	// A new start with the old token is refused.
	_, err = runner.Start(context.Background(), turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "sess-1",
		IdempotencyKey: "idem-stale-2",
		LeaseToken:     first.Token,
	}, promptWithMarker())
	requireNoMarker(t, err)
	if !errors.Is(err, turn.ErrStaleLease) {
		t.Fatalf("stale start error is %v, want turn.ErrStaleLease", err)
	}

	// The running turn ends failed on its next chunk.
	close(model.release)
	requireTerminal(t, drainEvents(t, run), runtime.EventFailed)
}

// ---------------------------------------------------------------------------
// TestG4Exit_EndedRequestRefused
// ---------------------------------------------------------------------------

// TestG4Exit_EndedRequestRefused proves that a request whose session ended is
// refused at start, and that a session ending mid-run stops the run with a
// failed terminal event. The gated model fixes the order; no sleep is used.
func TestG4Exit_EndedRequestRefused(t *testing.T) {
	facts := newExitFacts(1)
	facts.endSession("sess-ended")

	runner := &runtime.Runner{Model: &gatedModel{release: make(chan struct{})}, Facts: facts}

	_, err := runner.Start(context.Background(), turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "sess-ended",
		IdempotencyKey: "idem-ended-1",
		LeaseToken:     1,
	}, promptWithMarker())
	requireNoMarker(t, err)
	if err == nil {
		t.Fatalf("a request whose session ended was accepted at start")
	}

	model := &gatedModel{release: make(chan struct{})}
	runner2 := &runtime.Runner{Model: model, Facts: facts}
	run, err := runner2.Start(context.Background(), turn.Request{
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "sess-live",
		IdempotencyKey: "idem-ended-2",
		LeaseToken:     1,
	}, promptWithMarker())
	if err != nil {
		requireNoMarker(t, err)
		t.Fatalf("start with a live session refused: %v", err)
	}
	readStarted(t, run)

	facts.endSession("sess-live")
	close(model.release)
	requireTerminal(t, drainEvents(t, run), runtime.EventFailed)
}

// ---------------------------------------------------------------------------
// TestG4Exit_SlotEraseOnClassSwitch
// ---------------------------------------------------------------------------

// TestG4Exit_SlotEraseOnClassSwitch proves the G4-04 slot rule: a slot is
// erased whenever the class that last used it differs from the class asking
// for it (kind or principal), and is not erased when the same kind and the
// same principal return.
func TestG4Exit_SlotEraseOnClassSwitch(t *testing.T) {
	backend := &eraseBackend{}
	slots := gateway.NewSlots(backend)
	ctx := context.Background()

	owner := gateway.Class{Kind: gateway.KindInteractive, Principal: "owner-1"}
	agent := gateway.Class{Kind: gateway.KindInteractive, Principal: "agent-1"}
	bot := gateway.Class{Kind: gateway.KindBackground, Principal: "agent-1"}

	// First use of the interactive slot erases it.
	if _, err := slots.Acquire(ctx, owner); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if backend.count() != 1 {
		t.Fatalf("first acquire erased %d slots, want 1", backend.count())
	}

	// The same kind and principal return: no erase.
	if _, err := slots.Acquire(ctx, owner); err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if backend.count() != 1 {
		t.Fatalf("same class return erased a slot, want no erase")
	}

	// A different principal on the same kind: erase.
	if _, err := slots.Acquire(ctx, agent); err != nil {
		t.Fatalf("class switch acquire: %v", err)
	}
	if backend.count() != 2 {
		t.Fatalf("class switch erased %d slots, want 2", backend.count())
	}

	// The original class returns after the switch: erase again.
	if _, err := slots.Acquire(ctx, owner); err != nil {
		t.Fatalf("return after switch: %v", err)
	}
	if backend.count() != 3 {
		t.Fatalf("return after switch erased %d slots, want 3", backend.count())
	}

	// The background class is pinned to its own slot and erases it once.
	if _, err := slots.Acquire(ctx, bot); err != nil {
		t.Fatalf("background acquire: %v", err)
	}
	if backend.count() != 4 {
		t.Fatalf("background acquire erased %d slots, want 4", backend.count())
	}
	if _, err := slots.Acquire(ctx, bot); err != nil {
		t.Fatalf("background return: %v", err)
	}
	if backend.count() != 4 {
		t.Fatalf("background return erased a slot, want no erase")
	}
}

// ---------------------------------------------------------------------------
// TestG4Exit_DoctorFailsOpenSocket
// ---------------------------------------------------------------------------

// TestG4Exit_DoctorFailsOpenSocket proves the G4-06 doctor claim over a real
// Unix socket: a world-writable socket is refused, and the same socket at
// 0o600 in a 0o700 parent passes the socket permission check.
func TestG4Exit_DoctorFailsOpenSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("parent mode: %v", err)
	}

	openSocket := filepath.Join(dir, "model-open.sock")
	l, err := net.Listen("unix", openSocket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := os.Chmod(openSocket, 0o777); err != nil {
		l.Close()
		t.Fatalf("chmod open socket: %v", err)
	}
	findings := gateway.Check(gateway.NewOSFS(), gateway.Spec{SocketPath: openSocket})
	l.Close()
	if !hasRule(findings, gateway.RuleSocketWorld) {
		t.Fatalf("a world-writable socket passed the doctor: %v", gateway.Rules(findings))
	}

	tightDir := t.TempDir()
	if err := os.Chmod(tightDir, 0o700); err != nil {
		t.Fatalf("tight parent mode: %v", err)
	}
	tightSocket := filepath.Join(tightDir, "model-tight.sock")
	l2, err := net.Listen("unix", tightSocket)
	if err != nil {
		t.Fatalf("listen tight: %v", err)
	}
	if err := os.Chmod(tightSocket, 0o600); err != nil {
		l2.Close()
		t.Fatalf("chmod tight socket: %v", err)
	}
	findings2 := gateway.Check(gateway.NewOSFS(), gateway.Spec{SocketPath: tightSocket})
	l2.Close()
	if hasRule(findings2, gateway.RuleSocketWorld) {
		t.Fatalf("a 0o600 socket still failed the world rule: %v", gateway.Rules(findings2))
	}
	if hasRule(findings2, gateway.RuleSocketNotSocket) || hasRule(findings2, gateway.RuleSocketMissing) {
		t.Fatalf("a real socket was not seen as a socket: %v", gateway.Rules(findings2))
	}
}

func hasRule(findings []gateway.Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// TestG4Exit_AdmissionNoBorrow
// ---------------------------------------------------------------------------

// TestG4Exit_AdmissionNoBorrow proves the G4-07 claim: in share mode a group
// past its own share is refused with gateway.ErrPoolFull even when the pool
// still holds free tokens, and the refusal holds nothing.
func TestG4Exit_AdmissionNoBorrow(t *testing.T) {
	pool, err := gateway.NewPool(8, map[string]int{"group-a": 2, "group-b": 2})
	if err != nil {
		t.Fatalf("pool: %v", err)
	}

	t1, err := pool.Admit("group-a", 2)
	if err != nil {
		t.Fatalf("first admit: %v", err)
	}
	before := pool.Load()

	_, err = pool.Admit("group-a", 1)
	if !errors.Is(err, gateway.ErrPoolFull) {
		t.Fatalf("over-share admit error is %v, want gateway.ErrPoolFull", err)
	}
	after := pool.Load()

	if after.Used != before.Used {
		t.Fatalf("refusal changed held tokens: %d then %d", before.Used, after.Used)
	}
	if after.ByGroup["group-a"] != before.ByGroup["group-a"] {
		t.Fatalf("refusal changed the group hold")
	}
	if after.Capacity != before.Capacity {
		t.Fatalf("refusal changed the capacity")
	}

	pool.Release(t1)
	if _, err := pool.Admit("group-a", 2); err != nil {
		t.Fatalf("admit after release: %v", err)
	}
}

// ---------------------------------------------------------------------------
// TestG4Exit_NoPromptInErrors
// ---------------------------------------------------------------------------

// TestG4Exit_NoPromptInErrors walks every failure path with a prompt that
// carries the marker and checks that no error text and no event text ever
// carries it.
func TestG4Exit_NoPromptInErrors(t *testing.T) {
	prompt := promptWithMarker()
	ctx := context.Background()

	// A refused start: the session has ended.
	facts := newExitFacts(1)
	facts.endSession("sess-x")
	runner := &runtime.Runner{Model: &gatedModel{release: make(chan struct{})}, Facts: facts}
	_, err := runner.Start(ctx, turn.Request{
		Conversation: "conv-1", Requester: "owner-1", SessionID: "sess-x",
		IdempotencyKey: "idem-leak-1", LeaseToken: 1,
	}, prompt)
	requireNoMarker(t, err)
	if err == nil {
		t.Fatalf("ended session was accepted")
	}

	// A stale lease refusal.
	store := &memLeaseStore{tokens: map[string]uint64{}}
	table, err := turn.NewTable(store)
	if err != nil {
		t.Fatalf("lease table: %v", err)
	}
	first, err := table.Grant("conv-2", "owner-1")
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	facts2 := newExitFacts(first.Token)
	runner2 := &runtime.Runner{Model: &gatedModel{release: make(chan struct{})}, Facts: facts2, Fence: table}
	if _, err := table.Grant("conv-2", "agent-1"); err != nil {
		t.Fatalf("grant two: %v", err)
	}
	_, err = runner2.Start(ctx, turn.Request{
		Conversation: "conv-2", Requester: "owner-1", SessionID: "sess-y",
		IdempotencyKey: "idem-leak-2", LeaseToken: first.Token,
	}, prompt)
	requireNoMarker(t, err)
	if !errors.Is(err, turn.ErrStaleLease) {
		t.Fatalf("stale start error is %v, want turn.ErrStaleLease", err)
	}

	// A failed run: the session ends mid-run.
	model := &gatedModel{release: make(chan struct{})}
	facts3 := newExitFacts(1)
	runner3 := &runtime.Runner{Model: model, Facts: facts3}
	run, err := runner3.Start(ctx, turn.Request{
		Conversation: "conv-3", Requester: "owner-1", SessionID: "sess-z",
		IdempotencyKey: "idem-leak-3", LeaseToken: 1,
	}, prompt)
	if err != nil {
		requireNoMarker(t, err)
		t.Fatalf("start: %v", err)
	}
	readStarted(t, run)
	facts3.endSession("sess-z")
	close(model.release)
	requireTerminal(t, drainEvents(t, run), runtime.EventFailed)

	// A canceled run.
	run2, err := (&runtime.Runner{Model: endStreamModel{}, Facts: newExitFacts(1)}).Start(ctx, turn.Request{
		Conversation: "conv-4", Requester: "owner-1", SessionID: "sess-w",
		IdempotencyKey: "idem-leak-4", LeaseToken: 1,
	}, prompt)
	if err != nil {
		requireNoMarker(t, err)
		t.Fatalf("start: %v", err)
	}
	readStarted(t, run2)
	run2.Cancel()
	requireTerminal(t, drainEvents(t, run2), runtime.EventCanceled)

	// A pool refusal carries no prompt at all.
	pool, err := gateway.NewPool(4, map[string]int{"group-a": 1})
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	if _, err := pool.Admit("group-a", 1); err != nil {
		t.Fatalf("admit: %v", err)
	}
	_, err = pool.Admit("group-a", 1)
	requireNoMarker(t, err)
	if !errors.Is(err, gateway.ErrPoolFull) {
		t.Fatalf("pool error is %v, want gateway.ErrPoolFull", err)
	}
}

// ---------------------------------------------------------------------------
// TestG4Exit_NoTimersInGate4Packages
// ---------------------------------------------------------------------------

// TestG4Exit_NoTimersInGate4Packages greps the non-test files of the turn,
// runtime and gateway packages for timer and sleep calls. Files named *_os.go
// are skipped for turn and gateway, as the slice allows. A hit is listed in
// the failure and nothing outside the owned path is changed.
func TestG4Exit_NoTimersInGate4Packages(t *testing.T) {
	pkgs := []struct {
		dir    string
		skipOS bool
	}{
		{dir: "../turn", skipOS: true},
		{dir: "../runtime", skipOS: false},
		{dir: "../gateway", skipOS: true},
	}
	needles := []string{
		"time.After",
		"time.Sleep",
		"time.NewTimer",
		"time.NewTicker",
		"time.Tick",
	}

	var hits []string
	for _, p := range pkgs {
		entries, err := os.ReadDir(p.dir)
		if err != nil {
			t.Fatalf("read %s: %v", p.dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			if p.skipOS && strings.HasSuffix(name, "_os.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(p.dir, name))
			if err != nil {
				t.Fatalf("read %s/%s: %v", p.dir, name, err)
			}
			text := string(raw)
			for _, n := range needles {
				if strings.Contains(text, n) {
					hits = append(hits, fmt.Sprintf("%s/%s: %s", p.dir, name, n))
				}
			}
		}
	}

	if len(hits) != 0 {
		t.Fatalf("timer or sleep calls found in Gate 4 packages: %s", strings.Join(hits, "; "))
	}
}
