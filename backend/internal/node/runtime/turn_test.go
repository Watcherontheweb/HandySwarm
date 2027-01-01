package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/turn"
)

// ---- fakes ----

// streamModel streams a fixed set of chunks then closes.
type streamModel struct {
	chunks []Chunk
}

func (m streamModel) Generate(_ context.Context, _ string) (<-chan Chunk, error) {
	out := make(chan Chunk)
	go func() {
		defer close(out)
		for _, c := range m.chunks {
			out <- c
		}
	}()
	return out, nil
}

// blockModel blocks until its context is cancelled, then closes.
type blockModel struct{}

func (blockModel) Generate(ctx context.Context, _ string) (<-chan Chunk, error) {
	out := make(chan Chunk)
	go func() {
		defer close(out)
		<-ctx.Done()
	}()
	return out, nil
}

// errModel returns an error from Generate.
type errModel struct{}

func (errModel) Generate(context.Context, string) (<-chan Chunk, error) {
	return nil, errors.New("model unavailable")
}

// fakeFacts implements turn.Facts; flipping ended makes every request invalid.
type fakeFacts struct {
	ended *atomic.Bool
}

func newFacts() fakeFacts { return fakeFacts{ended: &atomic.Bool{}} }

func (f fakeFacts) Consumed(string) bool                    { return false }
func (f fakeFacts) PostedAfter(string, string, uint64) bool { return false }
func (f fakeFacts) CurrentLease(string) uint64              { return 0 }
func (f fakeFacts) SessionEnded(string) bool                { return f.ended != nil && f.ended.Load() }
func (f fakeFacts) CredentialRevoked(string) bool           { return false }
func (f fakeFacts) Entitled(string, string) bool            { return true }

// gatedModel sends the first chunk, then waits for release before the rest.
type gatedModel struct {
	first   Chunk
	rest    []Chunk
	release chan struct{}
}

func (m gatedModel) Generate(ctx context.Context, _ string) (<-chan Chunk, error) {
	out := make(chan Chunk)
	go func() {
		defer close(out)
		select {
		case out <- m.first:
		case <-ctx.Done():
			return
		}
		select {
		case <-m.release:
		case <-ctx.Done():
			return
		}
		for _, c := range m.rest {
			select {
			case out <- c:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// leaseStore is a minimal turn.Store for the fence table.
type leaseStore struct {
	leases map[string]uint64
}

func (s *leaseStore) Load() (map[string]uint64, error) {
	out := make(map[string]uint64, len(s.leases))
	for k, v := range s.leases {
		out[k] = v
	}
	return out, nil
}

func (s *leaseStore) Save(m map[string]uint64) error {
	s.leases = m
	return nil
}

func newFence(t *testing.T, conversation string, token uint64) *turn.Table {
	t.Helper()
	st := &leaseStore{leases: map[string]uint64{conversation: token}}
	tbl, err := turn.NewTable(st)
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	return tbl
}

func validReq(conversation string, token uint64) turn.Request {
	return turn.Request{Conversation: conversation, LeaseToken: token}
}

// collect drains events until the channel closes or the deadline passes.
func collect(t *testing.T, run *Run, deadline time.Duration) []Event {
	t.Helper()
	var out []Event
	timeout := time.After(deadline)
	for {
		select {
		case e, ok := <-run.Events():
			if !ok {
				return out
			}
			out = append(out, e)
		case <-timeout:
			t.Fatalf("timed out waiting for run to end; got %d events", len(out))
		}
	}
}

func terminalOf(events []Event) Event {
	for i := len(events) - 1; i >= 0; i-- {
		switch events[i].Type {
		case EventDone, EventFailed, EventCanceled:
			return events[i]
		}
	}
	return Event{}
}

// ---- tests ----

func TestG4Runtime_StreamsChunksThenDone(t *testing.T) {
	m := streamModel{chunks: []Chunk{{Text: "a"}, {Text: "b"}}}
	r := &Runner{Model: m, Facts: newFacts()}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	events := collect(t, run, time.Second)
	if len(events) < 3 {
		t.Fatalf("want started + 2 chunks + done, got %d", len(events))
	}
	if events[0].Type != EventStarted {
		t.Fatalf("want started first, got %q", events[0].Type)
	}
	if term := terminalOf(events); term.Type != EventDone {
		t.Fatalf("want done terminal, got %q", term.Type)
	}
}

func TestG4Runtime_CancelEndsWithinOneSecond(t *testing.T) {
	// The package has no timer; the deadline lives here.
	r := &Runner{Model: blockModel{}, Facts: newFacts()}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	run.Cancel()
	for {
		select {
		case _, ok := <-run.Events():
			if !ok {
				if time.Now().After(deadline) {
					t.Fatal("run ended after the one-second deadline")
				}
				return
			}
		case <-time.After(time.Second):
			t.Fatal("run did not end within one second of Cancel")
		}
	}
}

func TestG4Runtime_ExactlyOneTerminalEvent(t *testing.T) {
	m := streamModel{chunks: []Chunk{{Text: "a"}, {Text: "b"}, {Text: "c"}}}
	r := &Runner{Model: m, Facts: newFacts()}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	events := collect(t, run, time.Second)
	terms := 0
	for _, e := range events {
		switch e.Type {
		case EventDone, EventFailed, EventCanceled:
			terms++
		}
	}
	if terms != 1 {
		t.Fatalf("want exactly one terminal event, got %d", terms)
	}
}

func TestG4Runtime_CancelAfterEndIsNoop(t *testing.T) {
	m := streamModel{chunks: []Chunk{{Text: "a"}}}
	r := &Runner{Model: m, Facts: newFacts()}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	collect(t, run, time.Second)
	// Cancel after the run ended must not panic or emit anything.
	run.Cancel()
	run.Cancel()
}

func TestG4Runtime_StaleLeaseRefusedAtStart(t *testing.T) {
	fence := newFence(t, "conv-1", 1)
	// Grant a newer lease so token 0 is stale.
	if _, err := fence.Grant("conv-1", "agent-1"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	r := &Runner{Model: streamModel{}, Facts: newFacts(), Fence: fence}
	_, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if !errors.Is(err, turn.ErrStaleLease) {
		t.Fatalf("want ErrStaleLease, got %v", err)
	}
}

func TestG4Runtime_LeaseSupersededMidRunEnds(t *testing.T) {
	fence := newFence(t, "conv-1", 1)
	// A model that keeps sending so the runner re-checks the fence mid-run.
	m := streamModel{chunks: []Chunk{{Text: "a"}, {Text: "b"}, {Text: "c"}, {Text: "d"}}}
	r := &Runner{Model: m, Facts: newFacts(), Fence: fence}
	run, err := r.Start(context.Background(), validReq("conv-1", 1), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Supersede the lease after the run has started.
	if _, err := fence.Grant("conv-1", "agent-1"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	events := collect(t, run, time.Second)
	if term := terminalOf(events); term.Type != EventFailed {
		t.Fatalf("want failed terminal after supersede, got %q", term.Type)
	}
}

func TestG4Runtime_InvalidRequestRefused(t *testing.T) {
	r := &Runner{Model: streamModel{}, Facts: endedFacts()}
	_, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err == nil {
		t.Fatal("want refusal for invalid request")
	}
}

func endedFacts() fakeFacts {
	f := newFacts()
	f.ended.Store(true)
	return f
}

func TestG4Runtime_EndedRequestStopsMidRun(t *testing.T) {
	facts := newFacts()
	release := make(chan struct{})
	m := gatedModel{first: Chunk{Text: "a"}, rest: []Chunk{{Text: "b"}, {Text: "c"}}, release: release}
	r := &Runner{Model: m, Facts: facts}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "hello")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	seen := false
	for e := range run.Events() {
		if e.Type == EventChunk {
			seen = true
			break
		}
	}
	if !seen {
		t.Fatal("never saw the first chunk")
	}
	facts.ended.Store(true)
	close(release)
	events := collect(t, run, time.Second)
	if term := terminalOf(events); term.Type != EventFailed {
		t.Fatalf("want failed terminal after request ended, got %q", term.Type)
	}
}

func TestG4Runtime_ToolsForcedEmpty(t *testing.T) {
	r := &Runner{Model: streamModel{}, Facts: newFacts()}
	job := Job{Request: validReq("conv-1", 0), Prompt: "hello", Tools: []string{"search"}}
	if _, err := r.StartJob(context.Background(), job); !errors.Is(err, ErrToolsNotAllowed) {
		t.Fatalf("want ErrToolsNotAllowed, got %v", err)
	}
	// Empty tools is allowed.
	if _, err := r.StartJob(context.Background(), Job{Request: validReq("conv-1", 0), Prompt: "hello"}); err != nil {
		t.Fatalf("StartJob with empty tools: %v", err)
	}
}

func TestG4Runtime_ModelErrorEndsFailedWithoutPrompt(t *testing.T) {
	r := &Runner{Model: errModel{}, Facts: newFacts()}
	run, err := r.Start(context.Background(), validReq("conv-1", 0), "secret prompt text")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	events := collect(t, run, time.Second)
	term := terminalOf(events)
	if term.Type != EventFailed {
		t.Fatalf("want failed terminal, got %q", term.Type)
	}
	if strings.Contains(term.Error, "secret prompt text") {
		t.Fatal("failed event must not echo the prompt")
	}
}

func TestG4Runtime_NoTimersInPackage(t *testing.T) {
	dir := "."
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := []string{"time.After", "time.Sleep", "time.NewTimer", "time.NewTicker", "time.Tick"}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		for _, f := range forbidden {
			if strings.Contains(string(data), f) {
				t.Fatalf("%s contains forbidden timer %q", name, f)
			}
		}
	}
}
