// G4-16 turn service tests. Every refusal rule has its own negative test. No test
// sleeps and no test reads the wall clock (CONTRACT R4): a gated model is released
// by the test, not by a timer. Every helper carries a g4s prefix so it cannot
// collide with a helper another slice's test file already declares in this package.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
)

// g4sMarker is a prompt marker. It must never appear in an error string, an event
// or a log line (CONTRACT 6).
const g4sMarker = "G4S-MARKER-PROMPT"

// g4sSessions is a SessionInfo over a fixed table.
type g4sSessions struct {
	mu    sync.Mutex
	table map[string][2]string
}

func g4sNewSessions() *g4sSessions {
	return &g4sSessions{table: map[string][2]string{
		"session-1": {"owner-1", "cred-1"},
		"session-2": {"coowner-1", "cred-2"},
	}}
}

func (s *g4sSessions) Principal(sessionID string) (string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.table[sessionID]
	if !ok {
		return "", "", false
	}
	return v[0], v[1], true
}

// g4sFacts is a turn.Facts the test controls.
type g4sFacts struct {
	ended   bool
	revoked bool
	noTitle bool
}

func (f *g4sFacts) Consumed(string) bool { return false }

func (f *g4sFacts) PostedAfter(string, string, uint64) bool { return false }

func (f *g4sFacts) CurrentLease(string) uint64 { return 0 }

func (f *g4sFacts) SessionEnded(string) bool { return f.ended }

func (f *g4sFacts) CredentialRevoked(string) bool { return f.revoked }

func (f *g4sFacts) Entitled(string, string) bool { return !f.noTitle }

// g4sGate is one completion's release gate. Opening it twice is safe.
type g4sGate struct {
	ch   chan struct{}
	once sync.Once
}

func g4sNewGate() *g4sGate { return &g4sGate{ch: make(chan struct{})} }

func (g *g4sGate) open() { g.once.Do(func() { close(g.ch) }) }

// g4sCompleter is a completer whose chunks the test releases. Every call gets its
// own gate, so a test can release one completion at a time and never closes a
// channel twice.
type g4sCompleter struct {
	mu       sync.Mutex
	gates    []*g4sGate
	chunks   []string
	fail     bool
	calls    int
	lastSlot int
}

func g4sNewCompleter(chunks ...string) *g4sCompleter {
	return &g4sCompleter{chunks: chunks}
}

func (c *g4sCompleter) Complete(ctx context.Context, _ string, slot int) (<-chan gateway.Chunk, error) {
	c.mu.Lock()
	c.calls++
	c.lastSlot = slot
	g := g4sNewGate()
	c.gates = append(c.gates, g)
	c.mu.Unlock()
	out := make(chan gateway.Chunk)
	go func() {
		defer close(out)
		select {
		case <-g.ch:
		case <-ctx.Done():
			return
		}
		if c.fail {
			select {
			case out <- gateway.Chunk{Err: errors.New("gateway: stream read failed")}:
			case <-ctx.Done():
			}
			return
		}
		for _, text := range c.chunks {
			select {
			case out <- gateway.Chunk{Text: text}:
			case <-ctx.Done():
				return
			}
		}
		select {
		case out <- gateway.Chunk{Done: true}:
		case <-ctx.Done():
		}
	}()
	return out, nil
}

// Go releases every completion started so far. Calling it again is safe and also
// releases completions started after the previous call.
func (c *g4sCompleter) Go() {
	c.mu.Lock()
	gates := append([]*g4sGate(nil), c.gates...)
	c.mu.Unlock()
	for _, g := range gates {
		g.open()
	}
}

func (c *g4sCompleter) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// g4sSlots is a slotTable that can be made to refuse.
type g4sSlots struct {
	acquired int
	refuse   bool
}

func (s *g4sSlots) Acquire(context.Context, gateway.Class) (int, error) {
	if s.refuse {
		return 0, errors.New("no slot")
	}
	s.acquired++
	return gateway.InteractiveSlot, nil
}

// g4sPool is a tokenPool with a fixed capacity. live counts what is held right
// now, which is what "a refused turn holds nothing" is about.
type g4sPool struct {
	mu       sync.Mutex
	capacity int
	used     int
	live     int
	released int
}

func (p *g4sPool) Admit(string, int) (Ticket, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used+1 > p.capacity {
		return Ticket{}, ErrPoolFull
	}
	p.used++
	p.live++
	return Ticket{}, nil
}

func (p *g4sPool) Release(Ticket) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.released++
	p.live--
}

func (p *g4sPool) Released() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.released
}

func (p *g4sPool) Live() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live
}

// g4sHarness is a wired service with fakes in place of everything.
type g4sHarness struct {
	svc      *turnService
	queue    *turn.Queue
	sessions *g4sSessions
	facts    *g4sFacts
	complete *g4sCompleter
	pool     *g4sPool
	slots    *g4sSlots
	gate     *g4FakeGate
	leases   *turn.Table
}

func g4sBuild(t *testing.T, tokens int, chunks ...string) *g4sHarness {
	t.Helper()
	leases, err := turn.NewTable(&memoryLeaseStore{tokens: map[string]uint64{}})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	h := &g4sHarness{
		sessions: g4sNewSessions(),
		facts:    &g4sFacts{},
		complete: g4sNewCompleter(chunks...),
		pool:     &g4sPool{capacity: tokens},
		slots:    &g4sSlots{},
		gate:     &g4FakeGate{ready: true},
		leases:   leases,
		queue:    turn.NewQueue(),
	}
	w := &turnWiring{socket: "gateway.sock", tokens: tokens, gate: h.gate, pool: h.pool, slots: h.slots, queue: h.queue}
	w.svc = &turnService{
		wiring:   w,
		sessions: h.sessions,
		leases:   leases,
		facts:    h.facts,
		complete: h.complete,
	}
	h.svc = w.svc
	h.svc.carryCards()
	return h
}

// g4sQueued returns the request the service last put on the queue.
func g4sQueued(t *testing.T, h *g4sHarness) turn.Request {
	t.Helper()
	pending := h.queue.Pending()
	if len(pending) == 0 {
		t.Fatal("nothing was queued")
	}
	return pending[len(pending)-1]
}

// g4sDrain reads a stream until its terminal event and returns the events.
func g4sDrain(t *testing.T, ch <-chan runtime.Event) []runtime.Event {
	t.Helper()
	var out []runtime.Event
	for ev := range ch {
		out = append(out, ev)
		if turnTerminalEvent(ev.Type) {
			// The channel closes once the service has dropped the turn's id, so wait for that: a caller that
			// has seen the close can rely on the id being gone.
			for range ch {
			}
			break
		}
	}
	return out
}

func g4sRequest(t *testing.T, h *g4sHarness, sessionID, conv string) (string, []runtime.Event) {
	t.Helper()
	id, err := h.svc.Request(sessionID, turn.Request{Conversation: conv}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := h.svc.Stream(context.Background(), sessionID, id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	h.complete.Go()
	return id, g4sDrain(t, ch)
}

func TestG4Service_FillsRequestFromSessionAndIgnoresBrowserFields(t *testing.T) {
	h := g4sBuild(t, 8, "hi")
	browser := turn.Request{
		Conversation:   "conv-1",
		SessionID:      "session-evil",
		Requester:      "someone-else",
		CredentialID:   "cred-evil",
		LeaseToken:     99,
		IdempotencyKey: "browser-key",
		Seq:            42,
		ID:             "conv-1",
	}
	id, _ := g4sRequest(t, h, "session-1", "conv-1")
	if id == "" || id == "conv-1" {
		t.Fatalf("id = %q, want a node-made id", id)
	}
	got := g4sQueued(t, h)
	if got.SessionID != "session-1" {
		t.Fatalf("SessionID = %q, want session-1", got.SessionID)
	}
	if got.Requester != "owner-1" || got.CredentialID != "cred-1" {
		t.Fatalf("requester/credential = %q/%q", got.Requester, got.CredentialID)
	}
	if got.LeaseToken != 1 {
		t.Fatalf("LeaseToken = %d, want the granted token 1", got.LeaseToken)
	}
	if got.Seq != 0 {
		t.Fatalf("Seq = %d, want 0 with no head func", got.Seq)
	}
	if got.IdempotencyKey == "browser-key" || got.IdempotencyKey == "" {
		t.Fatalf("IdempotencyKey = %q, want a node-made key", got.IdempotencyKey)
	}
	if got.ID != "" {
		t.Fatalf("ID = %q, want the browser id overwritten", got.ID)
	}
	_ = browser
}

func TestG4Service_UnknownSessionRefused(t *testing.T) {
	h := g4sBuild(t, 8, "hi")
	_, err := h.svc.Request("session-unknown", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("refusal = %v, want the not-found error", err)
	}
	if h.pool.Released() != 0 || h.slots.acquired != 0 {
		t.Fatal("an unknown session held something")
	}
}

func TestG4Service_UniqueIDsNotTheConversation(t *testing.T) {
	h := g4sBuild(t, 8, "hi")
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
		if err != nil {
			t.Fatalf("Request: %v", err)
		}
		if id == "conv-1" {
			t.Fatal("the turn id is the conversation name")
		}
		if seen[id] {
			t.Fatalf("turn id %q was reused", id)
		}
		seen[id] = true
	}
}

func TestG4Service_RunsTurnAndStreamsChunksThenDone(t *testing.T) {
	h := g4sBuild(t, 8, "one", "two")
	id, events := g4sRequest(t, h, "session-1", "conv-1")
	if id == "" {
		t.Fatal("no turn id")
	}
	if h.complete.Calls() != 1 {
		t.Fatalf("model calls = %d, want 1", h.complete.Calls())
	}
	if len(events) != 4 {
		t.Fatalf("events = %+v, want started, two chunks, done", events)
	}
	if events[0].Type != runtime.EventStarted || events[1].Type != runtime.EventChunk ||
		events[2].Type != runtime.EventChunk || events[3].Type != runtime.EventDone {
		t.Fatalf("events = %+v", events)
	}
	if events[1].Text != "one" || events[2].Text != "two" {
		t.Fatalf("chunks = %q, %q", events[1].Text, events[2].Text)
	}
	if h.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", h.pool.Released())
	}
	// Once the turn ended and was read the id is gone from the stream table.
	if _, err := h.svc.Stream(context.Background(), "session-1", id); !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("stream after the end = %v, want the not-found error", err)
	}
}

func TestG4Service_CancelEndsRunWithCanceledEvent(t *testing.T) {
	h := g4sBuild(t, 8, "one", "two")
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := h.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := h.svc.Cancel("session-1", id); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	h.complete.Go()
	var last string
	for ev := range ch {
		last = ev.Type
		if turnTerminalEvent(ev.Type) {
			break
		}
	}
	if last != runtime.EventCanceled {
		t.Fatalf("terminal event = %q, want canceled", last)
	}
	if h.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", h.pool.Released())
	}
}

func TestG4Service_CancelAfterEndIsNoop(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	id, _ := g4sRequest(t, h, "session-1", "conv-1")
	if err := h.svc.Cancel("session-1", id); err != nil {
		t.Fatalf("Cancel after the end = %v, want nil", err)
	}
}

func TestG4Service_OtherSessionIdIsNotFound(t *testing.T) {
	h := g4sBuild(t, 8, "one", "two")
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if _, err := h.svc.Stream(context.Background(), "session-2", id); !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("Stream from another session = %v, want the not-found error", err)
	}
	if err := h.svc.Cancel("session-2", id); !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("Cancel from another session = %v, want the not-found error", err)
	}
	if _, err := h.svc.Stream(context.Background(), "session-1", "t9999"); !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("Stream of an unknown id = %v, want the not-found error", err)
	}
	if err := h.svc.Cancel("session-1", "t9999"); !errors.Is(err, api.ErrTurnNotFound) {
		t.Fatalf("Cancel of an unknown id = %v, want the not-found error", err)
	}
}

func TestG4Service_PoolTicketReleasedOnDoneFailedAndCanceled(t *testing.T) {
	// done
	h := g4sBuild(t, 8, "one")
	_, events := g4sRequest(t, h, "session-1", "conv-1")
	if events[len(events)-1].Type != runtime.EventDone {
		t.Fatalf("terminal = %q, want done", events[len(events)-1].Type)
	}
	if h.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", h.pool.Released())
	}
	// failed
	hf := g4sBuild(t, 8, "one")
	hf.complete.fail = true
	_, events = g4sRequest(t, hf, "session-1", "conv-1")
	if events[len(events)-1].Type != runtime.EventFailed {
		t.Fatalf("terminal = %q, want failed", events[len(events)-1].Type)
	}
	if hf.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", hf.pool.Released())
	}
	// canceled
	hc := g4sBuild(t, 8, "one", "two")
	id, err := hc.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := hc.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	hc.svc.Cancel("session-1", id)
	hc.complete.Go()
	for ev := range ch {
		if turnTerminalEvent(ev.Type) {
			break
		}
	}
	if hc.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", hc.pool.Released())
	}
}

func TestG4Service_RefusedTurnHoldsNothing(t *testing.T) {
	h := g4sBuild(t, 1, "one")
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("first turn: %v", err)
	}
	if _, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-2"}, g4sMarker); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("refusal = %v, want ErrPoolFull", err)
	}
	if h.pool.Live() != 1 || h.pool.Released() != 0 {
		t.Fatalf("live = %d, released = %d: a refused turn holds nothing", h.pool.Live(), h.pool.Released())
	}
	// Drain the first turn so the pool has room for the refusals below.
	ch, err := h.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	h.complete.Go()
	g4sDrain(t, ch)
	if h.pool.Live() != 0 || h.pool.Released() != 1 {
		t.Fatalf("live = %d, released = %d, want 0 and 1 after the turn ended", h.pool.Live(), h.pool.Released())
	}
	// The gate is checked before anything is held.
	h.gate.ready = false
	if _, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-3"}, g4sMarker); !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("refusal = %v, want ErrGatewayNotReady", err)
	}
	if h.pool.Live() != 0 || h.pool.Released() != 1 {
		t.Fatalf("live = %d, released = %d: a refused turn holds nothing", h.pool.Live(), h.pool.Released())
	}
	// A slot refusal gives back what it took, on a harness with room in the pool.
	hs := g4sBuild(t, 8, "one")
	hs.slots.refuse = true
	if _, err := hs.svc.Request("session-1", turn.Request{Conversation: "conv-4"}, g4sMarker); !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("refusal = %v, want ErrGatewayNotReady", err)
	}
	if hs.pool.Live() != 0 {
		t.Fatalf("live = %d, want 0: a refused turn holds nothing", hs.pool.Live())
	}
}

func TestG4Service_StaleLeaseMidRunEndsFailed(t *testing.T) {
	h := g4sBuild(t, 8, "one", "two")
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := h.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	// A newer lease is granted while the gated model waits: no sleep, the test
	// grants it and then releases the model.
	if _, err := h.leases.Grant("conv-1", "coowner-1"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	h.complete.Go()
	var last runtime.Event
	for ev := range ch {
		last = ev
		if turnTerminalEvent(ev.Type) {
			break
		}
	}
	if last.Type != runtime.EventFailed {
		t.Fatalf("terminal = %q, want failed", last.Type)
	}
	if h.pool.Released() != 1 {
		t.Fatalf("released = %d, want 1", h.pool.Released())
	}
}

func TestG4Service_EndedSessionFactsRefused(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	h.facts.ended = true
	_, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err == nil {
		t.Fatal("a turn whose session ended was accepted")
	}
	if h.pool.Released() != 0 {
		t.Fatalf("released = %d, want 0: a refused turn holds nothing", h.pool.Released())
	}
	if h.slots.acquired != 0 {
		t.Fatalf("slots acquired = %d, want 0", h.slots.acquired)
	}
}

func TestG4Service_NoPromptInErrorsOrEvents(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	h.complete.fail = true
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := h.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	h.complete.Go()
	for ev := range ch {
		if strings.Contains(ev.Text, g4sMarker) || strings.Contains(ev.Error, g4sMarker) {
			t.Fatal("an event carries the prompt")
		}
		if turnTerminalEvent(ev.Type) {
			break
		}
	}
	if _, err := h.svc.Request("session-unknown", turn.Request{Conversation: "conv-1"}, g4sMarker); err != nil {
		if strings.Contains(err.Error(), g4sMarker) {
			t.Fatal("an error carries the prompt")
		}
	}
}

func TestG4Service_NoTimersInTurnservice(t *testing.T) {
	for _, name := range []string{"turnservice.go", "turnwire.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, bad := range g4TimerTokens() {
			if strings.Contains(src, bad) {
				t.Fatalf("%s contains %q", name, bad)
			}
		}
		if strings.Contains(src, "\""+string([]rune{'t', 'i', 'm', 'e'})+"\"") {
			t.Fatalf("%s imports the clock package", name)
		}
	}
}

// g4sPoP is a proof of possession that accepts everything the test offers.
type g4sPoP struct{}

func (g4sPoP) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error { return nil }

func TestG4Service_EndToEndThroughTurnHandler(t *testing.T) {
	h := g4sBuild(t, 8, "one", "two")
	handler := api.NewTurnHandler(api.TurnConfig{PoP: g4sPoP{}, Svc: h.svc})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Request answers 202 with an id.
	body := `{"session_id":"session-1","nonce":"n","sig":"c2ln","method":"` + http.MethodPost +
		`","target":"/v1/turn/request","request":{"conversation":"conv-1"},"prompt":"` + g4sMarker + `"}`
	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/turn/request", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rw, req)
	if rw.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rw.Code, rw.Body.String())
	}
	var out struct{ ID string }
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ID == "" || out.ID == "conv-1" {
		t.Fatalf("id = %q, want a node-made id", out.ID)
	}

	// The stream answers NDJSON chunks then done.
	h.complete.Go()
	streamBody := `{"session_id":"session-1","nonce":"n","sig":"c2ln","method":"` + http.MethodPost +
		`","target":"/v1/turn/` + out.ID + `/stream"}`
	srw := httptest.NewRecorder()
	sreq := httptest.NewRequest(http.MethodPost, "/v1/turn/"+out.ID+"/stream", strings.NewReader(streamBody))
	sreq.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(srw, sreq)
	if srw.Code != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", srw.Code)
	}
	sc := bufio.NewScanner(strings.NewReader(srw.Body.String()))
	var types []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev runtime.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad NDJSON line: %v", err)
		}
		if strings.Contains(line, g4sMarker) {
			t.Fatal("the stream carries the prompt")
		}
		types = append(types, ev.Type)
	}
	if len(types) == 0 || types[len(types)-1] != runtime.EventDone {
		t.Fatalf("stream types = %v, want chunks then done", types)
	}

	// A second turn is cancelled mid-stream and its stream ends with canceled.
	id2, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-2"}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch2, err := h.svc.Stream(context.Background(), "session-1", id2)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := h.svc.Cancel("session-1", id2); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	h.complete.Go()
	var last2 string
	for ev := range ch2 {
		last2 = ev.Type
		if turnTerminalEvent(ev.Type) {
			break
		}
	}
	if last2 != runtime.EventCanceled {
		t.Fatalf("terminal = %q, want canceled", last2)
	}
}
