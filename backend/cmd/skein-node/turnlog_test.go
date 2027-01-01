package main

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/convlog"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
)

func g4lRequest(conv, requester string, lease uint64, key string) turn.Request {
	return turn.Request{Conversation: conv, Requester: requester, SessionID: "session-1", CredentialID: "cred-1",
		LeaseToken: lease, IdempotencyKey: key}
}

func g4lNote(t *testing.T, l *nodeTurnLog, r turn.Request) uint64 {
	t.Helper()
	seq, err := l.NoteTurnRequest(r)
	if err != nil {
		t.Fatalf("NoteTurnRequest: %v", err)
	}
	return seq
}

func TestG4Log_NotConsumedBefore(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	lf := turn.NewLogFacts(l, nil, nil, nil)
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-1"))
	if lf.Consumed("key-1") {
		t.Fatal("a key is consumed by its request alone")
	}
}

func TestG4Log_ConsumedAfterTurnConsumedEntry(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	lf := turn.NewLogFacts(l, nil, nil, nil)
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-1"))
	if err := l.NoteTurnConsumed("conv-1", "key-1"); err != nil {
		t.Fatal(err)
	}
	if !lf.Consumed("key-1") {
		t.Fatal("the consumed key is not consumed")
	}
	if lf.Consumed("key-2") {
		t.Fatal("another key reads as consumed")
	}
}

func TestG4Log_PostedAfterSeesALaterPost(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	lf := turn.NewLogFacts(l, nil, nil, nil)
	first := g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-1"))
	if lf.PostedAfter("conv-1", "owner-1", first) {
		t.Fatal("a request is superseded by itself")
	}
	second := g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-2"))
	if second <= first {
		t.Fatalf("positions do not grow: %d then %d", first, second)
	}
	if !lf.PostedAfter("conv-1", "owner-1", first) {
		t.Fatal("a later post by the same person is not seen")
	}
	if lf.PostedAfter("conv-1", "owner-1", second) {
		t.Fatal("the latest request reads as superseded")
	}
	if lf.PostedAfter("conv-1", "owner-2", first) || lf.PostedAfter("conv-2", "owner-1", first) {
		t.Fatal("a post by another person or in another conversation supersedes")
	}
}

func TestG4Log_CurrentLeaseFromTheLog(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	lf := turn.NewLogFacts(l, nil, nil, nil)
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 2, "key-1"))
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 5, "key-2"))
	g4lNote(t, l, g4lRequest("conv-2", "owner-1", 9, "key-3"))
	if got := lf.CurrentLease("conv-1"); got != 5 {
		t.Fatalf("lease = %d, want 5", got)
	}
	if got := lf.CurrentLease("conv-3"); got != 0 {
		t.Fatalf("a conversation with no entries has lease %d", got)
	}
}

func TestG4Log_EmptyConversationReadsAll(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-1"))
	g4lNote(t, l, g4lRequest("conv-2", "owner-1", 1, "key-2"))
	all, err := l.Entries("")
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	one, err := l.Entries("conv-2")
	if err != nil || len(one) != 1 || one[0].Conversation != "conv-2" {
		t.Fatalf("one: %+v %v", one, err)
	}
}

func TestG4Log_ASessionRequestWithoutAConversationIsNotWritten(t *testing.T) {
	l := newNodeTurnLog(newConvLog())
	if _, err := l.NoteTurnRequest(g4lRequest("", "owner-1", 1, "key-1")); err == nil {
		t.Fatal("an entry with no conversation was written")
	}
	if err := l.NoteTurnConsumed("", "key-1"); err == nil {
		t.Fatal("a consumed marker with no conversation was written")
	}
}

type g4lBrokenLog struct{}

func (g4lBrokenLog) TurnEntries(string) ([]turn.LogEntry, error)    { return nil, errors.New("broken") }
func (g4lBrokenLog) AppendTurnRequest(turn.Request) (uint64, error) { return 0, errors.New("broken") }
func (g4lBrokenLog) AppendTurnConsumed(string, string) error        { return errors.New("broken") }

// A log that cannot be read refuses; it never reads as an empty log that permits.
func TestG4Log_ReaderErrorIsConservative(t *testing.T) {
	l := newNodeTurnLog(g4lBrokenLog{})
	if _, err := l.Entries("conv-1"); err == nil {
		t.Fatal("a broken log read as empty")
	}
	f := &nodeFacts{log: l}
	if !f.Consumed("key-1") || !f.PostedAfter("conv-1", "owner-1", 0) || f.CurrentLease("conv-1") != math.MaxUint64 {
		t.Fatal("a log that cannot be read permits")
	}
	var none *nodeFacts
	if none.logUnreadable() {
		t.Fatal("no facts reads as unreadable")
	}
}

func TestG4Log_NoPlaintextInEntries(t *testing.T) {
	log := newConvLog()
	l := newNodeTurnLog(log)
	g4lNote(t, l, g4lRequest("conv-1", "owner-1", 1, "key-1"))
	if err := l.NoteTurnConsumed("conv-1", "key-1"); err != nil {
		t.Fatal(err)
	}
	entries, _ := l.Entries("")
	for _, e := range entries {
		switch e.Kind {
		case convlog.KindTurnRequest:
			if _, err := convlog.DecodeTurnRequest(e.Body); err != nil {
				t.Fatalf("request body: %v", err)
			}
		case convlog.KindTurnConsumed:
			if _, err := convlog.DecodeTurnConsumed(e.Body); err != nil {
				t.Fatalf("consumed body: %v", err)
			}
		default:
			t.Fatalf("unexpected kind %q", e.Kind)
		}
	}
}

// g4lServe wires the harness's service to a real turn log and real log facts over fakes for the authority views.
type g4lViews struct{}

func (g4lViews) TurnSession(string) (string, string, bool) { return "owner-1", "cred-1", true }
func (g4lViews) CredentialRevoked(string) bool             { return false }
func (g4lViews) Entitled(string, string) bool              { return true }

func g4lServe(t *testing.T, chunks ...string) (*g4sHarness, *nodeTurnLog) {
	t.Helper()
	h := g4sBuild(t, 8, chunks...)
	h.svc.sessions = nodeSessionInfo{lookup: g4lViews{}}
	h.svc.facts = &nodeFacts{sessions: g4lViews{}, creds: g4lViews{}, ents: g4lViews{}}
	l := newNodeTurnLog(newConvLog())
	useTurnLog(&turnWiring{svc: h.svc}, l)
	return h, l
}

// The service writes the request when it accepts it and the consumed marker when the turn ends, and a turn does not
// supersede itself.
func TestG4Log_ServiceWritesRequestAndConsumed(t *testing.T) {
	h, l := g4lServe(t, "one", "two")
	_, evs := g4sRequest(t, h, "session-1", "conv-1")
	if last := evs[len(evs)-1]; last.Type != runtime.EventDone {
		t.Fatalf("the turn ended %q, not done", last.Type)
	}
	entries, _ := l.Entries("conv-1")
	if len(entries) != 2 || entries[0].Kind != convlog.KindTurnRequest || entries[1].Kind != convlog.KindTurnConsumed {
		t.Fatalf("log after one turn: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(string(e.Body), g4sMarker) {
			t.Fatal("the prompt is in a log entry")
		}
	}
	// A second turn in the same conversation runs: the first one's entry does not make it stale.
	_, evs = g4sRequest(t, h, "session-1", "conv-1")
	if last := evs[len(evs)-1]; last.Type != runtime.EventDone {
		t.Fatalf("the second turn ended %q, not done", last.Type)
	}
}

// A newer request by the same person supersedes the one still running.
func TestG4Log_NewerRequestSupersedesTheRunningOne(t *testing.T) {
	h, _ := g4lServe(t, "one", "two")
	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := h.svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker); err != nil {
		t.Fatalf("the newer request: %v", err)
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
		t.Fatalf("the superseded turn ended %q, want failed", last.Type)
	}
}

func TestG4Log_TurnRefusedWhenLeaseIsStale(t *testing.T) {
	h, l := g4lServe(t, "one")
	// The log has seen a newer lease than the table hands out: the request carries the older token.
	g4lNote(t, l, g4lRequest("conv-1", "owner-9", 7, "key-old"))
	_, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if !errors.Is(err, turn.ErrLeaseSuperseded) {
		t.Fatalf("got %v, want a superseded lease", err)
	}
	if h.pool.Live() != 0 {
		t.Fatal("a refused turn holds a pool ticket")
	}
}

func TestG4Log_AnUnwritableLogRefusesTheTurn(t *testing.T) {
	h, _ := g4lServe(t, "one")
	h.svc.log = newNodeTurnLog(g4lBrokenLog{})
	if _, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker); err == nil {
		t.Fatal("a turn ran although its request could not be logged")
	}
	if h.pool.Live() != 0 {
		t.Fatal("a refused turn holds a pool ticket")
	}
}

func TestG4Log_NoTimersInFile(t *testing.T) {
	raw, err := os.ReadFile("turnlog.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range g4TimerTokens() {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("turnlog.go contains %q", bad)
		}
	}
	if strings.Contains(string(raw), "\""+string([]rune{'t', 'i', 'm', 'e'})+"\"") {
		t.Fatal("turnlog.go imports the clock package")
	}
}
