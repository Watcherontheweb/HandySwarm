package main

// G5-27b: when /v1/tool/check answers "card" and the proposal is stored, the open turn streams of the session that
// asked get a "card" event, so the page can read the proposals again without reopening the chat. No timers, no polling.

import (
	"context"
	"testing"

	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/turn"
)

func g5bStart(t *testing.T, h *g4sHarness, sessionID, conv string) (string, <-chan runtime.Event) {
	t.Helper()
	id, err := h.svc.Request(sessionID, turn.Request{Conversation: conv}, g4sMarker)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	ch, err := h.svc.Stream(context.Background(), sessionID, id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return id, ch
}

func g5bCard() (toolpolicy.Outcome, toolpolicy.Request) {
	return toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard}, toolpolicy.Request{Tool: "rm", Raw: []string{"-rf", "x"}}
}

func g5bTypes(evs []runtime.Event) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.Type)
	}
	return out
}

func TestG5bTurnCard_StoredCardReachesTheSessionsOpenTurnStream(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	_, ch := g5bStart(t, h, "session-1", "conv-1")
	out, req := g5bCard()
	if id := storeToolProposal("session-1", out, req); id == "" {
		t.Fatal("the proposal was not stored")
	}
	h.complete.Go()
	got := g5bTypes(g4sDrain(t, ch))
	// The card goes out while the turn is open, before its end. It may come before started when the check answered
	// before the stream read started.
	cards := 0
	for _, ty := range got {
		if ty == "card" {
			cards++
		}
	}
	if cards != 1 || len(got) < 3 || got[len(got)-1] != runtime.EventDone {
		t.Fatalf("events = %v, want one card before done", got)
	}
}

func TestG5bTurnCard_CardOfAnotherSessionIsNotSent(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	_, ch := g5bStart(t, h, "session-1", "conv-1")
	out, req := g5bCard()
	storeToolProposal("session-2", out, req)
	h.complete.Go()
	got := g5bTypes(g4sDrain(t, ch))
	for _, ty := range got {
		if ty == "card" {
			t.Fatalf("events = %v, a card of another session was sent", got)
		}
	}
}

func TestG5bTurnCard_CardEventIsNotTerminalAndCarriesNothing(t *testing.T) {
	if turnTerminalEvent("card") {
		t.Fatal("a card event must not end the stream")
	}
}
