package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/turn"
)

func g4rRefusal(t *testing.T, err error) (int, string) {
	t.Helper()
	var tr api.TurnRefusal
	if !errors.As(err, &tr) {
		t.Fatalf("the refusal carries no status and code: %v", err)
	}
	if strings.Contains(tr.TurnCode(), " ") {
		t.Fatalf("the code is not a fixed word: %q", tr.TurnCode())
	}
	return tr.TurnStatus(), tr.TurnCode()
}

func TestG4Refusal_GatewayNotReady(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	h.gate.ready = false
	_, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("got %v", err)
	}
	if st, code := g4rRefusal(t, err); st != http.StatusServiceUnavailable || code != "gateway_not_ready" {
		t.Fatalf("got %d %q", st, code)
	}
}

func TestG4Refusal_TurnsOff(t *testing.T) {
	h := g4sBuild(t, 8, "one")
	h.svc.wiring.socket = ""
	_, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if !errors.Is(err, ErrTurnsOff) {
		t.Fatalf("got %v", err)
	}
	if st, code := g4rRefusal(t, err); st != http.StatusServiceUnavailable || code != "turns_off" {
		t.Fatalf("got %d %q", st, code)
	}
}

func TestG4Refusal_PoolFull(t *testing.T) {
	h := g4sBuild(t, 0, "one")
	_, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, g4sMarker)
	if !errors.Is(err, ErrPoolFull) {
		t.Fatalf("got %v", err)
	}
	if st, code := g4rRefusal(t, err); st != http.StatusTooManyRequests || code != "pool_full" {
		t.Fatalf("got %d %q", st, code)
	}
}
