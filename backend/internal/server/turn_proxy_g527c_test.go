package server

// G5-27b follow-up: the GUI proxy lets the type-only "card" event through and does not end the stream on it.

import "testing"

func TestG5bTurnProxy_CardEventIsKnownAndNotTerminal(t *testing.T) {
	if !turnKnown("card") {
		t.Fatal("the proxy must let a card event through")
	}
	if turnTerminal("card") {
		t.Fatal("a card event must not end the stream")
	}
	if turnKnown("shell") {
		t.Fatal("an unknown type must still end the stream")
	}
}
