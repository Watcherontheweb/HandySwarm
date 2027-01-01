package main

// G5-27b: the turn stream tells the page when a tool check of its session answered "card".
//
// When /v1/tool/check stores a new proposal, every open turn of the session that asked gets one "card" event on its
// stream. The page reads the open proposals again when it sees it, so a new approval card appears without reopening
// the chat. The event carries only its type: no proposal id, argument, path or agent name.
//
// Nothing here waits, polls or reads a clock: a turn's card queue is bounded and a card that finds it full is
// dropped, since the page reads the whole list when the turn ends.

import (
	"sync"

	"skeinworks/shim/internal/node/runtime"
)

// EventCard is the stream event that says a new tool proposal is waiting for the person.
const EventCard = "card"

// turnCardQueue is how many card events one turn can hold before the stream reads them.
const turnCardQueue = 16

// turnCardSources are the turn services that can carry card events. Services add themselves when built.
var (
	turnCardMu      sync.Mutex
	turnCardSources []*turnService
)

func (s *turnService) carryCards() {
	turnCardMu.Lock()
	defer turnCardMu.Unlock()
	for _, o := range turnCardSources {
		if o == s {
			return
		}
	}
	turnCardSources = append(turnCardSources, s)
}

// notifyToolCard queues one card event on every open turn of sessionID.
func notifyToolCard(sessionID string) {
	if sessionID == "" {
		return
	}
	turnCardMu.Lock()
	sources := append([]*turnService(nil), turnCardSources...)
	turnCardMu.Unlock()
	for _, s := range sources {
		s.mu.Lock()
		runs := make([]*turnRun, 0, len(s.ids))
		for _, tr := range s.ids {
			if tr.session == sessionID && tr.cards != nil {
				runs = append(runs, tr)
			}
		}
		s.mu.Unlock()
		for _, tr := range runs {
			select {
			case tr.cards <- runtime.Event{Type: EventCard}:
			default:
			}
		}
	}
}
