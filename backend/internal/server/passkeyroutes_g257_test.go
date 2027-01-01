package server

import (
	"testing"
)

// G2-57 passkey sign-in tests. G3-55m retired the users mirror feed: there is no catch-up option any more, so the
// only behaviour left for a principal the GUI database does not know is the waiting answer. Synthetic ids only.
// The sign-in tests below assert that no session is made for an unknown principal.

// begunIDs copies the session ids the fake node was asked to begin.
func (p *pkEnv) begunIDs() []string {
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	return append([]string(nil), p.fake.begins...)
}

// TestG2PasskeyRoutes_UnknownPrincipalStaysWaiting: a sign-in whose certificate names a principal the GUI database
// has no Human user for is answered as waiting, makes no session and never asks the node to begin one. A refusal
// stays a refusal.
func TestG2PasskeyRoutes_UnknownPrincipalStaysWaiting(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("owner-1", key, false)
	for i := 0; i < 2; i++ {
		_, m, r := p.result(jar, "")
		if m["signed_in"] != false || m["state"] != "waiting" {
			t.Fatalf("call %d: %v", i, m)
		}
		if r.cookies[cookieSession] != nil {
			t.Fatalf("call %d: a session was made", i)
		}
	}
	if b := p.begunIDs(); len(b) != 0 {
		t.Fatalf("the node was asked to begin %d sessions", len(b))
	}
}
