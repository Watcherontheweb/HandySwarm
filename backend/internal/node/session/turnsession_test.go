package session

import "testing"

// A table with no sessions refuses every id, and the accessor never creates one.
func TestG4SessionPrincipal_UnknownSessionRefused(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	for _, id := range []string{"", "nope"} {
		if p, ok := s.SessionPrincipal(id); ok || p != "" {
			t.Fatalf("session %q must be refused, got %q %v", id, p, ok)
		}
	}
	if len(s.sessions) != 0 {
		t.Fatal("the accessor must not create a session")
	}
}

// A held, live session answers its principal; an ended one is refused.
func TestG4SessionPrincipal_LiveAndEnded(t *testing.T) {
	s := NewSignIns(SignInsConfig{Clock: func() int64 { return 1000 }})
	s.sessions["s1"] = &sessionRecord{id: "s1", cert: Certificate{SessionID: "s1", Principal: "p1"}, shared: true, lastActiveMs: 1000}
	if p, ok := s.SessionPrincipal("s1"); !ok || p != "p1" {
		t.Fatalf("a live session must answer its principal, got %q %v", p, ok)
	}
	s.sessions["s1"].ended = true
	if _, ok := s.SessionPrincipal("s1"); ok {
		t.Fatal("an ended session must be refused")
	}
}
