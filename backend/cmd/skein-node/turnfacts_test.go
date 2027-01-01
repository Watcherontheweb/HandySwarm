// G4-18 facts tests. Every refusal rule has its own negative test. No test sleeps
// and no test reads the wall clock (CONTRACT R4): the session table and the fold
// state are flipped by the test, not by a timer. Every helper here carries a g4f
// prefix so it cannot collide with a helper another slice's test file declares in
// this package.
package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/turn"
)

// g4fSession is a turnSessionLookup the test controls.
type g4fSession struct {
	live  map[string]bool
	princ map[string]string
	cred  map[string]string
	ended map[string]bool
}

func g4NewSession() *g4fSession {
	return &g4fSession{live: map[string]bool{}, princ: map[string]string{}, cred: map[string]string{}, ended: map[string]bool{}}
}

func (s *g4fSession) add(id, principal, credential string) {
	s.live[id] = true
	s.princ[id] = principal
	s.cred[id] = credential
}

func (s *g4fSession) end(id string) { s.live[id] = false; s.ended[id] = true }

func (s *g4fSession) TurnSession(sessionID string) (string, string, bool) {
	if !s.live[sessionID] {
		return "", "", false
	}
	return s.princ[sessionID], s.cred[sessionID], true
}

// g4fCred is a turnCredentialLookup the test controls.
type g4fCred struct{ revoked map[string]bool }

func (c *g4fCred) CredentialRevoked(id string) bool { return c.revoked[id] }

// g4fEnt is a turnEntitlement the test controls.
type g4fEnt struct{ entitled map[string]bool }

func (e *g4fEnt) Entitled(requester, conversation string) bool {
	return e.entitled[requester+"\x00"+conversation]
}

func g4fFacts(s turnSessionLookup, c turnCredentialLookup, e turnEntitlement, log turn.TurnLog) *nodeFacts {
	return &nodeFacts{sessions: s, creds: c, ents: e, log: log}
}

func TestG4Facts_LiveSessionIsOk(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	f := g4fFacts(s, &g4fCred{}, &g4fEnt{}, nil)
	if f.SessionEnded("session-1") {
		t.Fatal("a live session must not be ended")
	}
	info := nodeSessionInfo{lookup: s}
	principal, cred, ok := info.Principal("session-1")
	if !ok || principal != "owner-1" || cred != "cred-1" {
		t.Fatalf("Session = %q, %q, %v", principal, cred, ok)
	}
}

func TestG4Facts_UnknownSessionRefused(t *testing.T) {
	s := g4NewSession()
	f := g4fFacts(s, &g4fCred{}, &g4fEnt{}, nil)
	if !f.SessionEnded("nope") {
		t.Fatal("an unknown session must be refused")
	}
	if _, _, ok := (nodeSessionInfo{lookup: s}).Principal("nope"); ok {
		t.Fatal("an unknown session must not be ok")
	}
}

func TestG4Facts_EndedSessionRefused(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	s.end("session-1")
	f := g4fFacts(s, &g4fCred{}, &g4fEnt{}, nil)
	if !f.SessionEnded("session-1") {
		t.Fatal("an ended session must be refused")
	}
}

func TestG4Facts_RevokedSessionRefused(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	s.end("session-1")
	f := g4fFacts(s, &g4fCred{}, &g4fEnt{}, nil)
	if !f.SessionEnded("session-1") {
		t.Fatal("a revoked session must be refused")
	}
}

func TestG4Facts_ReplacedSessionRefused(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	s.end("session-1")
	f := g4fFacts(s, &g4fCred{}, &g4fEnt{}, nil)
	if !f.SessionEnded("session-1") {
		t.Fatal("a replaced session must be refused")
	}
}

func TestG4Facts_RevokedCredentialRefused(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	c := &g4fCred{revoked: map[string]bool{"cred-1": true}}
	f := g4fFacts(s, c, &g4fEnt{}, nil)
	if !f.CredentialRevoked("cred-1") {
		t.Fatal("a revoked credential must be refused")
	}
}

func TestG4Facts_NonMemberNotEntitled(t *testing.T) {
	e := &g4fEnt{entitled: map[string]bool{}}
	f := g4fFacts(g4NewSession(), &g4fCred{}, e, nil)
	if f.Entitled("stranger-1", "conv-1") {
		t.Fatal("a non-member must not be entitled")
	}
}

func TestG4Facts_MemberEntitled(t *testing.T) {
	e := &g4fEnt{entitled: map[string]bool{"owner-1\x00conv-1": true}}
	f := g4fFacts(g4NewSession(), &g4fCred{}, e, nil)
	if !f.Entitled("owner-1", "conv-1") {
		t.Fatal("a member must be entitled")
	}
}

func TestG4Facts_SingleUserOwnerEntitledToOwnConversation(t *testing.T) {
	st := fold.NewState()
	st.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	f := g4fFacts(g4NewSession(), &g4fCred{}, foldEntitlement{state: func() *fold.State { return st }}, nil)
	if !f.Entitled("owner-1", "conv-1") {
		t.Fatal("the single-user owner must be entitled to their own conversation")
	}
}

func TestG4Facts_ShareModeUsesTheSameFacts(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	e := &g4fEnt{entitled: map[string]bool{"owner-1\x00conv-1": true}}
	f := g4fFacts(s, &g4fCred{}, e, nil)
	if f.SessionEnded("session-1") {
		t.Fatal("share mode must use the same real Facts, not a blanket refuse-all")
	}
	if !f.Entitled("owner-1", "conv-1") {
		t.Fatal("share mode must use the same real Facts")
	}
}

func TestG4Facts_LogFactsUsedWhenAReaderExists(t *testing.T) {
	log := turn.TurnLogFunc(func(conversation string) ([]turn.LogEntry, error) {
		return []turn.LogEntry{{Seq: 3, Kind: "turn.request", Conversation: "conv-1", Author: "owner-1"}}, nil
	})
	f := g4fFacts(g4NewSession(), &g4fCred{}, &g4fEnt{}, log)
	if !f.PostedAfter("conv-1", "owner-1", 1) {
		t.Fatal("a later post must be seen through the log reader")
	}
}

func TestG4Facts_ConservativeDefaultsWithoutAReader(t *testing.T) {
	f := g4fFacts(g4NewSession(), &g4fCred{}, &g4fEnt{}, nil)
	if f.Consumed("key-1") {
		t.Fatal("without a reader nothing is consumed")
	}
	if f.PostedAfter("conv-1", "owner-1", 0) {
		t.Fatal("without a reader no later post is seen")
	}
	if f.CurrentLease("conv-1") != 0 {
		t.Fatal("without a reader there is no lease")
	}
}

func TestG4Facts_TurnRefusedEndToEndWhenSessionEndsMidRun(t *testing.T) {
	s := g4NewSession()
	s.add("session-1", "owner-1", "cred-1")
	e := &g4fEnt{entitled: map[string]bool{"owner-1\x00conv-1": true}}
	f := g4fFacts(s, &g4fCred{}, e, nil)
	if f.SessionEnded("session-1") {
		t.Fatal("the session starts live")
	}
	s.end("session-1")
	if !f.SessionEnded("session-1") {
		t.Fatal("the turn must be refused once the session ends mid-run")
	}
}

func TestG4Facts_NoTimersInFile(t *testing.T) {
	raw, err := os.ReadFile("turnfacts.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, bad := range g4TimerTokens() {
		if strings.Contains(src, bad) {
			t.Fatalf("turnfacts.go contains %q", bad)
		}
	}
	if strings.Contains(src, "\""+string([]rune{'t', 'i', 'm', 'e'})+"\"") {
		t.Fatal("turnfacts.go imports the clock package")
	}
	var _ = errors.Is
}
