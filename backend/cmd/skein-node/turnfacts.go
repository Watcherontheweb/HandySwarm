// G4-18: the turn service's Facts and SessionInfo answered from the node's real
// state. nodeFacts reads the node's session table for the signing session and
// credential, the node's authority state (the fold state the node already holds
// for pending changes and sessions) for revocation and entitlement, and the
// conversation log through turn.LogFacts when a log reader is available.
//
// Nothing in this file waits: no timer, no sleep, no clock read (CONTRACT R5).
// A clock may only take power away, so session expiry is read from the session
// table's own state and never computed here. No error string, log line or test
// carries a secret, a token or plaintext (CONTRACT 6).
package main

import (
	"math"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/turn"
)

// turnSessionLookup is the slice of the node's session table the turn wiring
// needs: the requester principal and credential id of a live, unexpired,
// unrevoked session. Anything else is not ok. The pending list reads the same
// session table for PendingPrincipal, so this is an adapter over that table and
// never a second session store.
type turnSessionLookup interface {
	TurnSession(sessionID string) (principal, credential string, ok bool)
}

// turnCredentialLookup answers whether a credential is revoked in the node's
// authority state.
type turnCredentialLookup interface {
	CredentialRevoked(id string) bool
}

// turnEntitlement answers whether a requester may read a conversation.
type turnEntitlement interface {
	Entitled(requester, conversation string) bool
}

// nodeFacts implements turn.Facts over small injected interfaces. The session
// and credential answers come from the node's session table and authority state;
// Consumed, PostedAfter and CurrentLease come from turn.LogFacts over the
// node's conversation log when a log reader is available.
type nodeFacts struct {
	sessions turnSessionLookup
	creds    turnCredentialLookup
	ents     turnEntitlement
	log      turn.TurnLog
}

var _ turn.Facts = (*nodeFacts)(nil)

// SessionEnded reports whether the signing session was revoked, replaced, ended
// or cut. A session the table does not hold, or holds as ended, is ended.
func (f *nodeFacts) SessionEnded(sessionID string) bool {
	if f == nil || f.sessions == nil || sessionID == "" {
		return true
	}
	_, _, ok := f.sessions.TurnSession(sessionID)
	return !ok
}

// CredentialRevoked reports whether the signing credential is revoked.
func (f *nodeFacts) CredentialRevoked(id string) bool {
	if f == nil || f.creds == nil || id == "" {
		return true
	}
	return f.creds.CredentialRevoked(id)
}

// Entitled reports whether the requester is a member of the conversation or the
// household rule the fold uses for who may read it.
func (f *nodeFacts) Entitled(requester, conversation string) bool {
	if f == nil || f.ents == nil || requester == "" || conversation == "" {
		return false
	}
	return f.ents.Entitled(requester, conversation)
}

// Consumed, PostedAfter and CurrentLease answer through turn.LogFacts over the
// node's conversation log when a log reader is available. Without a reader they
// keep the conservative defaults named in turn.LogFacts: nothing consumed, no
// later post, no lease.
//
// A log that is wired but cannot be read refuses (G4-22): turn.LogFacts treats a read error as "nothing found",
// which would permit, so nodeFacts asks the reader first and answers the refusing way on an error.
func (f *nodeFacts) Consumed(idempotencyKey string) bool {
	if f.logUnreadable() {
		return true
	}
	return f.logFacts().Consumed(idempotencyKey)
}

func (f *nodeFacts) PostedAfter(conversation, requester string, seq uint64) bool {
	if f.logUnreadable() {
		return true
	}
	return f.logFacts().PostedAfter(conversation, requester, seq)
}

func (f *nodeFacts) CurrentLease(conversation string) uint64 {
	if f.logUnreadable() {
		return math.MaxUint64
	}
	return f.logFacts().CurrentLease(conversation)
}

// logUnreadable reports a wired log reader that fails to read.
func (f *nodeFacts) logUnreadable() bool {
	if f == nil || f.log == nil {
		return false
	}
	_, err := f.log.Entries("")
	return err != nil
}

func (f *nodeFacts) logFacts() *turn.LogFacts {
	var log turn.TurnLog
	if f != nil {
		log = f.log
	}
	return turn.NewLogFacts(log, f.SessionEnded, f.CredentialRevoked, f.Entitled)
}

// nodeSessionInfo is the SessionInfo adapter over the node's real session table.
// It answers the requester principal and credential id of a live, unexpired,
// unrevoked session; anything else is not ok.
type nodeSessionInfo struct {
	lookup turnSessionLookup
}

// Principal answers from the session table.
func (n nodeSessionInfo) Principal(sessionID string) (string, string, bool) {
	if n.lookup == nil {
		return "", "", false
	}
	return n.lookup.TurnSession(sessionID)
}

// foldEntitlement is the household rule the fold uses for who may read a
// conversation. FLAG (slice flag 1): the fold has no per-conversation membership
// yet, so entitled means an active human principal of the household; in
// single-user mode that is the owner. When a per-conversation membership rule
// lands, this is the one place that changes.
type foldEntitlement struct{ state func() *fold.State }

func (e foldEntitlement) Entitled(requester, conversation string) bool {
	if e.state == nil || requester == "" || conversation == "" {
		return false
	}
	st := e.state()
	if st == nil {
		return false
	}
	p := st.Principals[requester]
	return p != nil && p.AccountType == fold.AccountHuman
}

// foldCredentialRevoked answers whether a credential is revoked in the fold.
type foldCredentialRevoked struct{ state func() *fold.State }

func (c foldCredentialRevoked) CredentialRevoked(id string) bool {
	if c.state == nil || id == "" {
		return true
	}
	st := c.state()
	if st == nil {
		return true
	}
	cr := st.Credentials[id]
	return cr != nil && cr.Status == fold.CredRevoked
}

var _ SessionInfo = nodeSessionInfo{}

// signInsTurnSessions is the turnSessionLookup over the node's real session table, the same table the signing
// proof of possession reads. FLAG (D118): a session certificate carries no credential id, so the session id
// stands in as the credential for the turn entry; a credential revocation ends the session through
// SignIns.ApplyRevocation, which SessionEnded sees, so nothing relies on the stand-in to refuse.
type signInsTurnSessions struct{ s *session.SignIns }

func (t signInsTurnSessions) TurnSession(sessionID string) (string, string, bool) {
	if t.s == nil || sessionID == "" {
		return "", "", false
	}
	principal, ok := t.s.SessionPrincipal(sessionID)
	if !ok {
		return "", "", false
	}
	return principal, sessionID, true
}

// useTurnLog gives the turn service the log it writes accepted and consumed turns to and the facts the log it
// reads them back from, so Consumed, PostedAfter and CurrentLease are real (G4-22). A nil log changes nothing.
func useTurnLog(w *turnWiring, log *nodeTurnLog) {
	if w == nil || w.svc == nil || log == nil {
		return
	}
	w.svc.log = log
	w.svc.head = log.Head
	if nf, ok := w.svc.facts.(*nodeFacts); ok {
		nf.log = log
	}
}

// useRealTurnState replaces the stand-in session and facts on the turn service with the node's real ones: the
// session table for who is asking and the fold state for revocation and entitlement. The log reader comes from
// useTurnLog; without it Consumed, PostedAfter and CurrentLease keep the conservative defaults of turn.LogFacts. Share
// mode and single-user mode use the same facts.
func useRealTurnState(w *turnWiring, sessions turnSessionLookup, state func() *fold.State) {
	if w == nil || w.svc == nil {
		return
	}
	nf := &nodeFacts{sessions: sessions, creds: foldCredentialRevoked{state: state}, ents: foldEntitlement{state: state}}
	w.svc.sessions = nodeSessionInfo{lookup: sessions}
	w.svc.facts = nf
}
