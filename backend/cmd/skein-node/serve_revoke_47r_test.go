package main

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
)

// G2-47R HIGH-1: one lock spans the commit and the bridge, so Apply order is position order.
type rcLockProbe struct {
	c          *revokingCommitter
	inner      uint64
	heldInside bool
	heldApply  bool
}

func (p *rcLockProbe) Commit(entry.Entry) (string, uint64, error) {
	p.inner++
	if p.c.mu.TryLock() {
		p.c.mu.Unlock()
	} else {
		p.heldInside = true
	}
	return "h", p.inner, nil
}
func (p *rcLockProbe) State() *fold.State { return nil }

type rcApplyProbe struct{ p *rcLockProbe }

func (a *rcApplyProbe) ApplyRevocation(string, bool) error {
	if a.p.c.mu.TryLock() {
		a.p.c.mu.Unlock()
	} else {
		a.p.heldApply = true
	}
	return nil
}
func (a *rcApplyProbe) RevokeSession(string) error { return nil }

func TestG2Serve47R_CommitAndApplyShareOneLock(t *testing.T) {
	p := &rcLockProbe{}
	c := &revokingCommitter{inner: p, bridge: session.NewBridge(&rcApplyProbe{p: p})}
	p.c = c
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevokeAll, fold.SessionRevokeAllBody{Principal: "p1"})); err != nil {
		t.Fatal(err)
	}
	if !p.heldInside || !p.heldApply {
		t.Fatalf("the commit and the bridge must run under one lock: inside commit %v, inside apply %v", p.heldInside, p.heldApply)
	}
}

// G2-47R HIGH-2: every committed entry advances the position new certificates are pinned at.
type rcNoter struct{ got []uint64 }

func (n *rcNoter) NoteFoldPos(pos uint64) { n.got = append(n.got, pos) }

func TestG2Serve47R_EveryCommitNotesTheNextFoldPosition(t *testing.T) {
	noter := &rcNoter{}
	c := &revokingCommitter{inner: &rcInner{}, noter: noter}
	if _, _, err := c.Commit(rcEntry(t, fold.KindOnboardingOffer, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevokeAll, fold.SessionRevokeAllBody{Principal: "p1"})); err != nil {
		t.Fatal(err)
	}
	// A certificate pinned now lands after the entry just committed, so a later revoke_all at its position or after ends it.
	if len(noter.got) != 2 || noter.got[0] != 2 || noter.got[1] != 3 {
		t.Fatalf("noted %v, want [2 3]", noter.got)
	}
	inner := &rcInner{err: errors.New("refused")}
	c2 := &revokingCommitter{inner: inner, noter: noter}
	if _, _, err := c2.Commit(rcEntry(t, fold.KindOnboardingOffer, map[string]string{})); err == nil {
		t.Fatal("refused commit reported success")
	}
	if len(noter.got) != 2 {
		t.Fatalf("a refused commit must not move the position, noted %v", noter.got)
	}
}

func TestG2Serve47R_NoteIsMadeBeforeTheBridgeRuns(t *testing.T) {
	var order []string
	noter := &orderNoter{order: &order}
	rev := &orderRevoker{order: &order}
	c := &revokingCommitter{inner: &rcInner{}, bridge: session.NewBridge(rev), noter: noter}
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevokeAll, fold.SessionRevokeAllBody{Principal: "p1"})); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "note" || order[1] != "apply" {
		t.Fatalf("order %v", order)
	}
}

type orderNoter struct{ order *[]string }

func (n *orderNoter) NoteFoldPos(uint64) { *n.order = append(*n.order, "note") }

type orderRevoker struct{ order *[]string }

func (r *orderRevoker) ApplyRevocation(string, bool) error {
	*r.order = append(*r.order, "apply")
	return nil
}
func (r *orderRevoker) RevokeSession(string) error { return nil }

// The pinned position convention against the real fold rule: a revoke_all folded at position 5 ends a certificate
// pinned for position 5 or earlier and leaves one pinned for position 6 (issued after it) alone; no fold fails closed.
func TestG2Serve47R_FoldRevocationsConvention(t *testing.T) {
	st := &fold.State{RevokedSessions: map[string]string{}, SessionsRevokedAt: map[string]uint64{"p1": 5}}
	f := foldRevocations{state: func() *fold.State { return st }}
	if !f.SessionRevoked("p1", "s", 5) || !f.SessionRevoked("p1", "s", 1) {
		t.Fatal("a certificate pinned at or before the revoke_all must be revoked")
	}
	if f.SessionRevoked("p1", "s", 6) || f.SessionRevoked("p2", "s", 1) {
		t.Fatal("a certificate pinned after the revoke_all, or another principal's, must stay live")
	}
	none := foldRevocations{state: func() *fold.State { return nil }}
	if !none.SessionRevoked("p1", "s", 6) {
		t.Fatal("with no fold to ask the answer must be revoked")
	}
}
