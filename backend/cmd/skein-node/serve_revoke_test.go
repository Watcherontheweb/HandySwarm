package main

import (
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
)

type rcInner struct {
	pos uint64
	err error
}

func (c *rcInner) Commit(entry.Entry) (string, uint64, error) {
	if c.err != nil {
		return "", 0, c.err
	}
	c.pos++
	return "h", c.pos, nil
}
func (c *rcInner) State() *fold.State { return nil }

type rcRevoker struct {
	sessions   []string
	principals []string
}

func (r *rcRevoker) ApplyRevocation(p string, all bool) error {
	r.principals = append(r.principals, p)
	return nil
}
func (r *rcRevoker) RevokeSession(id string) error { r.sessions = append(r.sessions, id); return nil }

func rcEntry(t *testing.T, kind string, body any) entry.Entry {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return entry.Entry{Kind: kind, Body: b}
}

// G2-47a in serve: a committed revocation ends the live sessions it names; other kinds and refused commits end none.
func TestG2Serve_CommittedRevocationsEndLiveSessions(t *testing.T) {
	rev := &rcRevoker{}
	inner := &rcInner{}
	c := &revokingCommitter{inner: inner, bridge: session.NewBridge(rev)}
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevoke, fold.SessionRevokeBody{SessionID: "s1"})); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevokeAll, fold.SessionRevokeAllBody{Principal: "p1"})); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Commit(rcEntry(t, fold.KindOnboardingOffer, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	inner.err = errors.New("refused")
	if _, _, err := c.Commit(rcEntry(t, fold.KindSessionRevoke, fold.SessionRevokeBody{SessionID: "s2"})); err == nil {
		t.Fatal("a refused commit reported success")
	}
	if len(rev.sessions) != 1 || rev.sessions[0] != "s1" || len(rev.principals) != 1 || rev.principals[0] != "p1" {
		t.Fatalf("sessions %v principals %v", rev.sessions, rev.principals)
	}
}
