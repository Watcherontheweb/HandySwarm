package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/coder/websocket"
)

// G2-39aR2 (M1): a session the node no longer has (it restarted, or ended it) is an ended session for the GUI: the row
// is cleared and the answer is the one every ended session gets (401 "Session ended", session cookie cleared). Never
// 503. These run the real socket client against a node that has forgotten every session.

// forgetful signs in through the fake node, then points the server at a real client whose node knows no session.
func forgetful(t *testing.T) (*pkEnv, string, string) {
	t.Helper()
	p := newPKEnv(t, true, nil)
	tok, sid := p.signIn("u-owner", pkKey(1), false)
	c, _ := reloadClient(t, unknownSession)
	p.srv.opt.Passkey = c
	return p, tok, sid
}

func endedAnswer(t *testing.T, p *pkEnv, sid string, r pkResp) {
	t.Helper()
	var e struct{ Error string }
	_ = json.Unmarshal(r.body, &e)
	if r.status != http.StatusUnauthorized || e.Error != "Session ended" {
		t.Fatalf("status %d body %s, want 401 Session ended", r.status, r.body)
	}
	if c := r.cookies[cookieSession]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("session cookie not cleared: %+v", c)
	}
	if p.row(sid) != nil {
		t.Fatal("the row was kept")
	}
}

func TestG239aR2_ProofForAForgottenSessionEndsIt(t *testing.T) {
	p, tok, sid := forgetful(t)
	h := map[string]string{"X-Skein-Pop-Nonce": "pop-nonce-0001", "X-Skein-Pop-Sig": b64u(make([]byte, 64))}
	endedAnswer(t, p, sid, p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok}, headers: h}))
}

func TestG239aR2_NonceForAForgottenSessionEndsIt(t *testing.T) {
	p, tok, sid := forgetful(t)
	endedAnswer(t, p, sid, p.req("GET", "/api/auth/pop-nonce", nil, pkReq{cookies: map[string]string{cookieSession: tok}}))
}

func TestG239aR2_SignOutAfterANodeRestartSucceeds(t *testing.T) {
	p, tok, sid := forgetful(t)
	r := p.req("POST", "/api/auth/logout", map[string]string{}, pkReq{cookies: map[string]string{cookieSession: tok}})
	if r.status != http.StatusOK || p.row(sid) != nil {
		t.Fatalf("logout: %d %s, row %v", r.status, r.body, p.row(sid))
	}
}

func TestG239aR2_WebsocketOfAForgottenSessionIsEnded(t *testing.T) {
	p, tok, sid := forgetful(t)
	c := p.dialWS(tok)
	wsSend(t, c, map[string]string{"t": "pop_nonce"})
	wsClosedWith(t, c, websocket.StatusPolicyViolation)
	if p.row(sid) != nil {
		t.Fatal("the row was kept")
	}
}

// A node that is down is still a 503 and keeps the session: only "the node has no such session" ends one.
func TestG239aR2_ADownNodeStillAnswers503AndKeepsTheRow(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok, sid := p.signIn("u-owner", pkKey(1), false)
	p.srv.opt.Passkey = NewClient("/nonexistent/node.sock")
	h := map[string]string{"X-Skein-Pop-Nonce": "n", "X-Skein-Pop-Sig": b64u(make([]byte, 64))}
	r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok}, headers: h})
	if r.status != http.StatusServiceUnavailable || p.row(sid) == nil {
		t.Fatalf("status %d, row %v", r.status, p.row(sid))
	}
}
