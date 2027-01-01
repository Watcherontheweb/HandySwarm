package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

// G2-39aR2 (M2): the node's proof endpoint has no client-node field, so the shim binds every proved request and the
// websocket to the device the session signed in on: the resolved peer must be the session's client peer. A mismatch
// is refused with the idle-lock paths' answer (403) before the node is asked, so no nonce is spent, and it never ends
// the session.

func TestG239aR2_ProvedRequestFromAnotherDeviceIsRefusedBeforeTheNode(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	h := p.proof(sid, key, "GET", "/api/jobs")
	p.fake.mu.Lock()
	before := len(p.fake.verifyMethods)
	p.fake.mu.Unlock()
	r := p.req("GET", "/api/jobs", nil, pkReq{addr: pkAddrOther, cookies: jar, headers: h})
	if r.status != http.StatusForbidden {
		t.Fatalf("other device: %d %s", r.status, r.body)
	}
	p.fake.mu.Lock()
	after := len(p.fake.verifyMethods)
	p.fake.mu.Unlock()
	if after != before || p.row(sid) == nil {
		t.Fatalf("the node was asked (%d -> %d) or the row ended (%v)", before, after, p.row(sid))
	}
	// the same proof still works from the device that signed in: its nonce was not spent
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: h}); r.status != 200 {
		t.Fatalf("own device: %d %s", r.status, r.body)
	}
}

func TestG239aR2_NonceIsNotIssuedToAnotherDevice(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok, _ := p.signIn("u-owner", pkKey(1), false)
	p.fake.mu.Lock()
	before := p.fake.ctr
	p.fake.mu.Unlock()
	if r := p.req("GET", "/api/auth/pop-nonce", nil, pkReq{addr: pkAddrOther, cookies: map[string]string{cookieSession: tok}}); r.status != http.StatusForbidden {
		t.Fatalf("%d %s", r.status, r.body)
	}
	p.fake.mu.Lock()
	after := p.fake.ctr
	p.fake.mu.Unlock()
	if after != before {
		t.Fatal("a nonce was issued")
	}
}

func TestG239aR2_WebsocketFromAnotherDeviceIsRefused(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok, sid := p.signIn("u-owner", pkKey(1), false)
	h := http.Header{}
	h.Set("Origin", p.origin)
	h.Set("Cookie", cookieSession+"="+tok)
	h.Set("X-Forwarded-For", pkAddrOther)
	conn, resp, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(p.ts.URL, "http")+"/ws", &websocket.DialOptions{HTTPHeader: h})
	if err == nil {
		conn.CloseNow()
		t.Fatal("the upgrade succeeded from another device")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("response %v, err %v", resp, err)
	}
	if p.row(sid) == nil {
		t.Fatal("the row ended")
	}
}

// Without a resolved peer (a listener with no peer identity layer) a passkey session cannot be used at all.
func TestG239aR2_NoPeerNoPasskeySession(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	h := p.proof(sid, key, "GET", "/api/jobs")
	r := p.req("GET", "/api/jobs", nil, pkReq{addr: "-", cookies: map[string]string{cookieSession: tok}, headers: h})
	// addr "-" sends no forwarded-for: the peer layer itself refuses it (403) before any handler.
	if r.status != http.StatusForbidden {
		t.Fatalf("%d %s", r.status, r.body)
	}
	_ = context.Background()
}
