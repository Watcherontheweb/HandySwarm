package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/node/session"
)

// ---------------------------------------------------------------- HTTP

func TestG2PasskeyPoP_HTTPRefusalsReachNoHandler(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	get := func(h map[string]string) pkResp {
		return p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: h})
	}

	replayed := p.proof(sid, key, "GET", "/api/jobs")
	if r := get(replayed); r.status != 200 {
		t.Fatalf("a good proof: %d %s", r.status, r.body)
	}
	cases := map[string]map[string]string{
		"no headers":     nil,
		"bad signature":  func() map[string]string { h := p.proof(sid, pkKey(9), "GET", "/api/jobs"); return h }(),
		"other path":     p.proof(sid, key, "GET", "/api/workers/health"),
		"other method":   p.proof(sid, key, "POST", "/api/jobs"),
		"replayed nonce": replayed,
		"malformed sig":  {"X-Skein-Pop-Nonce": "pop-nonce-x", "X-Skein-Pop-Sig": "***"},
	}
	before, _, _ := p.fake.counts()
	for name, h := range cases {
		r := get(h)
		if r.status != http.StatusUnauthorized || strings.Contains(string(r.body), "jobs\"") {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		var e struct{ Error string }
		json.Unmarshal(r.body, &e)
		if e.Error != "Proof of possession failed" {
			t.Errorf("%s: error %q", name, e.Error)
		}
	}
	if after, _, _ := p.fake.counts(); after != before {
		t.Fatalf("Touch called on a refused proof (%d -> %d)", before, after)
	}
	if p.row(sid) == nil {
		t.Fatal("a refused proof ended the session")
	}
}

func TestG2PasskeyPoP_GoodProofTouchesOnce(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok}, headers: p.proof(sid, key, "GET", "/api/jobs")})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if touches, _, _ := p.fake.counts(); touches != 1 {
		t.Fatalf("Touch called %d times", touches)
	}
}

func TestG2PasskeyPoP_NodeErrorsFailClosed(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	h := p.proof(sid, key, "GET", "/api/jobs")
	p.fake.verifyErr = errors.New("node down")
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: h}); r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "jobs\"") {
		t.Fatalf("verify error: %d", r.status)
	}
	p.fake.verifyErr = nil
	p.fake.touchErr = errors.New("node down")
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); r.status != http.StatusServiceUnavailable {
		t.Fatalf("touch error: %d", r.status)
	}
	if p.row(sid) == nil {
		t.Fatal("a node error ended the session")
	}
}

func TestG2PasskeyPoP_EndedSessionIsRemoved(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	p.fake.touchStatus = SessionStatus{Ended: true, Reason: "revoked"}
	r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok}, headers: p.proof(sid, key, "GET", "/api/jobs")})
	if r.status != http.StatusUnauthorized || p.row(sid) != nil || r.cookies[cookieSession] == nil || r.cookies[cookieSession].MaxAge >= 0 {
		t.Fatalf("%d, row %v, cookie %+v", r.status, p.row(sid), r.cookies[cookieSession])
	}
}

func TestG2PasskeyPoP_PasswordSessionUnchanged(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok := p.password("owner")
	r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok}})
	if r.status != 200 {
		t.Fatalf("password session: %d %s", r.status, r.body)
	}
	if touches, _, _ := p.fake.counts(); touches != 0 {
		t.Fatal("a password session touched the node")
	}
}

func TestG2PasskeyPoP_ProbeGivesNoUserDataWithoutProof(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-madam", key, false)
	jar := map[string]string{cookieSession: tok}
	if m := p.req("GET", "/api/auth/session", nil, pkReq{cookies: jar}).json(t); m["user_id"] != nil {
		t.Fatalf("probe without proof: %v", m)
	}
	if m := p.req("GET", "/api/auth/session", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/auth/session")}).json(t); m["user_id"] != "u-madam" {
		t.Fatalf("probe with proof: %v", m)
	}
	if p.row(sid) == nil {
		t.Fatal("the probe ended the session")
	}
}

func TestG2PasskeyPoP_LogoutEndsOnceWithoutProof(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok, sid := p.signIn("u-owner", pkKey(1), false)
	r := p.req("POST", "/api/auth/logout", map[string]string{}, pkReq{cookies: map[string]string{cookieSession: tok}})
	if r.status != 200 || p.row(sid) != nil {
		t.Fatalf("logout: %d", r.status)
	}
	if _, _, ends := p.fake.counts(); ends != 1 {
		t.Fatalf("End called %d times", ends)
	}
}

func TestG2PasskeyPoP_ExemptRoutesNeedNoProof(t *testing.T) {
	p := newPKEnv(t, true, nil)
	tok, _ := p.signIn("u-owner", pkKey(1), false)
	jar := map[string]string{cookieSession: tok}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/auth/pop-nonce"}, {"GET", "/api/auth/passkey/result"}, {"POST", "/api/auth/passkey/reload"},
	} {
		if r := p.req(c.method, c.path, map[string]string{}, pkReq{cookies: jar}); r.status != 200 {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
}

// ---------------------------------------------------------------- websocket

func (p *pkEnv) dialWS(tok string) *websocket.Conn {
	p.t.Helper()
	h := http.Header{}
	h.Set("Origin", p.origin)
	h.Set("Cookie", cookieSession+"="+tok)
	h.Set("X-Forwarded-For", pkAddr)
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(p.ts.URL, "http")+"/ws", &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { conn.CloseNow() })
	return conn
}

func wsSend(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

func wsRead(t *testing.T, c *websocket.Conn) (map[string]any, error) {
	t.Helper()
	_, b, err := c.Read(context.Background())
	if err != nil {
		return nil, err
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m, nil
}

// wsNonce asks the socket for a nonce.
func wsNonce(t *testing.T, c *websocket.Conn) string {
	t.Helper()
	wsSend(t, c, map[string]string{"t": "pop_nonce"})
	for {
		m, err := wsRead(t, c)
		if err != nil {
			t.Fatalf("no nonce: %v", err)
		}
		if m["t"] == "pop_nonce" {
			return m["nonce"].(string)
		}
	}
}

// wsConnectSig and wsFrameSig sign over G2-27's labels: ("GET", "ws/connect") and ("FRAME", "frame/<type>").
func wsConnectSig(key ed25519.PrivateKey, nonce string) string {
	return b64u(ed25519.Sign(key, session.PopPreimage(nonce, "GET", "ws/connect")))
}

func wsFrameSig(key ed25519.PrivateKey, nonce, typ string) string {
	return b64u(ed25519.Sign(key, session.PopPreimage(nonce, "FRAME", "frame/"+typ)))
}

// wsConnect proves possession at connect and returns once READY arrives.
func wsConnect(t *testing.T, c *websocket.Conn, key ed25519.PrivateKey) {
	t.Helper()
	n := wsNonce(t, c)
	wsSend(t, c, map[string]string{"t": "pop", "nonce": n, "sig": wsConnectSig(key, n)})
	m, err := wsRead(t, c)
	if err != nil || m["t"] != "READY" {
		t.Fatalf("after pop: %v %v", m, err)
	}
}

func wsClosedWith(t *testing.T, c *websocket.Conn, code websocket.StatusCode) {
	t.Helper()
	for {
		m, err := wsRead(t, c)
		if err != nil {
			if websocket.CloseStatus(err) != code {
				t.Fatalf("closed with %v, want %v", err, code)
			}
			return
		}
		if m["t"] == "READY" {
			t.Fatal("READY was sent")
		}
	}
}

func TestG2PasskeyPoP_WSNoEventsBeforeProof(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, _ := p.signIn("u-owner", key, false)
	c := p.dialWS(tok)
	// The first answer is the nonce, not READY.
	wsSend(t, c, map[string]string{"t": "pop_nonce"})
	m, err := wsRead(t, c)
	if err != nil || m["t"] != "pop_nonce" {
		t.Fatalf("first frame %v %v", m, err)
	}
	n := m["nonce"].(string)
	wsSend(t, c, map[string]string{"t": "pop", "nonce": n, "sig": wsConnectSig(key, n)})
	if m, err := wsRead(t, c); err != nil || m["t"] != "READY" {
		t.Fatalf("after pop: %v %v", m, err)
	}
}

func TestG2PasskeyPoP_WSWrongFirstFrameCloses(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, _ := p.signIn("u-owner", key, false)
	c := p.dialWS(tok)
	wsSend(t, c, map[string]string{"t": "typing"})
	wsClosedWith(t, c, websocket.StatusPolicyViolation)

	c = p.dialWS(tok)
	n := wsNonce(t, c)
	wsSend(t, c, map[string]string{"t": "pop", "nonce": n, "sig": wsConnectSig(pkKey(9), n)})
	wsClosedWith(t, c, websocket.StatusPolicyViolation)
}

func TestG2PasskeyPoP_WSStateChangingFramesNeedProof(t *testing.T) {
	cases := map[string]func(t *testing.T, c *websocket.Conn, key ed25519.PrivateKey){
		"no proof": func(t *testing.T, c *websocket.Conn, key ed25519.PrivateKey) {
			wsSend(t, c, map[string]any{"t": "typing"})
		},
		"other frame type": func(t *testing.T, c *websocket.Conn, key ed25519.PrivateKey) {
			n := wsNonce(t, c)
			wsSend(t, c, map[string]any{"t": "typing", "pop": map[string]string{"nonce": n, "sig": wsFrameSig(key, n, "send")}})
		},
		"replayed nonce": func(t *testing.T, c *websocket.Conn, key ed25519.PrivateKey) {
			n := wsNonce(t, c)
			frame := map[string]any{"t": "typing", "pop": map[string]string{"nonce": n, "sig": wsFrameSig(key, n, "typing")}}
			wsSend(t, c, frame)
			wsSend(t, c, map[string]string{"t": "pop_nonce"}) // a read-only frame needs no proof and keeps the socket
			wsSend(t, c, frame)
		},
	}
	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
			p := newPKEnv(t, true, nil)
			key := pkKey(1)
			tok, _ := p.signIn("u-owner", key, false)
			c := p.dialWS(tok)
			wsConnect(t, c, key)
			send(t, c, key)
			for {
				_, err := wsRead(t, c)
				if err != nil {
					if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
						t.Fatalf("closed with %v", err)
					}
					return
				}
			}
		})
	}
}

func TestG2PasskeyPoP_WSRecheckUsesHeartbeatNeverTouch(t *testing.T) {
	p := newPKEnv(t, true, func(o *Options) { o.SessionCheck = time.Millisecond })
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	p.fake.heartbeatEnd = 3
	c := p.dialWS(tok)
	wsConnect(t, c, key)
	touchesAtConnect, _, _ := p.fake.counts()
	for {
		_, err := wsRead(t, c)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("closed with %v", err)
			}
			break
		}
	}
	touches, heartbeats, _ := p.fake.counts()
	if heartbeats < 3 || touches != touchesAtConnect {
		t.Fatalf("heartbeats %d, touches %d (at connect %d)", heartbeats, touches, touchesAtConnect)
	}
	if p.row(sid) != nil {
		t.Fatal("an ended session kept its row")
	}
}

// ---------------------------------------------------------------- safety scans

func TestG2PasskeyPoP_NewFilesHaveNoTimersGoroutinesOrForbiddenNames(t *testing.T) {
	forbidden := []string{"not_" + "before", "not" + "before", "unlock_" + "at", "unlock" + "at", "cool" + "ing", "cool" + "off", "delay_" + "until"}
	for _, name := range []string{"passkeynode.go", "passkeyroutes.go", "passkeypop.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"time.Sleep", "time.After", "time.NewTimer", "time.NewTicker", "time.Tick"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s uses %s", name, bad)
			}
		}
		lower := strings.ToLower(string(src))
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("%s contains a forbidden identifier", name)
			}
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, ok := n.(*ast.GoStmt); ok {
				t.Errorf("%s has a go statement", name)
			}
			return true
		})
	}
}
