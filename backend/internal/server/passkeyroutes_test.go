package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- fake node

type openCall struct {
	pub                                []byte
	clientNode, instance, tier, origin string
}

// fakePasskey is the node half in memory. It checks proofs for real against the session key of the certificate it
// reported done, with single-use nonces.
type fakePasskey struct {
	mu sync.Mutex

	host, reqID, nonce string
	opens              []openCall
	openErr            error

	result    SignInResult
	resultErr error
	results   int
	completes []string

	replaced []string
	beginErr error
	begins   []string
	keys     map[string]ed25519.PublicKey
	shared   map[string]bool

	nonces    map[string]string
	used      map[string]bool
	ctr       int
	nonceErr  error
	verifyErr error

	touchStatus SessionStatus
	touchErr    error
	touches     int

	heartbeats    int
	heartbeatEnd  int // Heartbeat reports Ended from this call on (0 = never)
	heartbeatErr  error
	ends          int
	endErr        error
	reloads       int
	reloadErr     error
	verifyMethods []string
}

func newFakePasskey() *fakePasskey {
	return &fakePasskey{host: "signer.example", reqID: "req-0001", nonce: "nonce-open-0001",
		keys: map[string]ed25519.PublicKey{}, shared: map[string]bool{}, nonces: map[string]string{}, used: map[string]bool{}}
}

func (f *fakePasskey) OpenSignIn(_ context.Context, o SignInOpen) (SignInTicket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, openCall{append([]byte(nil), o.SessionPub...), o.ClientNode, o.BrowserInstance, o.Tier, o.GUIOrigin})
	if f.openErr != nil {
		return SignInTicket{}, f.openErr
	}
	return SignInTicket{SigningHost: f.host, RequestID: f.reqID, Nonce: f.nonce}, nil
}

func (f *fakePasskey) CompleteSignIn(_ context.Context, requestID, clientNode string, cert []byte) (SignInResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results++
	f.completes = append(f.completes, string(cert))
	return f.result, f.resultErr
}

func (f *fakePasskey) SignInResult(_ context.Context, requestID, clientNode string) (SignInResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results++
	return f.result, f.resultErr
}

func (f *fakePasskey) BeginSession(_ context.Context, requestID, sessionID, instance string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	f.begins = append(f.begins, sessionID)
	f.keys[sessionID] = append(ed25519.PublicKey(nil), f.result.Cert.SessionPub...)
	f.shared[sessionID] = f.result.Cert.SharedDevice
	return f.replaced, nil
}

func (f *fakePasskey) IssueNonce(_ context.Context, sessionID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nonceErr != nil {
		return "", f.nonceErr
	}
	f.ctr++
	n := fmt.Sprintf("pop-nonce-%04d", f.ctr)
	f.nonces[n] = sessionID
	return n, nil
}

func (f *fakePasskey) VerifyPoP(_ context.Context, sessionID, nonce, method, target string, sig []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyMethods = append(f.verifyMethods, method+" "+target)
	if f.verifyErr != nil {
		return f.verifyErr
	}
	if f.nonces[nonce] != sessionID || f.used[nonce] {
		return ErrPoPRefused
	}
	f.used[nonce] = true
	key := f.keys[sessionID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, session.PopPreimage(nonce, method, target), sig) {
		return fmt.Errorf("signature: %w", ErrPoPRefused)
	}
	return nil
}

func (f *fakePasskey) Touch(context.Context, string) (SessionStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touches++
	return f.touchStatus, f.touchErr
}

func (f *fakePasskey) Heartbeat(context.Context, string) (SessionStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heartbeats++
	if f.heartbeatErr != nil {
		return SessionStatus{}, f.heartbeatErr
	}
	return SessionStatus{Ended: f.heartbeatEnd > 0 && f.heartbeats >= f.heartbeatEnd}, nil
}

func (f *fakePasskey) End(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ends++
	return f.endErr
}

func (f *fakePasskey) Reload(_ context.Context, sessionID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	if f.reloadErr != nil {
		return false, f.reloadErr
	}
	return f.shared[sessionID], nil
}

func (f *fakePasskey) counts() (touches, heartbeats, ends int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.touches, f.heartbeats, f.ends
}

// ---------------------------------------------------------------- harness

// Synthetic peer addresses (documentation range) and tailnet node ids.
const (
	pkAddr      = "203.0.113.7"
	pkAddrOther = "203.0.113.8"
	pkNode      = "node-peer-1"
	pkNodeOther = "node-peer-2"
)

type pkWhois struct{}

func (pkWhois) Whois(addr string) (Peer, error) {
	switch addr {
	case pkAddr:
		return Peer{NodeID: "tn-" + pkNode}, nil
	case pkAddrOther:
		return Peer{NodeID: "tn-" + pkNodeOther}, nil
	}
	return Peer{}, errors.New("unknown address")
}

type pkEnv struct {
	*env
	tier string // the tier start sends; "" = personal
	fake *fakePasskey
	mu   sync.Mutex
	now  time.Time
	logs []string
}

// newPKEnv starts the demo household behind the tailnet peer identity layer (the Unix-socket listener's wrapper) with
// a fake node, an injected clock and secure cookies. withPeer false serves without that layer (a TCP listener).
func newPKEnv(t *testing.T, withPeer bool, mut func(*Options)) *pkEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "skein.db")
	st := openDB(t, path)
	if ok, err := SeedDemo(st, testPW, testArgon); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	p := &pkEnv{fake: newFakePasskey(), now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	a := testArgon
	opt := Options{AccountDelayBase: time.Millisecond, AccountDelayMax: 10 * time.Millisecond, Store: st,
		AllowedHosts: []string{addr}, AllowedOrigins: []string{"http://" + addr}, AgentDelay: 0.01, Argon: &a,
		SecureCookie: true, Whois: pkWhois{}, Devices: st, Passkey: p.fake,
		Now: func() time.Time { p.mu.Lock(); defer p.mu.Unlock(); return p.now },
		Logf: func(format string, args ...any) {
			p.mu.Lock()
			p.logs = append(p.logs, fmt.Sprintf(format, args...))
			p.mu.Unlock()
		}}
	if mut != nil {
		mut(&opt)
	}
	srv := New(opt)
	if withPeer {
		ts.Config.Handler = srv.PeerIdentity(srv)
	} else {
		ts.Config.Handler = srv
	}
	ts.Start()
	p.env = &env{t: t, db: st, dbPath: path, ts: ts, srv: srv, origin: "http://" + addr}
	t.Cleanup(p.env.stop)
	bindTailnet(t, st, "tn-"+pkNode, pkNode, "active")
	bindTailnet(t, st, "tn-"+pkNodeOther, pkNodeOther, "active")
	return p
}

func (p *pkEnv) advance(d time.Duration) {
	p.mu.Lock()
	p.now = p.now.Add(d)
	p.mu.Unlock()
}

func (p *pkEnv) logText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.logs, "\n")
}

type pkReq struct {
	addr    string
	cookies map[string]string
	headers map[string]string
	raw     []byte
}

type pkResp struct {
	status  int
	header  http.Header
	body    []byte
	cookies map[string]*http.Cookie
}

func (p *pkEnv) req(method, path string, body any, o pkReq) pkResp {
	p.t.Helper()
	var rd io.Reader
	switch {
	case o.raw != nil:
		rd = bytes.NewReader(o.raw)
	case body != nil:
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, p.ts.URL+path, rd)
	req.Header.Set("X-Skein-Request", "1")
	if method != http.MethodGet {
		req.Header.Set("Origin", p.origin)
	}
	addr := o.addr
	if addr == "" {
		addr = pkAddr
	}
	if addr != "-" {
		req.Header.Set("X-Forwarded-For", addr)
	}
	for k, v := range o.headers {
		req.Header.Set(k, v)
	}
	var parts []string
	for k, v := range o.cookies {
		parts = append(parts, k+"="+v)
	}
	if len(parts) > 0 {
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	out := pkResp{status: res.StatusCode, header: res.Header, body: b, cookies: map[string]*http.Cookie{}}
	for _, c := range res.Cookies() {
		out.cookies[c.Name] = c
	}
	return out
}

func (r pkResp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
	return m
}

const (
	cookieSignin   = "__Host-skein_signin"
	cookieInstance = "__Host-skein_instance"
	cookieSession  = "__Host-skein_session"
)

func pkKey(tag byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// start opens a sign-in for key and returns the cookies the browser now holds.
func (p *pkEnv) start(key ed25519.PrivateKey, cookies map[string]string) map[string]string {
	p.t.Helper()
	tier := p.tier
	if tier == "" {
		tier = "personal"
	}
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(key.Public().(ed25519.PublicKey)), "tier": tier}, pkReq{cookies: cookies})
	if r.status != 200 {
		p.t.Fatalf("start: %d %s", r.status, r.body)
	}
	jar := map[string]string{}
	for k, v := range cookies {
		jar[k] = v
	}
	for name, c := range r.cookies {
		jar[name] = c.Value
	}
	return jar
}

func (p *pkEnv) done(principal string, key ed25519.PrivateKey, shared bool) {
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	cert := VerifiedCert{Principal: principal, SessionPub: key.Public().(ed25519.PublicKey), Node: "node-home", ClientNode: pkNode,
		DeviceID: "device-1", SharedDevice: shared, IssuedAtMs: p.now.UnixMilli(), Scope: []string{session.ScopeContent, session.ScopeChat}}
	if shared {
		cert.IdleLimitMs = 30 * 60 * 1000
	} else {
		cert.EndsAtMs = p.now.Add(8 * time.Hour).UnixMilli()
	}
	p.fake.result = SignInResult{State: SignInDone, Cert: cert}
}

// signIn runs a full passkey sign-in and returns the session cookie value and the session id.
func (p *pkEnv) signIn(principal string, key ed25519.PrivateKey, shared bool) (string, string) {
	p.t.Helper()
	p.tier = map[bool]string{true: "shared", false: "personal"}[shared]
	jar := p.start(key, nil)
	p.done(principal, key, shared)
	r := p.req("GET", "/api/auth/passkey/result", nil, pkReq{cookies: jar})
	if m := r.json(p.t); r.status != 200 || m["state"] != "done" {
		p.t.Fatalf("result: %d %s", r.status, r.body)
	}
	c := r.cookies[cookieSession]
	if c == nil || c.Value == "" {
		p.t.Fatal("no session cookie")
	}
	p.fake.mu.Lock()
	sid := p.fake.begins[len(p.fake.begins)-1]
	p.fake.mu.Unlock()
	return c.Value, sid
}

func (p *pkEnv) row(sid string) *store.Session {
	var se *store.Session
	_ = p.db.View(func(db *store.DB) error { se = db.Session(sid); return nil })
	return se
}

func (p *pkEnv) sessionCount() int {
	n := 0
	_ = p.db.View(func(db *store.DB) error {
		for _, u := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
			n += len(db.SessionsOf(u))
		}
		return nil
	})
	return n
}

// proof returns the PoP headers for one request, with a fresh nonce from the fake.
func (p *pkEnv) proof(sid string, key ed25519.PrivateKey, method, target string) map[string]string {
	p.t.Helper()
	n, err := p.fake.IssueNonce(context.Background(), sid)
	if err != nil {
		p.t.Fatal(err)
	}
	return map[string]string{"X-Skein-Pop-Nonce": n, "X-Skein-Pop-Sig": b64u(ed25519.Sign(key, session.PopPreimage(n, method, target)))}
}

// ---------------------------------------------------------------- start

func TestG2PasskeyRoutes_NilPasskeyAnswers404(t *testing.T) {
	p := newPKEnv(t, true, func(o *Options) { o.Passkey = nil })
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/auth/passkey/start"}, {"GET", "/api/auth/passkey/result"},
		{"GET", "/api/auth/pop-nonce"}, {"POST", "/api/auth/passkey/reload"},
	} {
		if r := p.req(c.method, c.path, map[string]string{}, pkReq{}); r.status != http.StatusNotFound {
			t.Errorf("%s %s: %d", c.method, c.path, r.status)
		}
	}
}

func TestG2PasskeyRoutes_StartNeedsTheTailnetPeer(t *testing.T) {
	p := newPKEnv(t, false, nil)
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": "personal"}, pkReq{})
	if r.status != http.StatusForbidden || len(p.fake.opens) != 0 {
		t.Fatalf("no peer identity: %d, opens %d", r.status, len(p.fake.opens))
	}
}

func TestG2PasskeyRoutes_StartRefusesBadBodies(t *testing.T) {
	p := newPKEnv(t, true, nil)
	good := b64u(pkKey(1).Public().(ed25519.PublicKey))
	for name, raw := range map[string]string{
		"short key":     `{"session_pub":"` + b64u([]byte("short")) + `","tier":"shared"}`,
		"not base64url": `{"session_pub":"+++///","tier":"shared"}`,
		"std base64":    `{"session_pub":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)) + `","tier":"shared"}`,
		"unknown field": `{"session_pub":"` + good + `","tier":"shared","client_node":"node-x"}`,
		"password":      `{"session_pub":"` + good + `","tier":"shared","password":"pw"}`,
		"trailing":      `{"session_pub":"` + good + `","tier":"shared"}{}`,
		"too large":     `{"session_pub":"` + good + `","tier":"shared","pad":"` + strings.Repeat("a", 5000) + `"}`,
	} {
		r := p.req("POST", "/api/auth/passkey/start", nil, pkReq{raw: []byte(raw)})
		if r.status < 400 || r.status >= 500 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if len(p.fake.opens) != 0 {
		t.Fatalf("the node was asked %d times", len(p.fake.opens))
	}
}

func TestG2PasskeyRoutes_StartUsesThePeerNodeAndSetsHostCookies(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(key.Public().(ed25519.PublicKey)), "tier": "personal"},
		pkReq{headers: map[string]string{"Forwarded": "for=198.51.100.9", "X-Real-IP": "198.51.100.9"}})
	if r.status != 200 {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	if len(p.fake.opens) != 1 || p.fake.opens[0].clientNode != pkNode || !bytes.Equal(p.fake.opens[0].pub, key.Public().(ed25519.PublicKey)) {
		t.Fatalf("node asked with %+v", p.fake.opens)
	}
	m := r.json(t)
	if len(m) != 3 || m["signing_host"] != p.fake.host || m["request_id"] != p.fake.reqID || m["nonce"] != p.fake.nonce {
		t.Fatalf("response %v", m)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatal("start is cacheable")
	}
	for _, name := range []string{cookieSignin, cookieInstance} {
		c := r.cookies[name]
		if c == nil || c.Value == "" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			t.Fatalf("cookie %s: %+v", name, c)
		}
	}
	if r.cookies[cookieSignin].MaxAge != 600 {
		t.Fatalf("signin cookie Max-Age %d, want the 10 minute default", r.cookies[cookieSignin].MaxAge)
	}
	if p.fake.opens[0].instance != r.cookies[cookieInstance].Value {
		t.Fatal("the node was not given the browser instance")
	}
	logs := p.logText()
	for _, secret := range []string{p.fake.nonce, r.cookies[cookieSignin].Value, r.cookies[cookieInstance].Value} {
		if strings.Contains(logs, secret) {
			t.Fatal("a nonce or cookie value was logged")
		}
	}
}

func TestG2PasskeyRoutes_InstanceCookieIsReused(t *testing.T) {
	p := newPKEnv(t, true, nil)
	jar := p.start(pkKey(1), nil)
	inst := jar[cookieInstance]
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(2).Public().(ed25519.PublicKey)), "tier": "personal"},
		pkReq{cookies: map[string]string{cookieInstance: inst}})
	if r.status != 200 || r.cookies[cookieInstance] != nil || p.fake.opens[1].instance != inst {
		t.Fatalf("instance not reused: %d %+v %q", r.status, r.cookies[cookieInstance], p.fake.opens[1].instance)
	}
}

// ---------------------------------------------------------------- result

func (p *pkEnv) result(jar map[string]string, addr string) (int, map[string]any, pkResp) {
	p.t.Helper()
	r := p.req("GET", "/api/auth/passkey/result", nil, pkReq{cookies: jar, addr: addr})
	if r.status != 200 {
		return r.status, nil, r
	}
	return r.status, r.json(p.t), r
}

func TestG2PasskeyRoutes_ResultExpiredCases(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-madam", key, false)
	want := func(name string, jar map[string]string, addr string) {
		t.Helper()
		_, m, _ := p.result(jar, addr)
		if m["signed_in"] != false || m["state"] != "expired" {
			t.Fatalf("%s: %v", name, m)
		}
	}
	want("no cookie", nil, "")
	want("other browser", map[string]string{cookieInstance: jar[cookieInstance]}, "")
	want("other client node", jar, pkAddrOther)
	if p.fake.results != 0 || p.sessionCount() != 0 {
		t.Fatalf("the node was asked (%d) or a session made (%d)", p.fake.results, p.sessionCount())
	}
	p.advance(10 * time.Minute) // exactly at the limit
	want("at the limit", jar, "")
	p.advance(-time.Minute)
	want("a later call cannot revive it", jar, "")
	if p.sessionCount() != 0 {
		t.Fatal("an expired sign-in made a session")
	}
}

func TestG2PasskeyRoutes_ResultStatesPassThrough(t *testing.T) {
	p := newPKEnv(t, true, nil)
	jar := p.start(pkKey(1), nil)
	for _, st := range []SignInState{SignInPending, SignInRefused} {
		p.fake.result = SignInResult{State: st}
		_, m, _ := p.result(jar, "")
		if m["signed_in"] != false || m["state"] != string(st) {
			t.Fatalf("%s: %v", st, m)
		}
	}
	_, m, _ := p.result(jar, "")
	if m["state"] != "expired" {
		t.Fatalf("a refused sign-in was kept: %v", m)
	}
	jar = p.start(pkKey(1), nil)
	p.fake.result = SignInResult{State: SignInExpired}
	if _, m, _ := p.result(jar, ""); m["state"] != "expired" {
		t.Fatalf("expired: %v", m)
	}
	if p.sessionCount() != 0 {
		t.Fatal("a session was made")
	}
}

func TestG2PasskeyRoutes_DoneCreatesOnePersonalSession(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-madam", key, false)
	_, m, r := p.result(jar, "")
	if m["signed_in"] != true || m["state"] != "done" {
		t.Fatalf("result %v", m)
	}
	c := r.cookies[cookieSession]
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("session cookie %+v", c)
	}
	if c.MaxAge != int((8*time.Hour)/time.Second) {
		t.Fatalf("personal Max-Age %d, want the time left", c.MaxAge)
	}
	if s := r.cookies[cookieSignin]; s == nil || s.MaxAge >= 0 {
		t.Fatal("the signin cookie was not cleared")
	}
	if p.sessionCount() != 1 || len(p.fake.begins) != 1 {
		t.Fatalf("sessions %d begins %d", p.sessionCount(), len(p.fake.begins))
	}
	se := p.row(p.fake.begins[0])
	if se == nil || se.UserID != "u-madam" || se.AuthMethod != "passkey" || se.DeviceID != "device-1" || se.SharedDevice ||
		se.SessionPubKey != b64u(key.Public().(ed25519.PublicKey)) || se.ClientPeerID != pkNode ||
		!se.ExpiresAt.Equal(p.now.Add(8*time.Hour)) || !se.IdleExpiresAt.IsZero() {
		t.Fatalf("row %+v", se)
	}
	// Repeats: with the session cookie it is done and makes nothing; without one it is expired.
	jar2 := map[string]string{cookieSession: c.Value}
	if _, m, _ := p.result(jar2, ""); m["state"] != "done" || m["signed_in"] != true {
		t.Fatalf("repeat with session: %v", m)
	}
	if _, m, _ := p.result(jar, ""); m["state"] != "expired" {
		t.Fatalf("repeat without session: %v", m)
	}
	if p.sessionCount() != 1 || len(p.fake.begins) != 1 {
		t.Fatal("a repeat created a session")
	}
}

func TestG2PasskeyRoutes_SharedSessionIsABrowserSessionCookie(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	p.tier = "shared"
	jar := p.start(key, nil)
	p.done("u-madam", key, true)
	_, _, r := p.result(jar, "")
	c := r.cookies[cookieSession]
	if c == nil || c.MaxAge != 0 || !c.Expires.IsZero() || strings.Contains(strings.ToLower(r.header.Get("Set-Cookie")), "expires") {
		t.Fatalf("shared cookie %+v", c)
	}
	for _, h := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(h, cookieSession+"=") && (strings.Contains(h, "Max-Age") || strings.Contains(h, "Expires")) {
			t.Fatalf("shared session cookie carries a lifetime: %s", h)
		}
	}
	se := p.row(p.fake.begins[0])
	if !se.SharedDevice || !se.IdleExpiresAt.Equal(p.now.Add(30*time.Minute)) || !se.ExpiresAt.Equal(p.now.Add(12*time.Hour)) {
		t.Fatalf("row %+v", se)
	}
}

func TestG2PasskeyRoutes_CertificateMismatchIsRefused(t *testing.T) {
	for name, mut := range map[string]func(c *VerifiedCert){
		"other key":         func(c *VerifiedCert) { c.SessionPub = pkKey(9).Public().(ed25519.PublicKey) },
		"other client node": func(c *VerifiedCert) { c.ClientNode = pkNodeOther },
		"approval scope":    func(c *VerifiedCert) { c.Scope = append(c.Scope, "approval") },
		"grant scope":       func(c *VerifiedCert) { c.Scope = []string{"grant"} },
		"empty principal":   func(c *VerifiedCert) { c.Principal = "" },
	} {
		p := newPKEnv(t, true, nil)
		key := pkKey(1)
		jar := p.start(key, nil)
		p.done("u-madam", key, false)
		mut(&p.fake.result.Cert)
		_, m, r := p.result(jar, "")
		if m["signed_in"] != false || m["state"] != "refused" || r.cookies[cookieSession] != nil || p.sessionCount() != 0 || len(p.fake.begins) != 0 {
			t.Errorf("%s: %v (sessions %d)", name, m, p.sessionCount())
		}
		if strings.Contains(p.logText(), "u-madam") {
			t.Errorf("%s: the certificate was logged", name)
		}
	}
}

func TestG2PasskeyRoutes_UnknownGUIUserWaits(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-not-mirrored", key, false)
	for i := 0; i < 2; i++ {
		_, m, _ := p.result(jar, "")
		if m["signed_in"] != false || m["state"] != "waiting" {
			t.Fatalf("call %d: %v", i, m)
		}
	}
	if p.sessionCount() != 0 || len(p.fake.begins) != 0 {
		t.Fatal("a session was made for a user the mirror does not have")
	}
}

func TestG2PasskeyRoutes_BeginSessionErrorFailsClosed(t *testing.T) {
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("u-madam", key, false)
	p.fake.beginErr = errors.New("node down")
	st, _, r := p.result(jar, "")
	if st != http.StatusServiceUnavailable || r.cookies[cookieSession] != nil || p.sessionCount() != 0 {
		t.Fatalf("%d, cookie %v, sessions %d", st, r.cookies[cookieSession], p.sessionCount())
	}
}

func TestG2PasskeyRoutes_ReplacedSessionsEnd(t *testing.T) {
	p := newPKEnv(t, true, nil)
	firstTok, first := p.signIn("u-owner", pkKey(1), true)
	bystander := p.password("owner") // another person's session, another browser
	c := p.dialWS(firstTok)
	wsConnect(t, c, pkKey(1))
	p.fake.replaced = []string{first}
	_, second := p.signIn("u-owner", pkKey(2), true)
	if p.row(first) != nil {
		t.Fatal("the replaced session is still there")
	}
	wsClosedWith(t, c, websocket.StatusPolicyViolation) // its socket was closed by the hub
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: bystander}}); r.status != 200 {
		t.Fatalf("another browser's session was touched: %d", r.status)
	}
	if p.row(second) == nil || p.sessionCount() != 2 {
		t.Fatalf("sessions %d", p.sessionCount())
	}
}

// ---------------------------------------------------------------- pop-nonce and reload

func TestG2PasskeyRoutes_PopNonce(t *testing.T) {
	p := newPKEnv(t, true, nil)
	if r := p.req("GET", "/api/auth/pop-nonce", nil, pkReq{}); r.status != http.StatusUnauthorized {
		t.Fatalf("no session: %d", r.status)
	}
	tok, _ := p.signIn("u-owner", pkKey(1), false)
	r := p.req("GET", "/api/auth/pop-nonce", nil, pkReq{cookies: map[string]string{cookieSession: tok}})
	m := r.json(t)
	if r.status != 200 || len(m) != 1 || !strings.HasPrefix(m["nonce"].(string), "pop-nonce-") || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", r.status, m)
	}
	if touches, _, _ := p.fake.counts(); touches != 0 {
		t.Fatal("pop-nonce called Touch")
	}
}

func TestG2PasskeyRoutes_Reload(t *testing.T) {
	p := newPKEnv(t, true, nil)
	reload := func(tok string) (int, map[string]any, pkResp) {
		var jar map[string]string
		if tok != "" {
			jar = map[string]string{cookieSession: tok}
		}
		r := p.req("POST", "/api/auth/passkey/reload", map[string]string{}, pkReq{cookies: jar})
		if r.status != 200 {
			return r.status, nil, r
		}
		return r.status, r.json(t), r
	}
	if _, m, _ := reload(""); m["ended"] != false {
		t.Fatalf("no cookie: %v", m)
	}
	personal, pid := p.signIn("u-owner", pkKey(1), false)
	if _, m, _ := reload(personal); m["ended"] != false || p.row(pid) == nil {
		t.Fatalf("personal: %v", m)
	}
	shared, sid := p.signIn("u-owner", pkKey(2), true)
	p.fake.reloadErr = errors.New("node down")
	if st, _, _ := reload(shared); st != http.StatusServiceUnavailable || p.row(sid) == nil {
		t.Fatalf("node error: %d", st)
	}
	p.fake.reloadErr = nil
	_, m, r := reload(shared)
	if m["ended"] != true || p.row(sid) != nil || r.cookies[cookieSession] == nil || r.cookies[cookieSession].MaxAge >= 0 {
		t.Fatalf("shared: %v", m)
	}
	if touches, _, _ := p.fake.counts(); touches != 0 {
		t.Fatal("reload called Touch")
	}
}

// password signs a demo person in with their password through the peer layer and returns the session cookie value.
func (p *pkEnv) password(username string) string {
	p.t.Helper()
	r := p.req("POST", "/api/auth/login", map[string]string{"username": username, "password": testPW}, pkReq{})
	c := r.cookies[cookieSession]
	if r.status != 200 || c == nil {
		p.t.Fatalf("login %s: %d %s", username, r.status, r.body)
	}
	return c.Value
}
