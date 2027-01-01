package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/model"
)

func TestAuth_MissingOrInvalidCookieIs401(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{}), 401, "Sign in")
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: "forged-or-stale"}), 401, "Sign in")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "hi"}, reqOpt{}), 401, "")
	// a bearer token is not a credential here
	wantStatus(t, e.do("GET", "/api/jobs", nil, reqOpt{headers: map[string]string{"Authorization": "Bearer x"}}), 401, "")
}

func TestCSRF_MissingHeaderIs403(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "hi"}, reqOpt{cookie: c, noCSRF: true}), 403, "X-Skein-Request")
	wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": testPW}, reqOpt{noCSRF: true}), 403, "X-Skein-Request")
	wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": testPW}, reqOpt{origin: str("http://evil.example")}), 403, "Origin")
}

func TestOrigin_BadOrMissingIs403(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	body := map[string]string{"content": "hi"}
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", body, reqOpt{cookie: c, origin: str("http://evil.example")}), 403, "Origin")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", body, reqOpt{cookie: c, origin: str("")}), 403, "Origin")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", body, reqOpt{cookie: c, origin: str("null")}), 403, "Origin")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", body, reqOpt{cookie: c, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}}), 403, "Cross-site")
	wantStatus(t, e.do("GET", "/api/jobs", nil, reqOpt{cookie: c, origin: str("http://evil.example")}), 403, "Origin")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", body, reqOpt{cookie: c}), 200, "")
}

func TestHost_DNSRebindingRefused(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("GET", "/api/jobs", nil, reqOpt{host: "attacker.example:80"}), 421, "Unknown host")
}

func TestSessionCookieAttributes(t *testing.T) {
	e := newEnv(t, nil)
	r := e.do("POST", "/api/auth/login", map[string]string{"username": "madam", "password": testPW}, reqOpt{})
	sc := r.header.Get("Set-Cookie")
	for _, want := range []string{"skein_session=", "Path=/", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q lacks %q", sc, want)
		}
	}
	if strings.Contains(sc, "Secure") {
		t.Errorf("plain-HTTP loopback cookie should not be Secure: %q", sc)
	}
	es := newEnv(t, func(o *Options) { o.SecureCookie = true })
	sc = es.do("POST", "/api/auth/login", map[string]string{"username": "madam", "password": testPW}, reqOpt{}).header.Get("Set-Cookie")
	if !strings.HasPrefix(sc, "__Host-skein_session=") || !strings.Contains(sc, "Secure") {
		t.Errorf("TLS cookie should be __Host- and Secure: %q", sc)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/auth/logout", map[string]any{}, reqOpt{cookie: c}), 200, "")
	var probe struct {
		UserID *string `json:"user_id"`
	}
	e.do("GET", "/api/auth/session", nil, reqOpt{cookie: c}).json(t, &probe)
	if probe.UserID != nil {
		t.Fatalf("session still valid after logout: %s", *probe.UserID)
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: c}), 401, "")
}

func TestPrivacy_DMsAndWorkspacesAreScoped(t *testing.T) {
	e := newEnv(t, nil)
	madam := e.login("u-madam")
	wantStatus(t, e.do("GET", "/api/channels/dm-a-aide/messages", nil, reqOpt{cookie: madam}), 404, "")
	wantStatus(t, e.do("POST", "/api/channels/dm-a-aide/messages", map[string]string{"content": "peek"}, reqOpt{cookie: madam}), 404, "")
	ym := e.login("u-ym")
	wantStatus(t, e.do("GET", "/api/guilds/g-skein/audit-log", nil, reqOpt{cookie: ym}), 404, "Unknown workspace")
	wantStatus(t, e.do("GET", "/api/guilds/g-home/audit-log", nil, reqOpt{cookie: ym}), 403, "View Audit Log")
	for _, g := range readyAs(e, ym).Guilds {
		if g.ID == "g-skein" {
			t.Fatal("READY leaked a workspace Young Master is not in")
		}
	}
}

func TestValidation(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/g-home-r-teen", map[string]any{"permissions": uint64(1) << 40}, reqOpt{cookie: c}), 400, "Unknown permission")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/g-home-r-teen", map[string]any{"scope": "root"}, reqOpt{cookie: c}), 400, "")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "   "}, reqOpt{cookie: c}), 400, "Empty")
	wantStatus(t, e.do("GET", "/api/nope", nil, reqOpt{cookie: c}), 404, "")
}

// ---------------------------------------------------------------- WebSocket

func (e *env) dial(cookie, origin, query string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	if cookie != "" {
		h.Set("Cookie", "skein_session="+cookie)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.ts.URL, "http")+"/ws"+query, &websocket.DialOptions{HTTPHeader: h})
}

func next(t *testing.T, c *websocket.Conn) model.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var ev struct {
		T string          `json:"t"`
		D json.RawMessage `json:"d"`
	}
	if err := json.Unmarshal(b, &ev); err != nil {
		t.Fatal(err)
	}
	return model.Event{T: ev.T, D: ev.D}
}

func TestGateway_RejectsBadCookieOriginAndURLTokens(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	cases := []struct {
		name, cookie, origin, query string
		want                        int
	}{
		{"no cookie", "", e.origin, "", 401},
		{"forged cookie", "nope", e.origin, "", 401},
		{"bad origin", c, "http://evil.example", "", 403},
		{"no origin", c, "", "", 403},
		{"token in URL", c, e.origin, "?token=abc", 400},
		{"token in URL, no cookie", "", e.origin, "?access_token=abc", 400},
	}
	for _, tc := range cases {
		conn, res, err := e.dial(tc.cookie, tc.origin, tc.query)
		if err == nil {
			conn.CloseNow()
			t.Errorf("%s: upgrade accepted", tc.name)
			continue
		}
		if res == nil || res.StatusCode != tc.want {
			got := 0
			if res != nil {
				got = res.StatusCode
			}
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestGateway_ReadyThenScopedEventsAndStreaming(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.AgentReplies = true })
	owner, madam := e.login("u-owner"), e.login("u-madam")
	wc, _, err := e.dial(owner, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer wc.CloseNow()
	mc, _, err := e.dial(madam, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mc.CloseNow()
	for who, c := range map[string]*websocket.Conn{"u-owner": wc, "u-madam": mc} {
		ev := next(t, c)
		var rp model.ReadyPayload
		_ = json.Unmarshal(ev.D.(json.RawMessage), &rp)
		if ev.T != "READY" || rp.UserID != who {
			t.Fatalf("first frame for %s = %s %s", who, ev.T, rp.UserID)
		}
	}
	// Owner talks to Aide privately: Madam must not receive any of it.
	wantStatus(t, e.do("POST", "/api/channels/dm-a-aide/messages", map[string]string{"content": "status?"}, reqOpt{cookie: owner}), 200, "")
	sawStreamEnd := false
	for !sawStreamEnd {
		ev := next(t, wc)
		if ev.T == "MESSAGE_UPDATE" {
			var m model.Message
			_ = json.Unmarshal(ev.D.(json.RawMessage), &m)
			sawStreamEnd = m.AuthorID == "a-aide" && !m.Streaming && m.JobID != "" && strings.Contains(m.Content, "status?")
		}
	}
	// Then a room message both can see: it must be the first thing Madam receives.
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "visible to both"}, reqOpt{cookie: owner}), 200, "")
	ev := next(t, mc)
	var m model.Message
	_ = json.Unmarshal(ev.D.(json.RawMessage), &m)
	if ev.T != "MESSAGE_CREATE" || m.Content != "visible to both" {
		t.Fatalf("Madam's next frame = %s %+v (DM traffic leaked?)", ev.T, m)
	}
}

func TestGateway_LogoutClosesSocket(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	ws, _, err := e.dial(c, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	next(t, ws) // READY
	e.do("POST", "/api/auth/logout", map[string]any{}, reqOpt{cookie: c})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := ws.Read(ctx); err == nil {
		t.Fatal("socket still open after logout")
	}
}

// ---------------------------------------------------------------- static + headers

func TestStatic_SecurityHeadersAndSPAFallback(t *testing.T) {
	dist := t.TempDir()
	_ = os.WriteFile(filepath.Join(dist, "index.html"), []byte(`<!doctype html><meta http-equiv="Content-Security-Policy" content="`+CSPBuild+`"><div id="root"></div>`), 0o644)
	_ = os.MkdirAll(filepath.Join(dist, "assets"), 0o755)
	_ = os.WriteFile(filepath.Join(dist, "assets", "app.js"), []byte("console.log(1)"), 0o644)
	_ = os.WriteFile(filepath.Join(dist, ".env"), []byte("SECRET=1"), 0o644)
	e := newEnv(t, func(o *Options) { o.DistDir = dist })
	want := map[string]string{
		"Content-Security-Policy": CSP,
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
	}
	for _, p := range []string{"/", "/channels/g-skein/c-m6-spike", "/settings/g-home/roles", "/assets/app.js", "/api/jobs"} {
		r := e.do("GET", p, nil, reqOpt{})
		for k, v := range want {
			if r.header.Get(k) != v {
				t.Errorf("%s: %s = %q, want %q", p, k, r.header.Get(k), v)
			}
		}
		if p != "/api/jobs" && r.status != 200 {
			t.Errorf("%s: status %d", p, r.status)
		}
	}
	if !strings.Contains(e.do("GET", "/channels/x", nil, reqOpt{}).header.Get("Content-Type"), "text/html") {
		t.Error("SPA fallback did not serve index.html")
	}
	if !strings.Contains(CSP, "frame-ancestors 'none'") {
		t.Error("CSP lacks frame-ancestors")
	}
	wantStatus(t, e.do("GET", "/assets/missing.js", nil, reqOpt{}), 404, "")
	if r := e.do("GET", "/.env", nil, reqOpt{}); r.status != 404 {
		t.Errorf("dotfile served: %d", r.status)
	}
	if cc := e.do("GET", "/api/jobs", nil, reqOpt{cookie: e.login("u-owner")}).header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("API Cache-Control = %q", cc)
	}
}

// The <meta> CSP the frontend build injects must equal the Go header minus frame-ancestors.
func TestCSPMatchesFrontendBuild(t *testing.T) {
	b, err := os.ReadFile("../../../frontend/dist/index.html")
	if err != nil {
		t.Skip("frontend/dist not built")
	}
	if !strings.Contains(string(b), `content="`+CSPBuild+`"`) {
		t.Fatalf("frontend/dist/index.html CSP differs from server.CSPBuild")
	}
}
