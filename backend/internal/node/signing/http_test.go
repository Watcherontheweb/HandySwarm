package signing_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/signing"
	"skeinworks/shim/internal/node/wauthn"
)

const (
	testHost     = "node-a.example"
	testPeerNode = "node-a"
	testAddr     = "node-a.example:5443"
)

type fakeWhois struct {
	peers    map[string]peer.Peer
	err      error
	lastAddr string
}

func (f *fakeWhois) Lookup(_ context.Context, addr string) (peer.Peer, error) {
	f.lastAddr = addr
	if f.err != nil {
		return peer.Peer{}, f.err
	}
	p, ok := f.peers[addr]
	if !ok {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	return p, nil
}

type fakePoP struct{}

func (fakePoP) Verify(_, _, _ []byte) error { return nil }

type testEnv struct {
	handler http.Handler
	whois   *fakeWhois
	store   *signing.Store
	logs    *[]string
	now     int64
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{
		whois: &fakeWhois{peers: map[string]peer.Peer{
			testAddr: {NodeID: testPeerNode},
		}},
		now:  1000,
		logs: &[]string{},
	}
	env.store = signing.NewStore(func() int64 { return env.now }, rand.Reader, fakePoP{})
	env.handler = signing.NewHandler(signing.HandlerConfig{
		Whois:     env.whois,
		Bucket:    peer.NewBucket(1000, 100, func() int64 { return env.now }),
		Store:     env.store,
		Hostnames: []string{testHost},
		Origins:   []string{"https://" + testHost},
		RPID:      testHost,
		Logger:    func(line string) { *env.logs = append(*env.logs, line) },
	})
	return env
}

func (env *testEnv) do(t *testing.T, method, target, body string, host string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	r.RemoteAddr = testAddr
	if host != "" {
		r.Host = host
	}
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	return rw
}

func openRequest(t *testing.T, env *testEnv) (string, string) {
	t.Helper()
	requestID, nonce, err := env.store.Open(
		[]byte("session-pub"), testPeerNode, []byte("canonical-entry"), []byte("sig"),
	)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return requestID, nonce
}

func checkSecurityHeaders(t *testing.T, rw *httptest.ResponseRecorder) {
	t.Helper()
	hdr := rw.Header()
	if got := hdr.Get("Content-Security-Policy"); got != "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" {
		t.Errorf("CSP = %q", got)
	}
	if got := hdr.Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("COOP = %q", got)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q", got)
	}
	if _, ok := hdr["Set-Cookie"]; ok {
		t.Errorf("Set-Cookie must never be set")
	}
	if _, ok := hdr["Clear-Site-Data"]; ok {
		t.Errorf("Clear-Site-Data must never be set")
	}
}

func TestG2SigningHTTP_GetHeaders(t *testing.T) {
	env := newTestEnv(t)
	rw := env.do(t, http.MethodGet, "/sign/page", "", testHost)
	if rw.Code != http.StatusOK {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_PostHeaders(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	rw := env.do(t, http.MethodPost, "/sign/exchange", `{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	if rw.Code != http.StatusOK {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_ErrorHeaders(t *testing.T) {
	env := newTestEnv(t)
	// Unknown peer -> 403 from peer.Require.
	r := httptest.NewRequest(http.MethodGet, "/sign/page", nil)
	r.RemoteAddr = "node-b.example:5443"
	r.Host = testHost
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)

	// Empty bucket -> 429.
	limited := signing.NewHandler(signing.HandlerConfig{
		Whois:     env.whois,
		Bucket:    peer.NewBucket(0, 0, func() int64 { return env.now }),
		Store:     env.store,
		Hostnames: []string{testHost},
		Origins:   []string{"https://" + testHost},
		RPID:      testHost,
	})
	r2 := httptest.NewRequest(http.MethodGet, "/sign/page", nil)
	r2.RemoteAddr = testAddr
	r2.Host = testHost
	rw2 := httptest.NewRecorder()
	limited.ServeHTTP(rw2, r2)
	if rw2.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d", rw2.Code)
	}
	checkSecurityHeaders(t, rw2)
}

func TestG2SigningHTTP_CookieLoggedAndExchangeWorks(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	r := httptest.NewRequest(http.MethodPost, "/sign/exchange",
		strings.NewReader(`{"nonce":"`+nonce+`","tab":"tab-1"}`))
	r.RemoteAddr = testAddr
	r.Host = testHost
	r.Header.Set("Cookie", "session=opaque")
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	if rw.Code != http.StatusOK {
		t.Fatalf("code = %d", rw.Code)
	}
	if len(*env.logs) == 0 {
		t.Fatalf("cookie header was not logged")
	}
	var out map[string]string
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["credential"] == "" {
		t.Fatalf("no credential in response")
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_GetBytesIdentical(t *testing.T) {
	env := newTestEnv(t)
	first := env.do(t, http.MethodGet, "/sign/page?x=1", "", testHost)
	second := env.do(t, http.MethodGet, "/register/other?y=2", "", testHost)
	third := env.do(t, http.MethodGet, "/recover/page", "", testHost)
	if first.Code != http.StatusOK || second.Code != http.StatusOK || third.Code != http.StatusOK {
		t.Fatalf("codes = %d %d %d", first.Code, second.Code, third.Code)
	}
	if first.Body.String() != second.Body.String() || first.Body.String() != third.Body.String() {
		t.Fatalf("shell bodies differ across paths and queries")
	}
	checkSecurityHeaders(t, first)
}

func TestG2SigningHTTP_StaticAssets(t *testing.T) {
	env := newTestEnv(t)
	js := env.do(t, http.MethodGet, "/static/shell.js", "", testHost)
	if js.Code != http.StatusOK || js.Body.Len() == 0 {
		t.Fatalf("shell.js: code = %d", js.Code)
	}
	css := env.do(t, http.MethodGet, "/static/shell.css", "", testHost)
	if css.Code != http.StatusOK || css.Body.Len() == 0 {
		t.Fatalf("shell.css: code = %d", css.Code)
	}
	checkSecurityHeaders(t, js)
	checkSecurityHeaders(t, css)
}

func TestG2SigningHTTP_ExchangeResume(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	body := `{"nonce":"` + nonce + `","tab":"tab-1"}`
	first := env.do(t, http.MethodPost, "/sign/exchange", body, testHost)
	second := env.do(t, http.MethodPost, "/sign/exchange", body, testHost)
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("codes = %d %d", first.Code, second.Code)
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("reload did not resume the same credential")
	}
}

func TestG2SigningHTTP_OtherTabForbidden(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	first := env.do(t, http.MethodPost, "/sign/exchange",
		`{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	if first.Code != http.StatusOK {
		t.Fatalf("code = %d", first.Code)
	}
	var out map[string]string
	_ = json.Unmarshal(first.Body.Bytes(), &out)
	other := env.do(t, http.MethodPost, "/sign/request",
		`{"credential":"`+out["credential"]+`","tab":"tab-2"}`, testHost)
	if other.Code != http.StatusForbidden {
		t.Fatalf("other tab code = %d", other.Code)
	}
	checkSecurityHeaders(t, other)
}

func TestG2SigningHTTP_IPLiteralHostRefused(t *testing.T) {
	env := newTestEnv(t)
	for _, host := range []string{"192.0.2.1", "192.0.2.1:8443", "[2001:db8::1]", "[2001:db8::1]:8443"} {
		rw := env.do(t, http.MethodGet, "/sign/page", "", host)
		if rw.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %q code = %d", host, rw.Code)
		}
		checkSecurityHeaders(t, rw)
	}
}

func TestG2SigningHTTP_UnknownHostRefused(t *testing.T) {
	env := newTestEnv(t)
	rw := env.do(t, http.MethodGet, "/sign/page", "", "node-b.example")
	if rw.Code != http.StatusForbidden {
		t.Fatalf("code = %d", rw.Code)
	}
	// A port is accepted only when configured.
	rw = env.do(t, http.MethodGet, "/sign/page", "", testHost+":8443")
	if rw.Code != http.StatusForbidden {
		t.Fatalf("port host code = %d", rw.Code)
	}
}

func TestG2SigningHTTP_WhoisFailure403(t *testing.T) {
	env := newTestEnv(t)
	env.whois.err = errors.New("lookup failed")
	rw := env.do(t, http.MethodGet, "/sign/page", "", testHost)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_BucketEmpty429(t *testing.T) {
	env := newTestEnv(t)
	limited := signing.NewHandler(signing.HandlerConfig{
		Whois:     env.whois,
		Bucket:    peer.NewBucket(0, 0, func() int64 { return env.now }),
		Store:     env.store,
		Hostnames: []string{testHost},
		Origins:   []string{"https://" + testHost},
		RPID:      testHost,
	})
	r := httptest.NewRequest(http.MethodGet, "/sign/page", nil)
	r.RemoteAddr = testAddr
	r.Host = testHost
	rw := httptest.NewRecorder()
	limited.ServeHTTP(rw, r)
	if rw.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d", rw.Code)
	}
	if rw.Header().Get("Retry-After") == "" {
		t.Errorf("missing Retry-After")
	}
}

func TestG2SigningHTTP_ForwardedHeaderIgnored(t *testing.T) {
	env := newTestEnv(t)
	r := httptest.NewRequest(http.MethodGet, "/sign/page", nil)
	r.RemoteAddr = testAddr
	r.Host = testHost
	r.Header.Set("X-Forwarded-For", "node-b.example")
	r.Header.Set("Forwarded", "for=node-b.example")
	rw := httptest.NewRecorder()
	env.handler.ServeHTTP(rw, r)
	if rw.Code != http.StatusOK {
		t.Fatalf("code = %d", rw.Code)
	}
	if env.whois.lastAddr != testAddr {
		t.Fatalf("whois saw %q", env.whois.lastAddr)
	}
}

func TestG2SigningHTTP_BodyTooLarge(t *testing.T) {
	env := newTestEnv(t)
	big := `{"nonce":"` + strings.Repeat("a", 70*1024) + `","tab":"tab-1"}`
	rw := env.do(t, http.MethodPost, "/sign/exchange", big, testHost)
	if rw.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_UnknownFieldRefused(t *testing.T) {
	env := newTestEnv(t)
	rw := env.do(t, http.MethodPost, "/sign/exchange",
		`{"nonce":"n","tab":"t","client_node":"node-b"}`, testHost)
	if rw.Code != http.StatusBadRequest {
		t.Fatalf("code = %d", rw.Code)
	}
	checkSecurityHeaders(t, rw)
}

func TestG2SigningHTTP_FullFlow(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	ex := env.do(t, http.MethodPost, "/sign/exchange",
		`{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	if ex.Code != http.StatusOK {
		t.Fatalf("exchange code = %d", ex.Code)
	}
	var exOut map[string]string
	_ = json.Unmarshal(ex.Body.Bytes(), &exOut)
	cred := exOut["credential"]

	req := env.do(t, http.MethodPost, "/sign/request",
		`{"credential":"`+cred+`","tab":"tab-1"}`, testHost)
	if req.Code != http.StatusOK {
		t.Fatalf("request code = %d", req.Code)
	}
	var reqOut map[string]any
	_ = json.Unmarshal(req.Body.Bytes(), &reqOut)
	entry, err := base64.StdEncoding.DecodeString(reqOut["entry"].(string))
	if err != nil || string(entry) != "canonical-entry" {
		t.Fatalf("entry = %q err = %v", entry, err)
	}
	if reqOut["confirm"] == "" || reqOut["request_id"] == "" {
		t.Fatalf("missing confirm or request id")
	}

	sub := env.do(t, http.MethodPost, "/sign/submit",
		`{"credential":"`+cred+`","tab":"tab-1","signed":"`+base64.StdEncoding.EncodeToString([]byte("signed-entry"))+`"}`, testHost)
	if sub.Code != http.StatusOK {
		t.Fatalf("submit code = %d", sub.Code)
	}
	after := env.do(t, http.MethodPost, "/sign/request",
		`{"credential":"`+cred+`","tab":"tab-1"}`, testHost)
	if after.Code != http.StatusForbidden {
		t.Fatalf("after submit code = %d", after.Code)
	}
}

func TestG2SigningHTTP_Cancel(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	ex := env.do(t, http.MethodPost, "/sign/exchange",
		`{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	var exOut map[string]string
	_ = json.Unmarshal(ex.Body.Bytes(), &exOut)
	cred := exOut["credential"]
	ca := env.do(t, http.MethodPost, "/sign/cancel",
		`{"credential":"`+cred+`","tab":"tab-1"}`, testHost)
	if ca.Code != http.StatusOK {
		t.Fatalf("cancel code = %d", ca.Code)
	}
	after := env.do(t, http.MethodPost, "/sign/request",
		`{"credential":"`+cred+`","tab":"tab-1"}`, testHost)
	if after.Code != http.StatusForbidden {
		t.Fatalf("after cancel code = %d", after.Code)
	}
}

func TestG2SigningHTTP_OriginsPassedThrough(t *testing.T) {
	env := newTestEnv(t)
	h, ok := env.handler.(interface{ WauthnConfig() wauthn.Config })
	if !ok {
		t.Fatalf("handler does not expose its wauthn config")
	}
	cfg := h.WauthnConfig()
	if cfg.RPID != testHost {
		t.Errorf("RPID = %q", cfg.RPID)
	}
	if len(cfg.Origins) != 1 || cfg.Origins[0] != "https://"+testHost {
		t.Errorf("Origins = %v", cfg.Origins)
	}
	for _, o := range cfg.Origins {
		if strings.Contains(o, "gui") {
			t.Errorf("GUI origin accepted: %q", o)
		}
	}
}
