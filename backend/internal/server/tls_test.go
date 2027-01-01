package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/tlsutil"
)

// Over HTTPS with the self-signed loopback certificate: TLS 1.3 only, __Host- Secure cookie, and the
// cookie-authenticated gateway over wss:// with the https Origin. HSTS is off unless explicitly enabled (it would pin
// https for every localhost port in the browser for a year).
func TestTLS_HTTPSAndWSS(t *testing.T) {
	t.Run("default: no HSTS", func(t *testing.T) { tlsScenario(t, false) })
	t.Run("HSTS opted in", func(t *testing.T) { tlsScenario(t, true) })
}

func tlsScenario(t *testing.T, hsts bool) {
	certFile, keyFile, _, err := tlsutil.SelfSigned(filepath.Join(t.TempDir(), "tls"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsutil.ServerConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "skein.db")
	st := openDB(t, path)
	if ok, err := SeedDemo(st, testPW, testArgon); !ok || err != nil {
		t.Fatal(ok, err)
	}
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	origin := "https://" + addr
	a := testArgon
	srv := New(Options{Store: st, AllowedHosts: []string{addr}, AllowedOrigins: []string{origin}, SecureCookie: true, HSTS: hsts, Argon: &a, AgentDelay: 0.01, Logf: t.Logf})
	ts.Config.Handler = srv
	ts.TLS = cfg
	ts.StartTLS()
	defer func() { srv.Close(); ts.Close(); st.Close() }()

	pem, _ := os.ReadFile(certFile)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}}}

	post := func(path string, body any, cookie string) *http.Response {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", origin+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Skein-Request", "1")
		req.Header.Set("Origin", origin)
		if cookie != "" {
			req.Header.Set("Cookie", "__Host-skein_session="+cookie)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	res := post("/api/auth/login", map[string]string{"username": "owner", "password": testPW}, "")
	if res.StatusCode != 200 || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("login over TLS: %d %+v", res.StatusCode, res.TLS)
	}
	sc := res.Header.Get("Set-Cookie")
	for _, want := range []string{"__Host-skein_session=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Fatalf("cookie %q lacks %s", sc, want)
		}
	}
	if strings.Contains(sc, "Domain=") {
		t.Fatal("__Host- cookie must not set Domain")
	}
	sts := res.Header.Get("Strict-Transport-Security")
	if hsts && sts != "max-age=31536000; includeSubDomains" || !hsts && sts != "" {
		t.Fatalf("HSTS = %q (opted in: %v)", sts, hsts)
	}
	for _, p := range []string{"/", "/api/auth/session"} { // static and API responses alike
		r, err := client.Get(origin + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if got := r.Header.Get("Strict-Transport-Security") != ""; got != hsts {
			t.Fatalf("GET %s: HSTS present = %v, want %v", p, got, hsts)
		}
	}
	var cookie string
	for _, c := range res.Cookies() {
		if c.Name == "__Host-skein_session" {
			cookie = c.Value
		}
	}
	// without the cookie: 401
	if r := post("/api/jobs/x/cancel", map[string]any{}, ""); r.StatusCode != 401 {
		t.Fatalf("no cookie: %d", r.StatusCode)
	}

	// wss:// with the https Origin and the __Host- cookie
	h := http.Header{"Origin": {origin}, "Cookie": {"__Host-skein_session=" + cookie}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://"+addr+"/ws", &websocket.DialOptions{HTTPClient: client, HTTPHeader: h})
	if err != nil {
		t.Fatalf("wss: %v", err)
	}
	ev := next(t, ws)
	var rp model.ReadyPayload
	_ = json.Unmarshal(ev.D.(json.RawMessage), &rp)
	if ev.T != "READY" || rp.UserID != "u-owner" {
		t.Fatalf("first wss frame %s %s", ev.T, rp.UserID)
	}
	ws.CloseNow()
	// an http:// Origin is refused on the HTTPS server
	h.Set("Origin", "http://"+addr)
	if _, _, err := websocket.Dial(ctx, "wss://"+addr+"/ws", &websocket.DialOptions{HTTPClient: client, HTTPHeader: h}); err == nil {
		t.Fatal("wss accepted an http:// Origin")
	}

	// TLS 1.2 clients are refused
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MaxVersion: tls.VersionTLS12}}}
	if _, err := old.Get(origin + "/api/auth/session"); err == nil {
		t.Fatal("TLS 1.2 handshake accepted")
	}
}
