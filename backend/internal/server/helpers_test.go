package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/store"
)

// testPW is the demo household's password in tests; testArgon keeps argon2id cheap (one test uses auth.Default).
const testPW = "correct horse battery staple"

var testArgon = auth.Params{Memory: 1024, Time: 1, Threads: 1, KeyLen: 32}

var usernames = map[string]string{"u-owner": "owner", "u-madam": "madam", "u-ym": "young-master", "u-miss": "miss"}

// openDB opens (or reopens) a SQLite file for a test.
func openDB(t *testing.T, path string) *store.SQLite {
	t.Helper()
	st, err := store.OpenSQLite(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

type env struct {
	t      *testing.T
	db     *store.SQLite
	dbPath string
	ts     *httptest.Server
	srv    *Server
	origin string
}

// newEnv starts a server on a fresh temp-file SQLite database seeded with the demo household.
func newEnv(t *testing.T, mut func(*Options)) *env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "skein.db")
	st := openDB(t, path)
	if ok, err := SeedDemo(st, testPW, testArgon); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	return newEnvOn(t, st, path, mut)
}

// newEnvOn starts a server on an existing store (empty for bootstrap tests, reopened for restart tests).
func newEnvOn(t *testing.T, st *store.SQLite, path string, mut func(*Options)) *env {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	a := testArgon
	opt := Options{AccountDelayBase: time.Millisecond, AccountDelayMax: 10 * time.Millisecond, Store: st, AllowedHosts: []string{addr}, AllowedOrigins: []string{"http://" + addr}, AgentDelay: 0.01, Logf: t.Logf, Argon: &a}
	if mut != nil {
		mut(&opt)
	}
	srv := New(opt)
	wireFakeNode(srv) // G3-55r: set B and messages live on the node; tests talk to a fake one
	ts.Config.Handler = srv
	ts.Start()
	e := &env{t: t, db: st, dbPath: path, ts: ts, srv: srv, origin: "http://" + addr}
	t.Cleanup(e.stop)
	return e
}

func (e *env) stop() {
	if e.srv != nil {
		e.srv.Close()
		e.ts.Close()
		_ = e.db.Close()
		e.srv = nil
	}
}

type reqOpt struct {
	cookie  string
	noCSRF  bool
	origin  *string
	host    string
	headers map[string]string
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (r resp) errMsg() string {
	var e struct{ Error string }
	_ = json.Unmarshal(r.body, &e)
	return e.Error
}

func (e *env) do(method, path string, body any, o reqOpt) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !o.noCSRF {
		req.Header.Set("X-Skein-Request", "1")
	}
	if o.origin != nil {
		if *o.origin != "" {
			req.Header.Set("Origin", *o.origin)
		}
	} else if method != http.MethodGet {
		req.Header.Set("Origin", e.origin)
	}
	if o.host != "" {
		req.Host = o.host
	}
	for k, v := range o.headers {
		req.Header.Set(k, v)
	}
	if o.cookie != "" {
		req.Header.Set("Cookie", "skein_session="+o.cookie)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, b}
}

// login signs a demo person in with their password and returns the session cookie value.
func (e *env) login(uid string) string {
	e.t.Helper()
	return e.loginAs(usernames[uid], testPW)
}

func (e *env) loginAs(username, password string) string {
	e.t.Helper()
	r := e.do("POST", "/api/auth/login", map[string]string{"username": username, "password": password}, reqOpt{})
	if r.status != 200 {
		e.t.Fatalf("login %s: %d %s", username, r.status, r.body)
	}
	return cookieOf(e.t, r)
}

func cookieOf(t *testing.T, r resp) string {
	t.Helper()
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if strings.HasSuffix(c.Name, "skein_session") && c.Value != "" {
			return c.Value
		}
	}
	t.Fatalf("no session cookie (%d %s)", r.status, r.body)
	return ""
}

func str(s string) *string { return &s }

func wantStatus(t *testing.T, r resp, want int, contains string) {
	t.Helper()
	if r.status != want {
		t.Fatalf("status %d, want %d (%s)", r.status, want, r.body)
	}
	if contains != "" && !strings.Contains(r.errMsg(), contains) {
		t.Fatalf("error %q does not mention %q", r.errMsg(), contains)
	}
}
