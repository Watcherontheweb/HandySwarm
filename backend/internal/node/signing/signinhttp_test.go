package signing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/peer"
)

const (
	siHost   = "signer.example.test"
	siAddr   = "198.51.100.7:4433"
	siNode   = "client-node-1"
	siOther  = "client-node-2"
	siAddr2  = "198.51.100.8:4433"
	siGUI    = "https://gui.example.test"
	siNonce  = "nonce_AAAA"
	siTab    = "tab-1"
	siCredOK = "pagecred_1"
)

type siWhois struct{ err error }

func (w siWhois) Lookup(_ context.Context, addr string) (peer.Peer, error) {
	if w.err != nil {
		return peer.Peer{}, w.err
	}
	switch addr {
	case siAddr:
		return peer.Peer{NodeID: siNode}, nil
	case siAddr2:
		return peer.Peer{NodeID: siOther}, nil
	}
	return peer.Peer{}, peer.ErrUnknownPeer
}

// siService is a fake G2-45 sign-in service: one sign-in, bound to the client node and tab that exchanged it.
type siService struct {
	now, expires int64
	consumed     bool
	node, tab    string
	state        string // pending, done, refused
	cert         []byte
	finishes     int
	gotAssertion []byte
	guiOrigin    string
}

var errSI = errors.New("refused")

func newSIService() *siService {
	return &siService{now: 10, expires: 100, state: "pending", cert: []byte("skein-session-cert-v1\x00node-built"), guiOrigin: siGUI}
}

func (s *siService) ExchangeSignIn(nonce, clientNode, tab string) (string, error) {
	if s.now >= s.expires || nonce != siNonce || s.state != "pending" {
		return "", errSI
	}
	if s.consumed {
		if clientNode == s.node && tab == s.tab {
			return siCredOK, nil
		}
		return "", errSI
	}
	if clientNode != siNode {
		return "", errSI
	}
	s.consumed, s.node, s.tab = true, clientNode, tab
	return siCredOK, nil
}

func (s *siService) bound(cred, clientNode, tab string) bool {
	return cred == siCredOK && s.consumed && clientNode == s.node && tab == s.tab && s.state == "pending" && s.now < s.expires
}

func (s *siService) ViewSignIn(cred, clientNode, tab string) (SignInView, error) {
	if !s.bound(cred, clientNode, tab) {
		return SignInView{}, errSI
	}
	return SignInView{RequestID: "req_1", Cert: s.cert, Challenge: []byte("challenge-bytes"), GUIOrigin: s.guiOrigin, Tier: "shared",
		Summary: []SignInField{{Label: "Device", Value: "shared"}}}, nil
}

func (s *siService) FinishSignIn(cred, clientNode, tab string, cert, assertion []byte) error {
	s.finishes++
	if !s.bound(cred, clientNode, tab) {
		return errSI
	}
	s.gotAssertion = assertion
	if !bytes.Equal(cert, s.cert) || string(assertion) != "good-assertion" {
		s.state = "refused"
		return errSI
	}
	s.state = "done"
	return nil
}

func (s *siService) CancelSignIn(cred, clientNode, tab string) error {
	if !s.bound(cred, clientNode, tab) {
		return errSI
	}
	s.state = "refused"
	return nil
}

type siRig struct {
	h       http.Handler
	svc     *siService
	logs    []string
	nextHit []string
}

func newSIRig(t *testing.T) *siRig {
	t.Helper()
	rig := &siRig{svc: newSIService()}
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rig.nextHit = append(rig.nextHit, r.Method+" "+r.URL.RequestURI())
		rw.Header().Set("X-Next", "1")
		rw.WriteHeader(http.StatusTeapot)
	})
	// The layer order of G2-47: KeepSignInOpener outermost, then the sign-in wrapper, then G2-16's handler.
	rig.h = KeepSignInOpener(NewSignInHandler(next, SignInConfig{
		Whois:     siWhois{},
		Bucket:    peer.NewBucket(1000, 100, func() int64 { return 1 }),
		SignIns:   rig.svc,
		Hostnames: []string{siHost},
		Logger:    func(s string) { rig.logs = append(rig.logs, s) },
	}))
	return rig
}

func (rig *siRig) req(method, path, body string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, "https://"+siHost+path, nil)
	} else {
		r = httptest.NewRequest(method, "https://"+siHost+path, strings.NewReader(body))
	}
	r.RemoteAddr = siAddr
	for _, m := range mod {
		m(r)
	}
	rec := httptest.NewRecorder()
	rig.h.ServeHTTP(rec, r)
	return rec
}

func fromAddr(a string) func(*http.Request) { return func(r *http.Request) { r.RemoteAddr = a } }

func siJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return m
}

func checkSIHeaders(t *testing.T, rec *httptest.ResponseRecorder, coop string) {
	t.Helper()
	h := rec.Header()
	for k, v := range map[string]string{"Content-Security-Policy": securityPolicy, "Cross-Origin-Opener-Policy": coop,
		"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if h.Get("Set-Cookie") != "" || h.Get("Clear-Site-Data") != "" {
		t.Error("cookie or clear-site-data sent")
	}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (rig *siRig) exchange(t *testing.T) {
	t.Helper()
	rec := rig.req("POST", "/signin/exchange", "{\"nonce\":\""+siNonce+"\",\"tab\":\""+siTab+"\"}")
	if rec.Code != 200 {
		t.Fatalf("exchange %d %s", rec.Code, rec.Body)
	}
}

func shellBytes(t *testing.T) []byte {
	t.Helper()
	b, err := shellAssets.ReadFile("shell.html")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestG2SignInHTTP_GETReturnsG2_16sShellUnchanged(t *testing.T) {
	rig := newSIRig(t)
	want := shellBytes(t)
	for _, p := range []string{"/signin/req_1", "/signin/req_1?nonce=x&gui=https://evil.example", "/signin/exchange", "/signin/a/b"} {
		rec := rig.req("GET", p, "")
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Body)
		}
		if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: content type %q", p, rec.Header().Get("Content-Type"))
		}
		checkSIHeaders(t, rec, signInOpenerPolicy)
	}
	if len(rig.nextHit) != 0 {
		t.Fatalf("signin GETs reached next: %v", rig.nextHit)
	}
}

// The wrapper leaves COOP to KeepSignInOpener (brief A1): on its own, its /signin/ answers carry G2-16's same-origin.
func TestG2SignInHTTP_WrapperDoesNotSetTheOpenerPolicyItself(t *testing.T) {
	h := NewSignInHandler(http.NotFoundHandler(), SignInConfig{Whois: siWhois{}, SignIns: newSIService(), Hostnames: []string{siHost}})
	r := httptest.NewRequest("GET", "https://"+siHost+"/signin/req_1", nil)
	r.RemoteAddr = siAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	checkSIHeaders(t, rec, "same-origin")
}

func TestG2SignInHTTP_RequestRefusesAnInvalidRecordedGUIOrigin(t *testing.T) {
	for _, o := range []string{"", "*", "http://gui.example.test", "https://gui.example.test/", "https://gui.example.test/x", "https://192.0.2.1", "https://[2001:db8::1]", "https://*.example.test", "https://gui.example.test\"><script>"} {
		rig := newSIRig(t)
		rig.svc.guiOrigin = o
		rig.exchange(t)
		rec := rig.req("POST", "/signin/request", "{\"credential\":\""+siCredOK+"\",\"tab\":\""+siTab+"\"}")
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "cert") {
			t.Errorf("%q: %d %s", o, rec.Code, rec.Body)
		}
	}
}

func TestG2SignInHTTP_OtherPathsReachNextUnchanged(t *testing.T) {
	rig := newSIRig(t)
	for _, p := range []string{"/sign/req_1", "/", "/signinx", "/static/shell.js", "/signin"} {
		rec := rig.req("GET", p, "")
		if rec.Code != http.StatusTeapot || rec.Header().Get("X-Next") != "1" {
			t.Errorf("%s: %d", p, rec.Code)
		}
		if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "" {
			t.Errorf("%s: wrapper added COOP %q", p, got)
		}
	}
	if len(rig.nextHit) != 5 {
		t.Fatalf("next saw %v", rig.nextHit)
	}
}

func TestG2SignInHTTP_ServesItsPageScripts(t *testing.T) {
	rig := newSIRig(t)
	for name, path := range map[string]string{"page_signin.js": "/static/page_signin.js", "page_guard.js": "/static/page_guard.js", "page_signin_return.js": "/static/page_signin_return.js"} {
		want, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		rec := rig.req("GET", path, "")
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), want) || rec.Header().Get("Content-Type") != "application/javascript; charset=utf-8" {
			t.Errorf("%s: %d", path, rec.Code)
		}
		checkSIHeaders(t, rec, "same-origin")
	}
}

func TestG2SignInHTTP_Protections(t *testing.T) {
	rig := newSIRig(t)
	if rec := rig.req("GET", "/signin/req_1", "", func(r *http.Request) { r.Host = "192.0.2.4" }); rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("ip literal host: %d", rec.Code)
	}
	if rec := rig.req("GET", "/signin/req_1", "", func(r *http.Request) { r.Host = "other.example.test" }); rec.Code != http.StatusForbidden {
		t.Errorf("unknown host: %d", rec.Code)
	}
	if rec := rig.req("GET", "/signin/req_1", "", fromAddr("203.0.113.9:1")); rec.Code != http.StatusForbidden {
		t.Errorf("whois failure: %d", rec.Code)
	}
	empty := newSIRig(t)
	empty.h = NewSignInHandler(http.NotFoundHandler(), SignInConfig{Whois: siWhois{}, Bucket: peer.NewBucket(0.0001, 1, func() int64 { return 1 }),
		SignIns: empty.svc, Hostnames: []string{siHost}})
	empty.req("GET", "/signin/req_1", "")
	if rec := empty.req("GET", "/signin/req_1", ""); rec.Code != http.StatusTooManyRequests {
		t.Errorf("empty bucket: %d", rec.Code)
	}
	// Forwarded headers never choose the client node.
	rec := rig.req("POST", "/signin/exchange", "{\"nonce\":\""+siNonce+"\",\"tab\":\""+siTab+"\"}", fromAddr(siAddr2), func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		r.Header.Set("Forwarded", "for=198.51.100.7")
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("forwarded header: %d", rec.Code)
	}
	// A cookie is logged and ignored.
	rec = rig.req("POST", "/signin/exchange", "{\"nonce\":\""+siNonce+"\",\"tab\":\""+siTab+"\"}", func(r *http.Request) { r.Header.Set("Cookie", "a=b") })
	if rec.Code != 200 {
		t.Errorf("cookie request: %d", rec.Code)
	}
	checkSIHeaders(t, rec, signInOpenerPolicy)
	logged := false
	for _, l := range rig.logs {
		logged = logged || strings.Contains(l, "Cookie")
	}
	if !logged {
		t.Error("cookie not logged")
	}
	big := "{\"nonce\":\"" + strings.Repeat("a", 70*1024) + "\",\"tab\":\"t\"}"
	if rec := rig.req("POST", "/signin/exchange", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("big body: %d", rec.Code)
	}
	if rec := rig.req("POST", "/signin/exchange", "{\"nonce\":\"n\",\"tab\":\"t\",\"x\":1}"); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
	if rec := rig.req("PUT", "/signin/exchange", "{}"); rec.Code != http.StatusNotFound {
		t.Errorf("PUT: %d", rec.Code)
	}
}

func TestG2SignInHTTP_Exchange(t *testing.T) {
	rig := newSIRig(t)
	body := "{\"nonce\":\"" + siNonce + "\",\"tab\":\"" + siTab + "\"}"
	rec := rig.req("POST", "/signin/exchange", body)
	if rec.Code != 200 {
		t.Fatalf("exchange: %d", rec.Code)
	}
	m := siJSON(t, rec)
	if m["credential"] != siCredOK || m["kind"] != "signin" || len(m) != 2 {
		t.Fatalf("exchange body %v", m)
	}
	checkSIHeaders(t, rec, signInOpenerPolicy)
	if again := rig.req("POST", "/signin/exchange", body); again.Code != 200 || siJSON(t, again)["credential"] != siCredOK {
		t.Fatal("same tab repeat")
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other tab":  rig.req("POST", "/signin/exchange", "{\"nonce\":\""+siNonce+"\",\"tab\":\"tab-2\"}"),
		"other node": rig.req("POST", "/signin/exchange", body, fromAddr(siAddr2)),
		"bad nonce":  rig.req("POST", "/signin/exchange", "{\"nonce\":\"nonce_BBBB\",\"tab\":\""+siTab+"\"}"),
	} {
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), siNonce) || strings.Contains(rec.Body.String(), siCredOK) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	expired := newSIRig(t)
	expired.svc.now = expired.svc.expires
	if rec := expired.req("POST", "/signin/exchange", body); rec.Code != http.StatusForbidden {
		t.Errorf("expired: %d", rec.Code)
	}
}

func TestG2SignInHTTP_Request(t *testing.T) {
	rig := newSIRig(t)
	rig.exchange(t)
	body := "{\"credential\":\"" + siCredOK + "\",\"tab\":\"" + siTab + "\"}"
	rec := rig.req("POST", "/signin/request", body)
	if rec.Code != 200 {
		t.Fatalf("request: %d %s", rec.Code, rec.Body)
	}
	m := siJSON(t, rec)
	if m["kind"] != "signin" || m["request_id"] != "req_1" || m["cert"] != b64u(rig.svc.cert) || m["challenge_type"] != "session-cert" ||
		m["challenge"] != b64u([]byte("challenge-bytes")) || m["gui_origin"] != siGUI || m["tier"] != "shared" {
		t.Fatalf("request body %v", m)
	}
	if s, ok := m["summary"].([]any); !ok || len(s) != 1 {
		t.Fatalf("summary %v", m["summary"])
	}
	if strings.ContainsAny(m["cert"].(string), "=+/") {
		t.Fatal("cert is not unpadded base64url")
	}
	if rec := rig.req("POST", "/signin/request", "{\"credential\":\""+siCredOK+"\",\"tab\":\"tab-2\"}"); rec.Code != http.StatusForbidden {
		t.Errorf("other tab: %d", rec.Code)
	}
	if rec := rig.req("POST", "/signin/request", body, fromAddr(siAddr2)); rec.Code != http.StatusForbidden {
		t.Errorf("other node: %d", rec.Code)
	}
}

func submitBody(cert []byte, assertion string) string {
	return "{\"credential\":\"" + siCredOK + "\",\"tab\":\"" + siTab + "\",\"cert\":\"" + b64u(cert) + "\",\"assertion\":\"" + b64u([]byte(assertion)) + "\"}"
}

func TestG2SignInHTTP_SubmitFinishes(t *testing.T) {
	rig := newSIRig(t)
	rig.exchange(t)
	rec := rig.req("POST", "/signin/submit", submitBody(rig.svc.cert, "good-assertion"))
	if rec.Code != 200 || siJSON(t, rec)["done"] != true || rig.svc.state != "done" {
		t.Fatalf("submit: %d %s %s", rec.Code, rec.Body, rig.svc.state)
	}
	if string(rig.svc.gotAssertion) != "good-assertion" {
		t.Fatal("assertion bytes not passed on")
	}
	// The credential is dead afterwards.
	if rec := rig.req("POST", "/signin/request", "{\"credential\":\""+siCredOK+"\",\"tab\":\""+siTab+"\"}"); rec.Code != http.StatusForbidden {
		t.Errorf("request after submit: %d", rec.Code)
	}
	if rec := rig.req("POST", "/signin/submit", submitBody(rig.svc.cert, "good-assertion")); rec.Code != http.StatusForbidden {
		t.Errorf("second submit: %d", rec.Code)
	}
}

func TestG2SignInHTTP_SubmitRefusals(t *testing.T) {
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)-1] ^= 1; return c }
	for name, mk := range map[string]func(s *siService) string{
		"cert differs by a byte": func(s *siService) string { return submitBody(flip(s.cert), "good-assertion") },
		"bad assertion":          func(s *siService) string { return submitBody(s.cert, "bad-assertion") },
		"another challenge type": func(s *siService) string { return submitBody(s.cert, "entry-sign-assertion") },
		"cert not base64url": func(s *siService) string {
			return strings.Replace(submitBody(s.cert, "good-assertion"), "\"cert\":\"", "\"cert\":\"+/=", 1)
		},
		"assertion not base64url": func(s *siService) string {
			return strings.Replace(submitBody(s.cert, "good-assertion"), "\"assertion\":\"", "\"assertion\":\"==", 1)
		},
	} {
		rig := newSIRig(t)
		rig.exchange(t)
		rec := rig.req("POST", "/signin/submit", mk(rig.svc))
		if rec.Code == 200 || rig.svc.state == "done" {
			t.Errorf("%s: %d state %s", name, rec.Code, rig.svc.state)
		}
		if strings.Contains(rec.Body.String(), "done") {
			t.Errorf("%s: body %s", name, rec.Body)
		}
	}
}

func TestG2SignInHTTP_CancelRefusesTheSignIn(t *testing.T) {
	rig := newSIRig(t)
	rig.exchange(t)
	rec := rig.req("POST", "/signin/cancel", "{\"credential\":\""+siCredOK+"\",\"tab\":\""+siTab+"\"}")
	if rec.Code != 200 || rec.Body.String() != "{}\n" || rig.svc.state != "refused" {
		t.Fatalf("cancel: %d %q %s", rec.Code, rec.Body, rig.svc.state)
	}
	if rec := rig.req("POST", "/signin/submit", submitBody(rig.svc.cert, "good-assertion")); rec.Code != http.StatusForbidden || rig.svc.state == "done" {
		t.Fatalf("submit after cancel: %d", rec.Code)
	}
}

func TestG2SignInHTTP_NoSecretInLogs(t *testing.T) {
	rig := newSIRig(t)
	rig.exchange(t)
	rig.req("POST", "/signin/exchange", "{\"nonce\":\""+siNonce+"\",\"tab\":\"tab-2\"}", func(r *http.Request) { r.Header.Set("Cookie", "c=d") })
	rig.req("POST", "/signin/request", "{\"credential\":\""+siCredOK+"\",\"tab\":\"tab-9\"}")
	rig.req("POST", "/signin/submit", submitBody(rig.svc.cert, "bad-assertion"))
	rig.req("POST", "/signin/cancel", "{\"credential\":\""+siCredOK+"\",\"tab\":\""+siTab+"\"}")
	all := strings.Join(rig.logs, "\n")
	for _, s := range []string{siNonce, siCredOK, b64u(rig.svc.cert), string(rig.svc.cert), "bad-assertion", b64u([]byte("bad-assertion"))} {
		if strings.Contains(all, s) {
			t.Errorf("a log line carries %q", s)
		}
	}
	if len(rig.logs) == 0 {
		t.Fatal("refusals were not logged at all")
	}
}

// The gate2-shared forbidden identifiers are checked tree-wide by internal/node/expiry's scan.
func TestG2SignInHTTP_SafetyOfTheNewGoFiles(t *testing.T) {
	src, err := os.ReadFile("signinhttp.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, re := range []*regexp.Regexp{regexp.MustCompile(`time\.(Sleep|After|NewTimer|NewTicker|Tick|Now)\b`), regexp.MustCompile(`\bgo\s+(func|[a-zA-Z_]+\()`), regexp.MustCompile(`Set-Cookie|Clear-Site-Data`)} {
		if re.Match(src) {
			t.Errorf("signinhttp.go matches %s", re)
		}
	}
}

func TestG2SignInPage_JS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	vector := fx13bCertVector() // G3-FX13b: one source with pagetest/vectors.json
	cmd := exec.Command(node, "--test", filepath.Join(dir, "signin.test.mjs"))
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "SKEIN_CERT_VECTOR="+b64u(vector))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node sign-in page tests failed: %v\n%s", err, out)
	}
}

func TestG2SignInPage_SourceHasNoForbiddenConstructs(t *testing.T) {
	for _, name := range []string{"page_signin.js", "page_guard.js"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML`), regexp.MustCompile(`\beval\s*\(|new Function`),
			regexp.MustCompile(`document\.cookie|localStorage`), regexp.MustCompile(`setTimeout|setInterval`),
			regexp.MustCompile(`postMessage\([^)]*["']\*["']`), regexp.MustCompile(`location\.(href|assign|replace)\s*[=(]`)} {
			if re.Match(src) {
				t.Errorf("%s matches %s", name, re)
			}
		}
	}
}
