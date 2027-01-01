package signing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// Tests of the unlock routes on the signing hostname (G2-50). The fake service is one unlock request bound to a
// client node; the node logic itself is tested in internal/node/session.

const (
	ulRID   = "rid0123456789abcdef0123456789abcd"
	ulNonce = "nonce0123456789abcdef0123456789a"
)

var _ UnlockService = (*session.Locks)(nil)

type ulService struct {
	state     string
	guiOrigin string
	submits   [][]byte
	creds     []string
	cancels   int
	limit     bool // the request is an idle-limit change (G2-50b)
}

// ulDrafts is one Go-built session.idle_limit draft per credential, as LedgerIdleLimits builds them.
func ulDrafts(principal string, ms int64, never bool, creds ...string) []session.IdleLimitDraft {
	body, _ := json.Marshal(fold.IdleLimitBody{Principal: principal, LimitMs: ms, Never: never})
	var out []session.IdleLimitDraft
	for i, c := range creds {
		e := entry.Entry{V: 1, Kind: fold.KindSessionIdleLimit, Household: "00112233445566778899aabbccddeeff",
			Signer: entry.Signer{Kind: entry.SignerCredential, ID: c}, SignerSeq: uint64(i + 3), Parents: []string{strings.Repeat("ab", 32)}, Body: body}
		raw, err := canon.Marshal(e)
		if err != nil {
			panic(err)
		}
		h, err := entry.Hash(e)
		if err != nil {
			panic(err)
		}
		out = append(out, session.IdleLimitDraft{Credential: c, Device: "Laptop " + string(rune('A'+i)), Entry: raw, Hash: h,
			Challenge: wauthn.Challenge(wauthn.EntrySign, []byte(h))})
	}
	return out
}

func (s *ulService) ok(rid, nonce, node string) bool {
	return rid == ulRID && nonce == ulNonce && node == siNode && s.state == "pending"
}

func (s *ulService) ViewRequest(rid, nonce, node string) (session.RequestView, error) {
	if !s.ok(rid, nonce, node) {
		return session.RequestView{}, errSI
	}
	if s.limit {
		return session.RequestView{Kind: session.RequestLimitChange, Principal: "owner-1", GUIOrigin: s.guiOrigin, LimitMs: 3600000,
			Drafts: ulDrafts("owner-1", 3600000, false, "Y3JlZC1h", "Y3JlZC1i")}, nil
	}
	pre := session.UnlockPreimage(rid, nonce, "owner-1", node, []byte("session-public-key-32-bytes-long"))
	return session.RequestView{Kind: session.RequestUnlock, Principal: "owner-1", GUIOrigin: s.guiOrigin, Preimage: pre, Challenge: session.UnlockChallenge(pre)}, nil
}

func (s *ulService) SubmitRequest(_ context.Context, rid, nonce, node, credential string, assertion []byte) error {
	if !s.ok(rid, nonce, node) {
		return errSI
	}
	s.submits = append(s.submits, assertion)
	s.creds = append(s.creds, credential)
	if string(assertion) != "good-assertion" {
		s.state = "refused"
		return errSI
	}
	s.state = "done"
	return nil
}

func (s *ulService) CancelUnlock(rid, nonce, node string) error {
	if !s.ok(rid, nonce, node) {
		return errSI
	}
	s.cancels++
	s.state = "refused"
	return nil
}

type ulRig struct {
	h       http.Handler
	svc     *ulService
	logs    []string
	nextHit []string
}

func newULRig(t *testing.T) *ulRig {
	t.Helper()
	rig := &ulRig{svc: &ulService{state: "pending", guiOrigin: siGUI}}
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rig.nextHit = append(rig.nextHit, r.Method+" "+r.URL.RequestURI())
		rw.WriteHeader(http.StatusTeapot)
	})
	// The layer order for G2-47: KeepSignInOpener outermost, then the unlock wrapper, then the sign-in wrapper.
	rig.h = KeepSignInOpener(NewUnlockHandler(next, UnlockConfig{
		Whois:     siWhois{},
		Bucket:    peer.NewBucket(1000, 100, func() int64 { return 1 }),
		Unlocks:   rig.svc,
		Hostnames: []string{siHost},
		Logger:    func(s string) { rig.logs = append(rig.logs, s) },
	}))
	return rig
}

func (rig *ulRig) do(method, path, addr string, body any) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "https://"+siHost+path, rd)
	req.Host = siHost
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	rig.h.ServeHTTP(rec, req)
	return rec
}

func TestG2IdleLock_UnlockPageShellAndScript(t *testing.T) {
	rig := newULRig(t)
	rec := rig.do("GET", "/signin/unlock/"+ulRID, siAddr, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/static/page_unlock.js") || !strings.Contains(rec.Body.String(), "/static/page_signin_return.js") {
		t.Fatalf("shell: %d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "unsafe-none" {
		t.Fatalf("COOP on the unlock page: %q", got)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("security headers")
	}
	if !strings.Contains(rec.Body.String(), "/static/page_decode.js") || strings.Index(rec.Body.String(), "page_decode.js") > strings.Index(rec.Body.String(), "page_unlock.js") {
		t.Fatal("the unlock page must load page_decode.js before page_unlock.js (G2-50b)")
	}
	if strings.Contains(rec.Body.String(), "page_signin.js") {
		t.Fatal("the sign-in ceremony script is on the unlock page")
	}
	js := rig.do("GET", "/static/page_unlock.js", siAddr, nil)
	if js.Code != 200 || !strings.HasPrefix(js.Header().Get("Content-Type"), "application/javascript") || !bytes.Equal(js.Body.Bytes(), unlockPageJS) {
		t.Fatalf("script: %d %q", js.Code, js.Header().Get("Content-Type"))
	}
	// Everything else goes to the next handler untouched.
	if rec := rig.do("GET", "/signin/"+ulRID, siAddr, nil); rec.Code != http.StatusTeapot || len(rig.nextHit) != 1 {
		t.Fatalf("sign-in path: %d %v", rec.Code, rig.nextHit)
	}
}

func TestG2IdleLock_UnlockRoutesNeedThePeerAndTheHost(t *testing.T) {
	rig := newULRig(t)
	if rec := rig.do("POST", "/signin/unlock/view", "192.0.2.99:1", map[string]string{"request_id": ulRID, "nonce": ulNonce}); rec.Code != http.StatusForbidden {
		t.Fatalf("unknown peer: %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "https://192.0.2.1/signin/unlock/"+ulRID, nil)
	req.RemoteAddr = siAddr
	rec := httptest.NewRecorder()
	rig.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("IP host: %d", rec.Code)
	}
}

func TestG2IdleLock_UnlockViewSubmitCancel(t *testing.T) {
	rig := newULRig(t)
	rec := rig.do("POST", "/signin/unlock/view", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce})
	var v map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	pre := session.UnlockPreimage(ulRID, ulNonce, "owner-1", siNode, []byte("session-public-key-32-bytes-long"))
	if rec.Code != 200 || v["kind"] != "unlock" || v["challenge_type"] != "session-unlock" || v["principal"] != "owner-1" || v["gui_origin"] != siGUI ||
		v["request_id"] != ulRID || v["preimage"] != base64.RawURLEncoding.EncodeToString(pre) ||
		v["challenge"] != base64.RawURLEncoding.EncodeToString(session.UnlockChallenge(pre)) {
		t.Fatalf("view: %d %v", rec.Code, v)
	}
	// Another client node, a wrong nonce or an unknown field is refused and says nothing.
	for _, c := range []struct {
		addr string
		body any
		want int
	}{
		{siAddr2, map[string]string{"request_id": ulRID, "nonce": ulNonce}, 403},
		{siAddr, map[string]string{"request_id": ulRID, "nonce": "nonce-wrong"}, 403},
		{siAddr, map[string]any{"request_id": ulRID, "nonce": ulNonce, "x": 1}, 400},
	} {
		if rec := rig.do("POST", "/signin/unlock/view", c.addr, c.body); rec.Code != c.want || strings.Contains(rec.Body.String(), ulNonce) {
			t.Errorf("%v: %d %s", c.body, rec.Code, rec.Body)
		}
	}
	// A GUI origin that is not exact is never handed to the page.
	rig.svc.guiOrigin = "https://gui.example.test/"
	if rec := rig.do("POST", "/signin/unlock/view", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce}); rec.Code != 403 {
		t.Fatalf("inexact origin: %d", rec.Code)
	}
	rig.svc.guiOrigin = siGUI

	bad := base64.RawURLEncoding.EncodeToString([]byte("bad-assertion"))
	if rec := rig.do("POST", "/signin/unlock/submit", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce, "assertion": bad}); rec.Code != 403 {
		t.Fatalf("refused submit: %d", rec.Code)
	}
	rig.svc.state = "pending"
	if rec := rig.do("POST", "/signin/unlock/submit", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce, "assertion": "%%%"}); rec.Code != 400 {
		t.Fatalf("malformed submit: %d", rec.Code)
	}
	good := base64.RawURLEncoding.EncodeToString([]byte("good-assertion"))
	rec = rig.do("POST", "/signin/unlock/submit", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce, "assertion": good})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "\"done\":true") {
		t.Fatalf("submit: %d %s", rec.Code, rec.Body)
	}
	if rec := rig.do("POST", "/signin/unlock/cancel", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce}); rec.Code != 403 {
		t.Fatalf("cancel after done: %d", rec.Code)
	}
	rig.svc.state = "pending"
	if rec := rig.do("POST", "/signin/unlock/cancel", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce}); rec.Code != 200 || rig.svc.cancels != 1 {
		t.Fatalf("cancel: %d", rec.Code)
	}
	for _, l := range rig.logs {
		if strings.Contains(l, ulNonce) || strings.Contains(l, "good-assertion") {
			t.Fatalf("log carries request data: %q", l)
		}
	}
}

func TestG2IdleLock50b_LimitChangeViewAndSubmit(t *testing.T) {
	rig := newULRig(t)
	rig.svc.limit = true
	rec := rig.do("POST", "/signin/unlock/view", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce})
	var v struct {
		Kind, RequestID, Principal, GUIOrigin, ChallengeType string
		LimitMs                                              int64 `json:"limit_ms"`
		Never                                                bool
		Drafts                                               []map[string]string
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	want := ulDrafts("owner-1", 3600000, false, "Y3JlZC1h", "Y3JlZC1i")
	var raw map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	if rec.Code != 200 || raw["kind"] != "idle-limit" || raw["challenge_type"] != "entry-sign" || raw["principal"] != "owner-1" || raw["gui_origin"] != siGUI ||
		raw["request_id"] != ulRID || v.LimitMs != 3600000 || v.Never || len(v.Drafts) != 2 {
		t.Fatalf("view: %d %s", rec.Code, rec.Body)
	}
	enc := base64.RawURLEncoding.EncodeToString
	for i, d := range v.Drafts {
		if d["credential"] != want[i].Credential || d["entry"] != enc(want[i].Entry) || d["hash"] != want[i].Hash || d["challenge"] != enc(want[i].Challenge) || d["device"] != want[i].Device {
			t.Fatalf("draft %d: %v", i, d)
		}
	}
	good := enc([]byte("good-assertion"))
	rec = rig.do("POST", "/signin/unlock/submit", siAddr, map[string]string{"request_id": ulRID, "nonce": ulNonce, "credential": "Y3JlZC1i", "assertion": good})
	if rec.Code != 200 || len(rig.svc.creds) != 1 || rig.svc.creds[0] != "Y3JlZC1i" {
		t.Fatalf("submit: %d %v", rec.Code, rig.svc.creds)
	}
}

// ulLimitVector is the JSON the limit-change page tests read: a Go-built view with two drafts.
func ulLimitVector(t *testing.T) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	var drafts []map[string]string
	for _, d := range ulDrafts("owner-1", 3600000, false, "Y3JlZC1h", "Y3JlZC1i") {
		drafts = append(drafts, map[string]string{"credential": d.Credential, "device": d.Device, "entry": enc(d.Entry), "hash": d.Hash, "challenge": enc(d.Challenge)})
	}
	var never []map[string]string
	for _, d := range ulDrafts("owner-1", 0, true, "Y3JlZC1h") {
		never = append(never, map[string]string{"credential": d.Credential, "device": d.Device, "entry": enc(d.Entry), "hash": d.Hash, "challenge": enc(d.Challenge)})
	}
	b, err := json.Marshal(map[string]any{"drafts": drafts, "never": never})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestG2IdleLock_UnlockPageJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the unlock page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	pre := fx13bUnlockPreimage() // G3-FX13b: one source with pagetest/vectors.json
	cmd := exec.Command(node, "--test", filepath.Join(dir, "unlock.test.mjs"))
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "SKEIN_UNLOCK_VECTOR="+base64.RawURLEncoding.EncodeToString(pre),
		"SKEIN_UNLOCK_CHALLENGE="+base64.RawURLEncoding.EncodeToString(session.UnlockChallenge(pre)), "SKEIN_LIMIT_VECTOR="+ulLimitVector(t))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node unlock page tests failed: %v\n%s", err, out)
	}
}

func TestG2IdleLock_UnlockSourceHasNoForbiddenConstructs(t *testing.T) {
	for _, name := range []string{"page_unlock.js", "unlockhttp.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML`), regexp.MustCompile(`\beval\s*\(|new Function`),
			regexp.MustCompile(`document\.cookie|localStorage`), regexp.MustCompile(`setTimeout|setInterval|time\.Sleep|time\.After|NewTicker|NewTimer`),
			regexp.MustCompile(`postMessage\([^)]*["']\*["']`), regexp.MustCompile(`location\.(href|assign|replace)\s*[=(]`), regexp.MustCompile(`\bgo func`),
			regexp.MustCompile(`(?i)unlock_?` + "a" + `t\b|not_?` + "be" + `fore|cool(ing|off)|delay_` + "until")} {
			if re.Match(src) {
				t.Errorf("%s matches %s", name, re)
			}
		}
	}
}
