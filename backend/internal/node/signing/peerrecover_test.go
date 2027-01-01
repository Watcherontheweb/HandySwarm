package signing_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"skeinworks/shim/internal/node/peerrecover"
	"skeinworks/shim/internal/node/signing"
)

// G3-36: the peer recovery ceremony on the signing hostname. A fake service
// stands in for the node's recovery board.

type fakePeerRecover struct {
	used      map[string]bool // code hashes already redeemed
	starts    []string        // code hash|client node
	registers []string        // recovery id|client node|tag
	seals     []string
	binds     []string
	pub       []byte // registered credential public key
}

func (f *fakePeerRecover) Start(codeHash, node string) (signing.PeerRecoverStart, error) {
	f.starts = append(f.starts, codeHash+"|"+node)
	if f.used[codeHash] {
		return signing.PeerRecoverStart{}, signing.ErrPeerCodeUsed
	}
	if f.used == nil {
		f.used = map[string]bool{}
	}
	f.used[codeHash] = true
	return signing.PeerRecoverStart{Household: "hh-test", RecoveryID: "rec-1", Challenge: []byte("challenge-bytes-32-long-xxxxxxxx")}, nil
}

func (f *fakePeerRecover) Register(recoveryID, node, tag string, cd, att []byte) ([]byte, error) {
	f.registers = append(f.registers, recoveryID+"|"+node+"|"+tag)
	return []byte(`{"kind":"recovery.register"}`), nil
}

func (f *fakePeerRecover) Seal(recoveryID, node string, sig []byte) ([]byte, error) {
	f.seals = append(f.seals, recoveryID+"|"+node)
	return f.pub, nil
}

func (f *fakePeerRecover) Pending(nonce, node string) (string, []byte, error) {
	if nonce != "nonce-ok" {
		return "", nil, errors.New("unknown nonce, for a reason the page must not see")
	}
	return "rec-1", f.pub, nil
}

func (f *fakePeerRecover) Bind(nonce, node, tab string) (string, error) {
	f.binds = append(f.binds, nonce+"|"+node+"|"+tab)
	return "req-1", nil
}

type prEnv struct {
	h    http.Handler
	svc  *fakePeerRecover
	logs *[]string
}

func newPREnv(t *testing.T, codeBucket *peer.Bucket) *prEnv {
	t.Helper()
	env := newTestEnv(t)
	svc := &fakePeerRecover{pub: bytes.Repeat([]byte{7}, 77)}
	h := signing.NewPeerRecoverHandler(env.handler, signing.PeerRecoverConfig{
		Whois:      env.whois,
		Bucket:     peer.NewBucket(1000, 100, func() int64 { return env.now }),
		CodeBucket: codeBucket,
		Service:    svc,
		Hostnames:  []string{testHost},
		RPID:       testHost,
		Logger:     func(s string) { *env.logs = append(*env.logs, s) },
	})
	return &prEnv{h: signing.KeepSignInOpener(h), svc: svc, logs: env.logs}
}

func (e *prEnv) post(t *testing.T, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.RemoteAddr = testAddr
	r.Host = testHost
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func (e *prEnv) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = testAddr
	r.Host = testHost
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var prCode = bytes.Repeat([]byte{0x42}, 32)

func prHash() string { s := sha256.Sum256(prCode); return hex.EncodeToString(s[:]) }

func (e *prEnv) start(t *testing.T, tab string) (int, map[string]any) {
	w, out := e.post(t, "/recover/peer/start", map[string]string{"code_hash": prHash(), "tab": tab})
	return w.Code, out
}

func TestG3PeerRecoverCeremony_GetReturnsShellOnly(t *testing.T) {
	e := newPREnv(t, nil)
	var first []byte
	for _, p := range []string{"/recover/peer/", "/recover/peer/x?c=" + prHash(), "/signin/peer-recover/rec-1"} {
		w := e.get(t, p)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("GET %s: %d %s", p, w.Code, w.Header().Get("Content-Type"))
		}
		if first == nil {
			first = w.Body.Bytes()
		} else if !bytes.Equal(first, w.Body.Bytes()) {
			t.Fatalf("GET %s is not the shared shell", p)
		}
		if bytes.Contains(w.Body.Bytes(), []byte(prHash())) || bytes.Contains(w.Body.Bytes(), []byte("rec-1")) {
			t.Fatalf("GET %s reflects request data", p)
		}
	}
	if len(e.svc.starts) != 0 {
		t.Fatal("a GET reached the service")
	}
	js := e.get(t, "/static/page_peer_recover.js")
	if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "application/javascript") {
		t.Fatalf("asset: %d", js.Code)
	}
	// The target page is standalone (same-origin COOP); the recoverer page is a
	// GUI popup (unsafe-none, via KeepSignInOpener on /signin/).
	if c := e.get(t, "/recover/peer/").Header().Get("Cross-Origin-Opener-Policy"); c != "same-origin" {
		t.Fatalf("target page COOP %q", c)
	}
	if c := e.get(t, "/signin/peer-recover/rec-1").Header().Get("Cross-Origin-Opener-Policy"); c != "unsafe-none" {
		t.Fatalf("recoverer popup COOP %q", c)
	}
	// Other paths still reach the wrapped handler.
	if w := e.get(t, "/sign/abc"); w.Code == http.StatusNotFound && len(e.svc.starts) != 0 {
		t.Fatal("unrelated path handled by the ceremony")
	}
}

func TestG3PeerRecoverCeremony_BucketBeforeCompare(t *testing.T) {
	e := newPREnv(t, peer.NewBucket(0, 1, func() int64 { return 1000 }))
	if code, _ := e.start(t, "tab-a"); code != http.StatusOK {
		t.Fatalf("first start: %d", code)
	}
	w, _ := e.post(t, "/recover/peer/start", map[string]string{"code_hash": strings.Repeat("0", 64), "tab": "tab-b"})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second start with an empty per-peer bucket: %d, want 429", w.Code)
	}
	if len(e.svc.starts) != 1 {
		t.Fatalf("the code was compared before the bucket: %d lookups", len(e.svc.starts))
	}
	// A malformed hash still spends a token and is refused without a lookup.
	e2 := newPREnv(t, nil)
	if w, _ := e2.post(t, "/recover/peer/start", map[string]string{"code_hash": "zz", "tab": "t"}); w.Code != http.StatusBadRequest || len(e2.svc.starts) != 0 {
		t.Fatalf("malformed hash: %d, %d lookups", w.Code, len(e2.svc.starts))
	}
	// The raw code is never accepted: the body has no field for it.
	if w, _ := e2.post(t, "/recover/peer/start", map[string]string{"code": base64.RawURLEncoding.EncodeToString(prCode), "tab": "t"}); w.Code != http.StatusBadRequest {
		t.Fatalf("raw code accepted: %d", w.Code)
	}
}

func TestG3PeerRecoverCeremony_CodeSingleUse(t *testing.T) {
	e := newPREnv(t, nil)
	code, out := e.start(t, "tab-a")
	if code != http.StatusOK || out["credential"] == "" || out["recovery_id"] != "rec-1" || out["household"] != "hh-test" {
		t.Fatalf("start: %d %v", code, out)
	}
	if code, _ := e.start(t, "tab-b"); code != http.StatusConflict {
		t.Fatalf("second redemption: %d, want 409", code)
	}
	// The page credential is single use too: sealed once, then gone.
	cred := out["credential"].(string)
	reg := map[string]string{"credential": cred, "tab": "tab-a", "device_tag": "phone", "client_data_json": "Y2Q", "attestation_object": "YXR0"}
	if w, _ := e.post(t, "/recover/peer/register", reg); w.Code != http.StatusOK {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	seal := map[string]string{"credential": cred, "tab": "tab-a", "sig": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))}
	w, done := e.post(t, "/recover/peer/seal", seal)
	if w.Code != http.StatusOK || done["read_back"] != peerrecover.ReadBack(e.svc.pub) {
		t.Fatalf("seal: %d %v", w.Code, done)
	}
	if w, _ := e.post(t, "/recover/peer/seal", seal); w.Code != http.StatusForbidden {
		t.Fatalf("second seal: %d", w.Code)
	}
	// Seal before register is refused.
	_, out2 := newPREnv(t, nil).start(t, "tab-z")
	e3 := newPREnv(t, nil)
	_, out3 := e3.start(t, "tab-z")
	_ = out2
	if w, _ := e3.post(t, "/recover/peer/seal", map[string]string{"credential": out3["credential"].(string), "tab": "tab-z", "sig": seal["sig"]}); w.Code != http.StatusForbidden {
		t.Fatalf("seal before register: %d", w.Code)
	}
}

func TestG3PeerRecoverCeremony_UsedCodeMessage(t *testing.T) {
	e := newPREnv(t, nil)
	e.start(t, "tab-a")
	w, out := e.post(t, "/recover/peer/start", map[string]string{"code_hash": prHash(), "tab": "tab-a"})
	if w.Code != http.StatusConflict || out["error"] != "this code was already used" {
		t.Fatalf("used code: %d %v", w.Code, out)
	}
	src, err := os.ReadFile("page_peer_recover.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "This code was already used") {
		t.Fatal("the page does not show the used-code message")
	}
}

func TestG3PeerRecoverCeremony_ReadBackMismatchRefuses(t *testing.T) {
	e := newPREnv(t, nil)
	good := peerrecover.ReadBack(e.svc.pub)
	w, out := e.post(t, "/signin/peer-recover/confirm", map[string]string{"nonce": "nonce-ok", "tab": "tab-r", "read_back": "AAAAAAAA"})
	if w.Code != http.StatusForbidden || out["error"] != "the read-back code does not match" || len(e.svc.binds) != 0 {
		t.Fatalf("mismatch: %d %v binds %d", w.Code, out, len(e.svc.binds))
	}
	if w, _ := e.post(t, "/signin/peer-recover/confirm", map[string]string{"nonce": "nonce-bad", "tab": "tab-r", "read_back": good}); w.Code != http.StatusForbidden || len(e.svc.binds) != 0 {
		t.Fatalf("unknown nonce: %d", w.Code)
	}
	typed := strings.ToLower(good[:4]) + "-" + good[4:]
	w, out = e.post(t, "/signin/peer-recover/confirm", map[string]string{"nonce": "nonce-ok", "tab": "tab-r", "read_back": typed})
	if w.Code != http.StatusOK || out["request_id"] != "req-1" || out["sign_path"] != "/sign/req-1" || len(e.svc.binds) != 1 {
		t.Fatalf("match: %d %v", w.Code, out)
	}
}

func TestG3PeerRecoverCeremony_CodeNeverLogged(t *testing.T) {
	e := newPREnv(t, nil)
	_, out := e.start(t, "tab-a")
	e.start(t, "tab-a")
	cred := out["credential"].(string)
	e.post(t, "/recover/peer/register", map[string]string{"credential": cred, "tab": "tab-b", "client_data_json": "Y2Q", "attestation_object": "YXR0"})
	e.post(t, "/signin/peer-recover/confirm", map[string]string{"nonce": "nonce-ok", "tab": "t", "read_back": "WRONGONE"})
	secrets := []string{prHash(), hex.EncodeToString(prCode), base64.RawURLEncoding.EncodeToString(prCode), cred, "nonce-ok", "WRONGONE", peerrecover.ReadBack(e.svc.pub)}
	if len(*e.logs) == 0 {
		t.Fatal("no log lines: the scan proves nothing")
	}
	for _, l := range *e.logs {
		for _, s := range secrets {
			if strings.Contains(l, s) {
				t.Fatalf("log line %q carries %q", l, s)
			}
		}
	}
}

func TestG3PeerRecoverCeremony_OtherTabCannotResume(t *testing.T) {
	e := newPREnv(t, nil)
	_, out := e.start(t, "tab-a")
	cred := out["credential"].(string)
	reg := map[string]string{"credential": cred, "tab": "tab-b", "client_data_json": "Y2Q", "attestation_object": "YXR0"}
	if w, _ := e.post(t, "/recover/peer/register", reg); w.Code != http.StatusForbidden || len(e.svc.registers) != 0 {
		t.Fatalf("register from another tab: %d", w.Code)
	}
	reg["tab"] = "tab-a"
	if w, _ := e.post(t, "/recover/peer/register", reg); w.Code != http.StatusOK {
		t.Fatalf("register from its own tab: %d", w.Code)
	}
	seal := map[string]string{"credential": cred, "tab": "tab-b", "sig": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))}
	if w, _ := e.post(t, "/recover/peer/seal", seal); w.Code != http.StatusForbidden || len(e.svc.seals) != 0 {
		t.Fatalf("seal from another tab: %d", w.Code)
	}
}

func TestG3PeerRecoverCeremony_RecovererOpensInPopupNeverNavigates(t *testing.T) {
	raw, err := os.ReadFile("page_peer_recover.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	m := regexp.MustCompile("(?s)function openRecovererPopup\\(.*?\n  \\}\n").FindString(src)
	if m == "" {
		t.Fatal("no GUI-side opener (openRecovererPopup)")
	}
	if !strings.Contains(m, ".open(") {
		t.Fatal("the opener does not use window.open")
	}
	if !strings.Contains(m, "popup-blocked") {
		t.Fatal("a blocked popup does not yield the retry state")
	}
	for _, bad := range []*regexp.Regexp{
		regexp.MustCompile("location\\s*\\.\\s*(assign|replace)\\s*\\("),
		regexp.MustCompile("location(\\.href)?\\s*=[^=]"),
		regexp.MustCompile("postMessage\\([^)]*[\"']\\*[\"']"),
	} {
		if bad.MatchString(src) {
			t.Errorf("page_peer_recover.js matches %s", bad)
		}
	}
	if !regexp.MustCompile("postMessage\\([^,]+,\\s*guiOrigin\\)").MatchString(src) {
		t.Error("the recoverer result is not posted to the exact GUI origin")
	}
	for _, bad := range []string{"innerHTML", "eval(", "document.cookie", "setTimeout", "setInterval", "localStorage", "console."} {
		if strings.Contains(src, bad) {
			t.Errorf("page_peer_recover.js contains %s", bad)
		}
	}
}

func TestG3PeerRecoverCeremony_PageJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the signing page tests: %v", err)
	}
	dir, err := filepath.Abs("pagetest")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--test", filepath.Join(dir, "page_peer_recover.test.mjs"))
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node peer recovery page tests failed: %v\n%s", err, out)
	}
}
