package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G4-11: the GUI server's /api/turn/* proxy. The node (G4-08) serves POST /v1/turn/request (202), POST
// /v1/turn/{id}/stream (NDJSON) and POST /v1/turn/{id}/cancel (204), each with the proof in the JSON body. The
// server builds that body from the browser's nonce and signature and never signs for the node. Synthetic ids and keys
// only.

const tnPromptMarker = "prompt-marker-4f2a9c"

// tnCall is one request the fake node saw.
type tnCall struct {
	method, path string
	header       http.Header
	body         string
}

// fakeTurnNode is the node. It checks the forwarded proof the way the node would: an Ed25519 signature by the
// session key over the labelled preimage of the method and path the browser signed.
type fakeTurnNode struct {
	mu         sync.Mutex
	calls      []tnCall
	pub        ed25519.PublicKey
	sid        string
	err        error
	stream     io.ReadCloser // what POST /v1/turn/{id}/stream answers with
	answer     string        // what POST answers with
	status     int           // when set, every proven call answers this status with statusBody
	statusBody string
}

func (f *fakeTurnNode) seen() []tnCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tnCall(nil), f.calls...)
}

func (f *fakeTurnNode) Do(_ context.Context, method, path string, h http.Header, body []byte) (*http.Response, error) {
	f.mu.Lock()
	f.calls = append(f.calls, tnCall{method, path, h.Clone(), string(body)})
	err, stream, answer := f.err, f.stream, f.answer
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// The node's checks, as G4-08 makes them: the body carries the proof, the method is POST and the target is the
	// exact route, then the signature by the session key over the labelled preimage.
	var in struct {
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		Method    string `json:"method"`
		Target    string `json:"target"`
		Sig       string `json:"sig"`
	}
	if json.Unmarshal(body, &in) != nil || method != http.MethodPost || in.Method != http.MethodPost || in.Target != path {
		return tnResp(http.StatusUnauthorized, `{"error":"pop_refused"}`), nil
	}
	sig, ok := decodeSig(in.Sig)
	pre := session.PopPreimage(in.Nonce, in.Method, in.Target)
	if !ok || in.SessionID != f.sid || !ed25519.Verify(f.pub, pre, sig) {
		return tnResp(http.StatusUnauthorized, `{"error":"pop_refused"}`), nil
	}
	f.mu.Lock()
	forced := f.status
	f.mu.Unlock()
	if forced != 0 {
		return tnResp(forced, f.statusBody), nil
	}
	switch {
	case strings.HasSuffix(path, "/stream") && stream != nil:
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: stream}, nil
	case strings.HasSuffix(path, "/cancel"):
		return tnResp(http.StatusNoContent, ""), nil
	}
	if answer == "" {
		answer = `{"id":"turn-1"}`
	}
	return tnResp(http.StatusAccepted, answer), nil
}

func tnResp(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

type tnEnv struct {
	*pkEnv
	node *fakeTurnNode
	key  ed25519.PrivateKey
	tok  string
	sid  string
}

func newTNEnv(t *testing.T) *tnEnv {
	t.Helper()
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	n := &fakeTurnNode{pub: key.Public().(ed25519.PublicKey), sid: sid}
	AttachTurnProxy(p.srv, n)
	return &tnEnv{pkEnv: p, node: n, key: key, tok: tok, sid: sid}
}

// do sends one request with the session cookie and the headers h (a proof, usually) and returns the open response.
func (e *tnEnv) do(method, path string, body any, h map[string]string, cookie bool) *http.Response {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("X-Skein-Request", "1")
	if method != http.MethodGet {
		req.Header.Set("Origin", e.origin)
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Forwarded-For", pkAddr)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	if cookie {
		req.Header.Set("Cookie", cookieSession+"="+e.tok)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *tnEnv) status(method, path string, body any, h map[string]string, cookie bool) (int, string) {
	e.t.Helper()
	res := e.do(method, path, body, h, cookie)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestG4Turn_RequestForwardsBodyAndProof(t *testing.T) {
	e := newTNEnv(t)
	e.node.answer = `{"id":"turn-1"}`
	st, body := e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
	if st != 200 || !strings.Contains(body, "turn-1") {
		t.Fatalf("%d %s", st, body)
	}
	c := e.node.seen()
	if len(c) != 1 || c[0].method != "POST" || c[0].path != "/v1/turn/request" || !strings.Contains(c[0].body, tnPromptMarker) {
		t.Fatalf("node saw %+v", c)
	}
	var in map[string]any
	if json.Unmarshal([]byte(c[0].body), &in) != nil || in["session_id"] != e.sid || in["method"] != "POST" || in["target"] != "/v1/turn/request" || in["nonce"] == "" || in["sig"] == "" {
		t.Fatalf("forwarded proof body %s", c[0].body)
	}
	if rq, _ := in["request"].(map[string]any); rq["Conversation"] != "conv-1" {
		t.Fatalf("forwarded request %s", c[0].body)
	}
	if len(c[0].header) != 1 || c[0].header.Get("Content-Type") != "application/json" {
		t.Fatalf("forwarded headers %v: the proof travels in the body", c[0].header)
	}
}

// The browser's own session id, if it sends one, is ignored: the node sees the cookie's session.
func TestG4Turn_BodySessionIdIsIgnored(t *testing.T) {
	e := newTNEnv(t)
	st, body := e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": "hi", "session_id": "other", "target": "/v1/turn/turn-9/cancel"}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
	c := e.node.seen()
	if st != 200 || len(c) != 1 || strings.Contains(c[0].body, "other") || strings.Contains(c[0].body, "turn-9") {
		t.Fatalf("%d %s, node saw %+v", st, body, c)
	}
}

func TestG4Turn_StreamForwardedLineByLineAndFlushed(t *testing.T) {
	e := newTNEnv(t)
	pr, pw := io.Pipe()
	e.node.stream = pr
	res := e.do("POST", "/api/turn/turn-1/stream", map[string]string{}, e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/stream"), true)
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Type"), "ndjson") {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	rd := bufio.NewReader(res.Body)
	// Each line must arrive while the node is still holding the stream open and has written nothing more: that is
	// only possible if the server flushed it as it came.
	for _, line := range []string{
		`{"type":"started"}`,
		`{"type":"chunk","text":"Hel"}`,
		`{"type":"chunk","text":"lo"}`,
	} {
		go func(l string) { _, _ = pw.Write([]byte(l + "\n")) }(line)
		got, err := rd.ReadString('\n')
		if err != nil || strings.TrimSpace(got) != line {
			t.Fatalf("line %q: got %q, %v", line, got, err)
		}
	}
	_, _ = pw.Write([]byte(`{"type":"done"}` + "\n"))
	_ = pw.Close()
	last, _ := rd.ReadString('\n')
	if strings.TrimSpace(last) != `{"type":"done"}` {
		t.Fatalf("last line %q", last)
	}
	if c := e.node.seen(); len(c) != 1 || c[0].method != "POST" || c[0].path != "/v1/turn/turn-1/stream" {
		t.Fatalf("node saw %+v", c)
	}
}

func TestG4Turn_StreamEndsOnAnUnknownEvent(t *testing.T) {
	e := newTNEnv(t)
	e.node.stream = io.NopCloser(strings.NewReader(`{"type":"chunk","text":"a"}` + "\n" + `{"type":"shell","text":"rm"}` + "\n" + `{"type":"chunk","text":"b"}` + "\n"))
	st, body := e.status("POST", "/api/turn/turn-1/stream", map[string]string{}, e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/stream"), true)
	if st != 200 || strings.Contains(body, "rm") || strings.Contains(body, `"b"`) || !strings.Contains(body, `"type":"failed"`) {
		t.Fatalf("%d %s", st, body)
	}
}

func TestG4Turn_CancelForwardedAtOnce(t *testing.T) {
	e := newTNEnv(t)
	st, body := e.status("POST", "/api/turn/turn-1/cancel", map[string]string{}, e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/cancel"), true)
	if st != 200 || !strings.Contains(body, "ok") {
		t.Fatalf("%d %s", st, body)
	}
	c := e.node.seen()
	if len(c) != 1 || c[0].method != "POST" || c[0].path != "/v1/turn/turn-1/cancel" {
		t.Fatalf("node saw %+v", c)
	}
}

func TestG4Turn_BadOrMissingProofRefused401(t *testing.T) {
	e := newTNEnv(t)
	good := e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/cancel")
	other := e.proof(e.sid, pkKey(9), "POST", "/v1/turn/turn-1/cancel")
	wrongPath := e.proof(e.sid, e.key, "POST", "/v1/turn/turn-2/cancel")
	cases := []struct {
		name   string
		h      map[string]string
		cookie bool
		node   bool // the node is asked and refuses; false: the server refuses before the node is asked
	}{
		{"no proof headers", nil, true, false},
		{"malformed signature", map[string]string{"X-Skein-Pop-Nonce": "n", "X-Skein-Pop-Sig": "***"}, true, false},
		{"signed by another key", other, true, true},
		{"signed for another path", wrongPath, true, true},
		{"no session", good, false, false},
	}
	for _, c := range cases {
		before := len(e.node.seen())
		st, body := e.status("POST", "/api/turn/turn-1/cancel", map[string]string{}, c.h, c.cookie)
		if st != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", c.name, st, body)
		}
		if asked := len(e.node.seen()) - before; (asked == 1) != c.node || asked > 1 {
			t.Errorf("%s: the node was asked %d times", c.name, asked)
		}
	}
}

// The node's 400, 409 and 413 reach the browser as themselves and never quote the node's answer; only a node that does
// not answer is a 503.
func TestG4Turn_NodeRefusalCodesAreNotCollapsedTo503(t *testing.T) {
	e := newTNEnv(t)
	for _, c := range []struct{ node, want int }{{400, 400}, {409, 409}, {413, 413}, {500, 503}} {
		e.node.status = c.node
		st, body := e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
		if st != c.want || strings.Contains(body, tnPromptMarker) {
			t.Errorf("node %d: %d %s", c.node, st, body)
		}
	}
}

func TestG4Turn_PasswordSessionHasNoProofAndIsRefused(t *testing.T) {
	e := newTNEnv(t)
	e.tok = e.password("owner")
	if st, body := e.status("POST", "/api/turn/turn-1/cancel", map[string]string{}, nil, true); st != http.StatusUnauthorized || len(e.node.seen()) != 0 {
		t.Fatalf("%d %s, node asked %d times", st, body, len(e.node.seen()))
	}
}

func TestG4Turn_OnlyWellFormedTurnIdsReachTheNode(t *testing.T) {
	e := newTNEnv(t)
	for _, id := range []string{"..", "a%2Fb", "a.b", strings.Repeat("x", 200)} {
		path := "/api/turn/" + id + "/cancel"
		st, _ := e.status("POST", path, map[string]string{}, e.proof(e.sid, e.key, "POST", path), true)
		if st == 200 || len(e.node.seen()) != 0 {
			t.Errorf("%q: %d, node asked %d times", id, st, len(e.node.seen()))
		}
	}
}

func TestG4Turn_NodeFailureIsAPlain503WithNoPromptInLogs(t *testing.T) {
	e := newTNEnv(t)
	e.node.err = errors.New("dial: " + tnPromptMarker)
	st, body := e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
	if st != http.StatusServiceUnavailable || strings.Contains(body, tnPromptMarker) {
		t.Fatalf("%d %s", st, body)
	}
	e.node.err = nil
	e.node.answer = "not json" + tnPromptMarker
	st, body = e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
	if st != http.StatusServiceUnavailable || strings.Contains(body, tnPromptMarker) {
		t.Fatalf("garbled answer: %d %s", st, body)
	}
	if logs := e.logText(); strings.Contains(logs, tnPromptMarker) {
		t.Fatalf("prompt text in the server log: %s", logs)
	}
}

func TestG4Turn_NoPromptTextInLogsOnTheGoodPath(t *testing.T) {
	e := newTNEnv(t)
	e.node.answer = `{"id":"turn-1"}`
	e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
	e.node.stream = io.NopCloser(strings.NewReader(`{"type":"chunk","text":"` + tnPromptMarker + `"}` + "\n"))
	e.status("POST", "/api/turn/turn-1/stream", map[string]string{}, e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/stream"), true)
	if len(e.node.seen()) != 2 {
		t.Fatalf("node saw %d calls", len(e.node.seen()))
	}
	if logs := e.logText(); strings.Contains(logs, tnPromptMarker) {
		t.Fatalf("prompt or answer text in the server log: %s", logs)
	}
}

// Cancel is immediate: nothing in the proxy waits, so the file imports no time package and starts no timer.
func TestG4Turn_ProxySourceHasNoTimers(t *testing.T) {
	src, err := os.ReadFile("turn_proxy.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "turn_proxy.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, im := range f.Imports {
		if im.Path.Value == `"time"` {
			t.Fatal("turn_proxy.go imports time")
		}
	}
	if strings.Contains(string(src), "Sleep") || strings.Contains(string(src), "AfterFunc") {
		t.Fatal("turn_proxy.go waits")
	}
}

// G4-32: a refusal code the node gives that is on the fixed list reaches the browser with its status, so the page can
// show the right sentence; any other code or text is replaced by the fixed text of the status and never quoted.
func TestG4Turn_NodeRefusalCodeIsPassedThroughFromTheAllowlist(t *testing.T) {
	e := newTNEnv(t)
	defer func() { e.node.status, e.node.statusBody = 0, "" }()
	for _, c := range []struct {
		node       int
		body       string
		want       int
		wantExact  string
		wantAbsent string
	}{
		{429, `{"error":"pool_full"}`, 429, `{"error":"pool_full"}`, ""},
		{503, `{"error":"gateway_not_ready"}`, 503, `{"error":"gateway_not_ready"}`, ""},
		{503, `{"error":"turns_off"}`, 503, `{"error":"turns_off"}`, ""},
		{400, `{"error":"superseded"}`, 400, `{"error":"superseded"}`, ""},
		{409, `{"error":"stale_lease"}`, 409, `{"error":"stale_lease"}`, ""},
		{400, `{"error":"not a listed code ` + tnPromptMarker + `"}`, 400, `{"error":"The node refused this turn request"}`, tnPromptMarker},
		{500, `{"error":"refused"}`, 503, `{"error":"the node is not answering"}`, ""},
		{500, `{"error":"pool_full"}`, 503, `{"error":"the node is not answering"}`, ""},
		{429, `not json`, 503, `{"error":"the node is not answering"}`, ""},
	} {
		e.node.status, e.node.statusBody = c.node, c.body
		st, body := e.status("POST", "/api/turn/request", map[string]string{"conversation": "conv-1", "prompt": tnPromptMarker}, e.proof(e.sid, e.key, "POST", "/v1/turn/request"), true)
		if st != c.want || strings.TrimSpace(body) != c.wantExact || (c.wantAbsent != "" && strings.Contains(body, c.wantAbsent)) {
			t.Errorf("node %d %s: %d %s", c.node, c.body, st, body)
		}
	}
	// The stream route relays the same way.
	e.node.status, e.node.statusBody = 429, `{"error":"pool_full"}`
	st, body := e.status("POST", "/api/turn/turn-1/stream", map[string]string{}, e.proof(e.sid, e.key, "POST", "/v1/turn/turn-1/stream"), true)
	if st != 429 || strings.TrimSpace(body) != `{"error":"pool_full"}` {
		t.Errorf("stream: %d %s", st, body)
	}
}
