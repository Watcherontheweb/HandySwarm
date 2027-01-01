package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G5-21: the tool approval card's relay. The browser signs its proof for the node path (method "proposals" for the
// proposal routes, POST for the grant routes); the server forwards the cookie session id and the browser's proof in a
// body it builds, ignores a session id in the browser body and passes node refusals through with fixed text.

type tgCall struct {
	path string
	body map[string]any
}

type fakeToolGrantNode struct {
	mu    sync.Mutex
	calls []tgCall
	pubs  map[string]ed25519.PublicKey
	err   error
	reply string
}

func (f *fakeToolGrantNode) Relay(_ context.Context, path string, body map[string]any) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, tgCall{path, body})
	if f.err != nil {
		return nil, f.err
	}
	sid, _ := body["session_id"].(string)
	method := "POST"
	if strings.HasPrefix(path, "/v1/tool/proposals") {
		sid, _ = body["session"].(string)
		method, _ = body["method"].(string)
		if body["target"] != path {
			return nil, &ApprovalError{Status: http.StatusUnauthorized}
		}
	}
	nonce, _ := body["nonce"].(string)
	sigText, _ := body["sig"].(string)
	pub, ok := f.pubs[sid]
	sig, good := decodeSig(sigText)
	if !ok || !good || !ed25519.Verify(pub, session.PopPreimage(nonce, method, path), sig) {
		return nil, &ApprovalError{Status: http.StatusUnauthorized}
	}
	if f.reply != "" {
		return []byte(f.reply), nil
	}
	return []byte(`{"ok":"yes"}`), nil
}

func (f *fakeToolGrantNode) last() tgCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return tgCall{}
	}
	return f.calls[len(f.calls)-1]
}

type tgEnv struct {
	*pkEnv
	node *fakeToolGrantNode
	key  ed25519.PrivateKey
	tok  string
	sid  string
}

func newTGEnv(t *testing.T) *tgEnv {
	t.Helper()
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	n := &fakeToolGrantNode{pubs: map[string]ed25519.PublicKey{sid: key.Public().(ed25519.PublicKey)}}
	AttachToolGrantRelay(p.srv, n)
	return &tgEnv{pkEnv: p, node: n, key: key, tok: tok, sid: sid}
}

func (e *tgEnv) post(route, method, nodePath string, body any) pkResp {
	e.t.Helper()
	var h map[string]string
	if nodePath != "" {
		h = e.proof(e.sid, e.key, method, nodePath)
	}
	return e.req("POST", route, body, pkReq{cookies: map[string]string{cookieSession: e.tok}, headers: h})
}

func tgDecideBody() map[string]any {
	return map[string]any{"prepare_id": "prep-1", "proposal_id": "prop-1", "option": "once", "minutes": 0, "assertion": apAssertion()}
}

func TestG5Relay_ProposalsListRelaysTheProofForTheProposalsMethod(t *testing.T) {
	e := newTGEnv(t)
	e.node.reply = `{"proposals":[{"proposal_id":"prop-1"}]}`
	r := e.post("/api/tool-proposals", "proposals", "/v1/tool/proposals", map[string]any{})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), "prop-1") {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	c := e.node.last()
	if c.path != "/v1/tool/proposals" || c.body["session"] != e.sid || c.body["method"] != "proposals" {
		t.Fatalf("node call: %+v", c)
	}
}

func TestG5Relay_DenyCarriesTheProposalAndNoPasskey(t *testing.T) {
	e := newTGEnv(t)
	r := e.post("/api/tool-proposals/deny", "proposals", "/v1/tool/proposals/deny", map[string]any{"proposal_id": "prop-1"})
	if r.status != http.StatusOK {
		t.Fatalf("deny: %d %s", r.status, r.body)
	}
	c := e.node.last()
	if c.path != "/v1/tool/proposals/deny" || c.body["proposal_id"] != "prop-1" {
		t.Fatalf("node call: %+v", c)
	}
	if _, has := c.body["assertion"]; has {
		t.Fatal("deny carried an assertion")
	}
}

func TestG5Relay_PrepareAndDecideRelayTheBrowsersProof(t *testing.T) {
	e := newTGEnv(t)
	r := e.post("/api/tool-grant/prepare", "POST", "/v1/tool-grant/prepare", map[string]any{"proposal_id": "prop-1", "option": "time", "minutes": 15})
	if r.status != http.StatusOK {
		t.Fatalf("prepare: %d %s", r.status, r.body)
	}
	if c := e.node.last(); c.path != "/v1/tool-grant/prepare" || c.body["session_id"] != e.sid || c.body["minutes"] != 15 {
		t.Fatalf("prepare call: %+v", c)
	}
	r = e.post("/api/tool-grant/decide", "POST", "/v1/tool-grant/decide", tgDecideBody())
	if r.status != http.StatusOK {
		t.Fatalf("decide: %d %s", r.status, r.body)
	}
	c := e.node.last()
	if c.path != "/v1/tool-grant/decide" || c.body["prepare_id"] != "prep-1" || c.body["assertion"] == nil {
		t.Fatalf("decide call: %+v", c)
	}
}

func TestG5Relay_ASessionIdInTheBodyIsIgnored(t *testing.T) {
	e := newTGEnv(t)
	body := tgDecideBody()
	body["session_id"] = "someone-else"
	if r := e.post("/api/tool-grant/decide", "POST", "/v1/tool-grant/decide", body); r.status != http.StatusOK {
		t.Fatalf("decide: %d %s", r.status, r.body)
	}
	if c := e.node.last(); c.body["session_id"] != e.sid {
		t.Fatalf("the browser's session id reached the node: %v", c.body["session_id"])
	}
}

func TestG5Relay_MissingProofRefused(t *testing.T) {
	e := newTGEnv(t)
	for _, route := range []string{"/api/tool-proposals", "/api/tool-grant/prepare"} {
		if r := e.post(route, "", "", map[string]any{"proposal_id": "prop-1", "option": "once"}); r.status != http.StatusUnauthorized {
			t.Errorf("%s without proof: %d", route, r.status)
		}
	}
	if len(e.node.calls) != 0 {
		t.Fatal("a call without proof reached the node")
	}
}

func TestG5Relay_MalformedBodiesRefusedLocally(t *testing.T) {
	e := newTGEnv(t)
	bad := []map[string]any{
		{"proposal_id": "prop-1", "option": "time", "minutes": 16},
		{"proposal_id": "prop-1", "option": "time", "minutes": 0},
		{"proposal_id": "prop-1", "option": "once", "minutes": 5},
		{"proposal_id": "prop-1", "option": "deny"},
		{"proposal_id": "", "option": "once"},
		{"proposal_id": "prop-1", "option": "once", "extra": true},
	}
	for _, b := range bad {
		if r := e.post("/api/tool-grant/prepare", "POST", "/v1/tool-grant/prepare", b); r.status != http.StatusBadRequest {
			t.Errorf("%v: %d", b, r.status)
		}
	}
	d := tgDecideBody()
	delete(d, "assertion")
	if r := e.post("/api/tool-grant/decide", "POST", "/v1/tool-grant/decide", d); r.status != http.StatusBadRequest {
		t.Errorf("decide without assertion: %d", r.status)
	}
	if len(e.node.calls) != 0 {
		t.Fatal("a malformed body reached the node")
	}
}

func TestG5Relay_NodeRefusalsPassThroughWithFixedText(t *testing.T) {
	e := newTGEnv(t)
	for _, st := range []int{400, 401, 403, 404, 409} {
		e.node.err = &ApprovalError{Status: st}
		if r := e.post("/api/tool-grant/decide", "POST", "/v1/tool-grant/decide", tgDecideBody()); r.status != st {
			t.Errorf("node %d answered %d", st, r.status)
		}
	}
	e.node.err = errors.New("dial unix: secret path")
	r := e.post("/api/tool-proposals", "proposals", "/v1/tool/proposals", map[string]any{})
	if r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "dial") {
		t.Fatalf("failure: %d %s", r.status, r.body)
	}
}

func TestG5Relay_NonObjectAnswerIs503(t *testing.T) {
	e := newTGEnv(t)
	e.node.reply = `["not","an","object"]`
	r := e.post("/api/tool-proposals", "proposals", "/v1/tool/proposals", map[string]any{})
	var obj map[string]any
	if r.status != http.StatusServiceUnavailable || json.Unmarshal(r.body, &obj) != nil {
		t.Fatalf("non-object answer: %d %s", r.status, r.body)
	}
}
