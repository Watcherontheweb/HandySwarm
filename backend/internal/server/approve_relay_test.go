package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G4-21 (D119): POST /api/pending/prepare and POST /api/pending/approve. The node prepares the approval entry and
// returns its entry-hash challenge; the page signs that challenge with the approver's passkey in the browser; the GUI
// server only relays. Both routes carry the browser's proof in the X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers,
// signed over POST and the node path; the server builds the node body from the cookie session id and the browser's
// proof, and ignores a session id in the browser's body. Decline is never sent to the node (D120). The server holds no
// key and never signs. Synthetic ids and keys only.

const (
	apPrepare = "/v1/pending/prepare"
	apDecide  = "/v1/pending/decide"
)

// fakeApprovalNode is the node as D119 describes it: it checks the session key's proof over POST and the node path,
// prepares an entry for a pending change and takes the assertion back.
type fakeApprovalNode struct {
	mu        sync.Mutex
	prepares  []PrepareRequest
	decisions []ApprovalDecision
	pubs      map[string]ed25519.PublicKey
	prepErr   error
	decErr    error
}

func (f *fakeApprovalNode) prepared() []PrepareRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PrepareRequest(nil), f.prepares...)
}

func (f *fakeApprovalNode) decided() []ApprovalDecision {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ApprovalDecision(nil), f.decisions...)
}

func (f *fakeApprovalNode) proofOK(sid, nonce, sigText, path string) bool {
	pub, ok := f.pubs[sid]
	sig, good := decodeSig(sigText)
	return ok && good && ed25519.Verify(pub, session.PopPreimage(nonce, "POST", path), sig)
}

func (f *fakeApprovalNode) Prepare(_ context.Context, p PrepareRequest) (Prepared, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prepares = append(f.prepares, p)
	if f.prepErr != nil {
		return Prepared{}, f.prepErr
	}
	if !f.proofOK(p.SessionID, p.Nonce, p.Sig, apPrepare) {
		return Prepared{}, &ApprovalError{Status: http.StatusUnauthorized}
	}
	return Prepared{PrepareID: "prep-1", EntryHash: "hash-1", Challenge: "Y2hhbGxlbmdl", CredentialID: "Y3JlZC0x", RPID: "gui.example"}, nil
}

func (f *fakeApprovalNode) Decide(_ context.Context, d ApprovalDecision) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decisions = append(f.decisions, d)
	if f.decErr != nil {
		return "", f.decErr
	}
	if !f.proofOK(d.SessionID, d.Nonce, d.Sig, apDecide) {
		return "", &ApprovalError{Status: http.StatusUnauthorized}
	}
	return "hash-1", nil
}

type apEnv struct {
	*pkEnv
	node *fakeApprovalNode
	key  ed25519.PrivateKey
	tok  string
	sid  string
}

func newAPEnv(t *testing.T) *apEnv {
	t.Helper()
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	n := &fakeApprovalNode{pubs: map[string]ed25519.PublicKey{sid: key.Public().(ed25519.PublicKey)}}
	AttachApprovalRelay(p.srv, n)
	return &apEnv{pkEnv: p, node: n, key: key, tok: tok, sid: sid}
}

func apAssertion() map[string]string {
	return map[string]string{
		"credential_id": b64u([]byte("cred-1")), "authenticator_data": b64u([]byte("auth-data")),
		"client_data_json": b64u([]byte("{}")), "signature": b64u([]byte("assert-sig")),
	}
}

func apPrepareBody() map[string]any { return map[string]any{"entry": "e-1", "decision": "approve"} }

func apApproveBody() map[string]any {
	return map[string]any{"prepare_id": "prep-1", "entry": "e-1", "decision": "approve", "assertion": apAssertion()}
}

// post sends to route with the session cookie and the browser's proof signed for nodePath (empty: no proof headers).
func (e *apEnv) post(route, nodePath, tok string, body any) pkResp {
	e.t.Helper()
	var h map[string]string
	if nodePath != "" {
		h = e.proof(e.sid, e.key, "POST", nodePath)
	}
	return e.req("POST", route, body, pkReq{cookies: map[string]string{cookieSession: tok}, headers: h})
}

func (e *apEnv) prepare(body any) pkResp {
	return e.post("/api/pending/prepare", apPrepare, e.tok, body)
}

func (e *apEnv) approve(body any) pkResp {
	return e.post("/api/pending/approve", apDecide, e.tok, body)
}

func TestG4Prepare_RelaysTheBrowsersProofAndTheNodesAnswer(t *testing.T) {
	e := newAPEnv(t)
	h := e.proof(e.sid, e.key, "POST", apPrepare)
	r := e.req("POST", "/api/pending/prepare", apPrepareBody(), pkReq{cookies: map[string]string{cookieSession: e.tok}, headers: h})
	var got map[string]string
	if r.status != 200 || json.Unmarshal(r.body, &got) != nil || got["prepare_id"] != "prep-1" || got["entry_hash"] != "hash-1" || got["challenge"] != "Y2hhbGxlbmdl" || got["credential_id"] != "Y3JlZC0x" || got["rp_id"] != "gui.example" {
		t.Fatalf("%d %s", r.status, r.body)
	}
	p := e.node.prepared()
	if len(p) != 1 || p[0].SessionID != e.sid || p[0].Nonce != h["X-Skein-Pop-Nonce"] || p[0].Sig != h["X-Skein-Pop-Sig"] || p[0].Entry != "e-1" || p[0].Decision != "approve" {
		t.Fatalf("node got %+v, the browser signed %v", p, h)
	}
}

func TestG4Prepare_ASessionIdInTheBodyIsIgnored(t *testing.T) {
	e := newAPEnv(t)
	b := apPrepareBody()
	b["session_id"] = "s-other"
	r := e.prepare(b)
	p := e.node.prepared()
	if r.status != 200 || len(p) != 1 || p[0].SessionID != e.sid {
		t.Fatalf("%d %s, node got %+v", r.status, r.body, p)
	}
}

func TestG4Prepare_DeclineAndMalformedBodiesAreRefusedLocally(t *testing.T) {
	e := newAPEnv(t)
	cases := map[string]map[string]any{
		"decline":          {"entry": "e-1", "decision": "decline"},
		"unknown":          {"entry": "e-1", "decision": "maybe"},
		"no decision":      {"entry": "e-1"},
		"empty entry":      {"entry": "", "decision": "approve"},
		"long entry":       {"entry": strings.Repeat("a", 600), "decision": "approve"},
		"control in entry": {"entry": "e\n1", "decision": "approve"},
		"unknown field":    {"entry": "e-1", "decision": "approve", "extra": 1},
	}
	for name, b := range cases {
		if r := e.prepare(b); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if n := len(e.node.prepared()); n != 0 {
		t.Fatalf("the node was asked %d times", n)
	}
}

func TestG4Prepare_BadOrMissingProofRefused(t *testing.T) {
	e := newAPEnv(t)
	if r := e.post("/api/pending/prepare", "", e.tok, apPrepareBody()); r.status != http.StatusUnauthorized || len(e.node.prepared()) != 0 {
		t.Fatalf("no proof: %d %s", r.status, r.body)
	}
	if r := e.post("/api/pending/prepare", apPrepare, "", apPrepareBody()); r.status != http.StatusUnauthorized || len(e.node.prepared()) != 0 {
		t.Fatalf("no session: %d %s", r.status, r.body)
	}
	// a proof for the wrong path is asked of the node, which refuses it
	r := e.post("/api/pending/prepare", "/api/pending/prepare", e.tok, apPrepareBody())
	if r.status != http.StatusUnauthorized || len(e.node.prepared()) != 1 {
		t.Fatalf("wrong target: %d %s, node asked %d times", r.status, r.body, len(e.node.prepared()))
	}
	// a proof for the other node route does not carry over
	if r := e.post("/api/pending/prepare", apDecide, e.tok, apPrepareBody()); r.status != http.StatusUnauthorized {
		t.Fatalf("decide proof on prepare: %d %s", r.status, r.body)
	}
}

func TestG4Prepare_ASessionWithNoKeyIsRefused(t *testing.T) {
	e := newAPEnv(t)
	tok := e.password("owner")
	if r := e.post("/api/pending/prepare", "", tok, apPrepareBody()); r.status != http.StatusUnauthorized || len(e.node.prepared()) != 0 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestG4Prepare_NodeRefusalsPassThroughAndFailuresAre503(t *testing.T) {
	e := newAPEnv(t)
	for _, st := range []int{400, 401, 403, 404, 409} {
		e.node.prepErr = &ApprovalError{Status: st}
		if r := e.prepare(apPrepareBody()); r.status != st {
			t.Errorf("node %d answered %d %s", st, r.status, r.body)
		}
	}
	for _, err := range []error{errors.New("dial unix: no such file"), &ApprovalError{Status: 501}, &ApprovalError{Status: 500}} {
		e.node.prepErr = err
		r := e.prepare(apPrepareBody())
		if r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "dial") {
			t.Errorf("%v: %d %s", err, r.status, r.body)
		}
	}
	if strings.Contains(e.logText(), "dial unix") {
		t.Fatalf("node error text in the log: %s", e.logText())
	}
}

func TestG4Approve_RelaysTheAssertionWithTheBrowsersProof(t *testing.T) {
	e := newAPEnv(t)
	h := e.proof(e.sid, e.key, "POST", apDecide)
	r := e.req("POST", "/api/pending/approve", apApproveBody(), pkReq{cookies: map[string]string{cookieSession: e.tok}, headers: h})
	var got map[string]string
	if r.status != 200 || json.Unmarshal(r.body, &got) != nil || got["entry_hash"] != "hash-1" {
		t.Fatalf("%d %s", r.status, r.body)
	}
	d := e.node.decided()
	a := apAssertion()
	if len(d) != 1 || d[0].SessionID != e.sid || d[0].Nonce != h["X-Skein-Pop-Nonce"] || d[0].Sig != h["X-Skein-Pop-Sig"] ||
		d[0].PrepareID != "prep-1" || d[0].Entry != "e-1" || d[0].Decision != "approve" ||
		d[0].Assertion.CredentialID != a["credential_id"] || d[0].Assertion.AuthenticatorData != a["authenticator_data"] ||
		d[0].Assertion.ClientDataJSON != a["client_data_json"] || d[0].Assertion.Signature != a["signature"] {
		t.Fatalf("node got %+v", d)
	}
}

func TestG4Approve_ASessionIdInTheBodyIsIgnored(t *testing.T) {
	e := newAPEnv(t)
	b := apApproveBody()
	b["session_id"] = "s-other"
	r := e.approve(b)
	d := e.node.decided()
	if r.status != 200 || len(d) != 1 || d[0].SessionID != e.sid {
		t.Fatalf("%d %s, node got %+v", r.status, r.body, d)
	}
}

func TestG4Approve_DeclineAndMalformedBodiesAreRefusedLocally(t *testing.T) {
	e := newAPEnv(t)
	mut := func(f func(m map[string]any)) map[string]any {
		b := apApproveBody()
		f(b)
		return b
	}
	cases := map[string]map[string]any{
		"decline":          mut(func(m map[string]any) { m["decision"] = "decline" }),
		"bad decision":     mut(func(m map[string]any) { m["decision"] = "maybe" }),
		"empty entry":      mut(func(m map[string]any) { m["entry"] = "" }),
		"no prepare id":    mut(func(m map[string]any) { delete(m, "prepare_id") }),
		"empty prepare id": mut(func(m map[string]any) { m["prepare_id"] = "" }),
		"no assertion":     mut(func(m map[string]any) { delete(m, "assertion") }),
		"the old body":     {"entry": "e-1", "decision": "approve", "nonce": "n-1", "pop_sig": b64u(make([]byte, 64)), "assertion": apAssertion()},
		"empty assertion signature": mut(func(m map[string]any) {
			a := apAssertion()
			a["signature"] = ""
			m["assertion"] = a
		}),
		"assertion not base64url": mut(func(m map[string]any) {
			a := apAssertion()
			a["authenticator_data"] = "***"
			m["assertion"] = a
		}),
		"unknown field": mut(func(m map[string]any) { m["extra"] = 1 }),
	}
	for name, b := range cases {
		if r := e.approve(b); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if n := len(e.node.decided()); n != 0 {
		t.Fatalf("the node was asked %d times", n)
	}
}

func TestG4Approve_BadOrMissingProofRefused(t *testing.T) {
	e := newAPEnv(t)
	if r := e.post("/api/pending/approve", "", e.tok, apApproveBody()); r.status != http.StatusUnauthorized || len(e.node.decided()) != 0 {
		t.Fatalf("no proof: %d %s", r.status, r.body)
	}
	if r := e.post("/api/pending/approve", apDecide, "", apApproveBody()); r.status != http.StatusUnauthorized || len(e.node.decided()) != 0 {
		t.Fatalf("no session: %d %s", r.status, r.body)
	}
	// the prepare proof does not carry over to decide: the node refuses it
	if r := e.post("/api/pending/approve", apPrepare, e.tok, apApproveBody()); r.status != http.StatusUnauthorized || len(e.node.decided()) != 1 {
		t.Fatalf("prepare proof on decide: %d %s, node asked %d times", r.status, r.body, len(e.node.decided()))
	}
	tok := e.password("owner")
	if r := e.post("/api/pending/approve", "", tok, apApproveBody()); r.status != http.StatusUnauthorized {
		t.Fatalf("password session: %d %s", r.status, r.body)
	}
}

func TestG4Approve_NodeRefusalsPassThroughAndFailuresAre503(t *testing.T) {
	e := newAPEnv(t)
	for _, st := range []int{400, 401, 403, 404, 409} {
		e.node.decErr = &ApprovalError{Status: st}
		if r := e.approve(apApproveBody()); r.status != st {
			t.Errorf("node %d answered %d %s", st, r.status, r.body)
		}
	}
	for _, err := range []error{errors.New("dial unix: no such file"), &ApprovalError{Status: 501}, &ApprovalError{Status: 503}} {
		e.node.decErr = err
		r := e.approve(apApproveBody())
		if r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "dial") {
			t.Errorf("%v: %d %s", err, r.status, r.body)
		}
	}
	if strings.Contains(e.logText(), "dial unix") {
		t.Fatalf("node error text in the log: %s", e.logText())
	}
}

func TestG4Approve_OnlyPostAnswers(t *testing.T) {
	e := newAPEnv(t)
	for _, route := range []string{"/api/pending/prepare", "/api/pending/approve"} {
		r := e.req("GET", route, nil, pkReq{cookies: map[string]string{cookieSession: e.tok}, headers: e.proof(e.sid, e.key, "GET", route)})
		if r.status == 200 {
			t.Fatalf("GET %s: %d", route, r.status)
		}
	}
	if len(e.node.prepared())+len(e.node.decided()) != 0 {
		t.Fatal("a GET reached the node")
	}
}

func TestG4Approve_ServerSourceCannotSignOrWait(t *testing.T) {
	src, err := os.ReadFile("approve_relay.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "approve_relay.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, im := range f.Imports {
		switch im.Path.Value {
		case `"crypto/ed25519"`, `"crypto/ecdsa"`, `"crypto/rsa"`, `"crypto/hmac"`, `"crypto/sha256"`, `"time"`, `"math/rand"`, `"crypto/rand"`:
			t.Fatalf("approve_relay.go imports %s", im.Path.Value)
		}
	}
	for _, bad := range []string{".Sign(", "PrivateKey", "time.", "go func", "AfterFunc", "select {", "approvalChallenge", "pop_sig"} {
		if bytes.Contains(src, []byte(bad)) {
			t.Fatalf("approve_relay.go contains %q", bad)
		}
	}
}

// ---------------------------------------------------------------- the node client

type apCall struct{ path, body string }

// apSocketNode serves one canned answer on a Unix socket and records what the client sent.
func apSocketNode(t *testing.T, status int, answer string) (string, func() []apCall) {
	t.Helper()
	d, err := os.MkdirTemp("", "ap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	sock := d + "/n.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var calls []apCall
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, apCall{r.Method + " " + r.URL.Path, string(b)})
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	})}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	return sock, func() []apCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]apCall(nil), calls...)
	}
}

func keysOf(t *testing.T, raw string) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

func sameKeys(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

func TestG4ApprovalClient_SpeaksTheD119Contract(t *testing.T) {
	sock, calls := apSocketNode(t, 200, `{"prepare_id":"prep-1","entry_hash":"hash-1","challenge":"Y2g","credential_id":"Y3I","rp_id":"gui.example"}`)
	c, err := NewApprovalClient(sock)
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Prepare(context.Background(), PrepareRequest{SessionID: "s-1", Nonce: "n-1", Sig: "c2ln", Entry: "e-1", Decision: "approve"})
	if err != nil || out.PrepareID != "prep-1" || out.EntryHash != "hash-1" || out.Challenge != "Y2g" || out.CredentialID != "Y3I" || out.RPID != "gui.example" {
		t.Fatalf("%+v %v", out, err)
	}
	got := calls()
	if len(got) != 1 || got[0].path != "POST /v1/pending/prepare" || !sameKeys(keysOf(t, got[0].body), "session_id", "nonce", "sig", "entry", "decision") {
		t.Fatalf("prepare sent %+v", got)
	}

	sock, calls = apSocketNode(t, 200, `{"entry_hash":"hash-1"}`)
	c, _ = NewApprovalClient(sock)
	h, err := c.Decide(context.Background(), ApprovalDecision{SessionID: "s-1", Nonce: "n-1", Sig: "c2ln", PrepareID: "prep-1", Entry: "e-1", Decision: "approve",
		Assertion: ApprovalAssertion{CredentialID: "Y3I", AuthenticatorData: "YQ", ClientDataJSON: "Yg", Signature: "Yw"}})
	if err != nil || h != "hash-1" {
		t.Fatalf("%q %v", h, err)
	}
	got = calls()
	if len(got) != 1 || got[0].path != "POST /v1/pending/decide" || !sameKeys(keysOf(t, got[0].body), "session_id", "nonce", "sig", "prepare_id", "entry", "decision", "assertion") {
		t.Fatalf("decide sent %+v", got)
	}
	var in struct {
		Assertion map[string]string `json:"assertion"`
	}
	_ = json.Unmarshal([]byte(got[0].body), &in)
	if len(in.Assertion) != 4 || in.Assertion["credential_id"] != "Y3I" || in.Assertion["signature"] != "Yw" {
		t.Fatalf("assertion sent %v", in.Assertion)
	}
}

func TestG4ApprovalClient_RefusalsKeepTheirStatusAndFailuresDoNot(t *testing.T) {
	for _, st := range []int{400, 401, 403, 404, 409} {
		sock, _ := apSocketNode(t, st, `{"error":"detail that must not travel"}`)
		c, _ := NewApprovalClient(sock)
		_, err := c.Prepare(context.Background(), PrepareRequest{SessionID: "s-1", Nonce: "n", Sig: "s", Entry: "e", Decision: "approve"})
		var ae *ApprovalError
		if !errors.As(err, &ae) || ae.Status != st || strings.Contains(err.Error(), "detail") {
			t.Errorf("prepare %d: %v", st, err)
		}
		_, err = c.Decide(context.Background(), ApprovalDecision{SessionID: "s-1", Nonce: "n", Sig: "s", PrepareID: "p", Entry: "e", Decision: "approve"})
		if !errors.As(err, &ae) || ae.Status != st {
			t.Errorf("decide %d: %v", st, err)
		}
	}
	for _, st := range []int{500, 501, 503} {
		sock, _ := apSocketNode(t, st, `{}`)
		c, _ := NewApprovalClient(sock)
		var ae *ApprovalError
		if _, err := c.Prepare(context.Background(), PrepareRequest{SessionID: "s-1", Nonce: "n", Sig: "s", Entry: "e", Decision: "approve"}); err == nil || errors.As(err, &ae) {
			t.Errorf("prepare %d: %v", st, err)
		}
		if _, err := c.Decide(context.Background(), ApprovalDecision{SessionID: "s-1"}); err == nil || errors.As(err, &ae) {
			t.Errorf("decide %d: %v", st, err)
		}
	}
	// an answer with a missing field is not an answer
	sock, _ := apSocketNode(t, 200, `{"prepare_id":"p"}`)
	c, _ := NewApprovalClient(sock)
	if _, err := c.Prepare(context.Background(), PrepareRequest{SessionID: "s-1", Nonce: "n", Sig: "s", Entry: "e", Decision: "approve"}); err == nil {
		t.Error("a prepare answer with no challenge was accepted")
	}
	sock, _ = apSocketNode(t, 200, `{}`)
	c, _ = NewApprovalClient(sock)
	if _, err := c.Decide(context.Background(), ApprovalDecision{SessionID: "s-1"}); err == nil {
		t.Error("a decide answer with no entry hash was accepted")
	}
}
