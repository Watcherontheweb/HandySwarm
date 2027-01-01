package dock

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fixedReader is a deterministic random source: tests never read the system
// random pool and never read a real home directory.
type fixedReader struct {
	seed byte
}

func (f *fixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = f.seed + byte(i)
	}
	return len(p), nil
}

type recordedCall struct {
	agent string
	model string
}

type fakeRouter struct {
	resp   CompletionResponse
	models []ModelInfo
	err    error
	calls  []recordedCall
	listed []string
}

func (f *fakeRouter) Route(_ context.Context, req CompletionRequest) (CompletionResponse, error) {
	f.calls = append(f.calls, recordedCall{agent: req.Agent, model: req.Model})
	if f.err != nil {
		return CompletionResponse{}, f.err
	}
	return f.resp, nil
}

func (f *fakeRouter) Models(_ context.Context, agent string) ([]ModelInfo, error) {
	f.listed = append(f.listed, agent)
	if f.err != nil {
		return nil, f.err
	}
	return f.models, nil
}

func newTestEndpoint(t *testing.T, rt Router, maxBody int64, log func(string)) (http.Handler, *TokenStore) {
	t.Helper()
	store := NewTokenStore()
	h, err := NewModelEndpoint(ModelEndpointConfig{Router: rt, Tokens: store, MaxBody: maxBody, Log: log})
	if err != nil {
		t.Fatalf("the model endpoint could not be built: %v", err)
	}
	return h, store
}

func issueAgent(t *testing.T, store *TokenStore, agent string) string {
	t.Helper()
	tok, err := store.IssueWith(agent, &fixedReader{seed: 0x40 + byte(len(agent))})
	if err != nil {
		t.Fatalf("the agent token could not be issued: %v", err)
	}
	return tok
}

func do(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestG11Dock_ModelEndpoint_MissingTokenRefused(t *testing.T) {
	rt := &fakeRouter{}
	h, _ := newTestEndpoint(t, rt, 0, nil)
	rec := do(h, http.MethodPost, PathChatCompletions, "", `{"model":"model-a"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("a missing token gave status %d, want 401", rec.Code)
	}
	if rec.Body.String() != Refusal {
		t.Fatalf("a missing token gave a detailed body: %s", rec.Body.String())
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times without a token", len(rt.calls))
	}
}

func TestG11Dock_ModelEndpoint_UnknownTokenRefused(t *testing.T) {
	rt := &fakeRouter{}
	h, store := newTestEndpoint(t, rt, 0, nil)
	issueAgent(t, store, "agent-1")
	// A different random source: issueAgent seeds by id length, and both ids
	// have the same length.
	unknown, err := NewTokenStore().IssueWith("agent-2", &fixedReader{seed: 0x99})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(h, http.MethodPost, PathChatCompletions, unknown, `{"model":"model-a"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("an unknown token gave status %d, want 401", rec.Code)
	}
	if rec.Body.String() != Refusal {
		t.Fatalf("an unknown token gave a detailed body: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "agent-1") || strings.Contains(rec.Body.String(), "agent-2") {
		t.Fatalf("the refusal named an agent: %s", rec.Body.String())
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times with an unknown token", len(rt.calls))
	}
}

func TestG11Dock_ModelEndpoint_MalformedAuthRefused(t *testing.T) {
	rt := &fakeRouter{}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	cases := map[string]string{
		"basic scheme":  "Basic " + tok,
		"bearer empty":  "Bearer ",
		"no scheme":     tok,
		"lower scheme":  "bearer " + tok,
		"upper variant": "BEARER " + tok,
	}
	for name, hdr := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, PathChatCompletions, strings.NewReader(`{}`))
			req.Header.Set("Authorization", hdr)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("header %q gave status %d, want 401", name, rec.Code)
			}
			if rec.Body.String() != Refusal {
				t.Fatalf("header %q gave a detailed body: %s", name, rec.Body.String())
			}
		})
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times on malformed auth", len(rt.calls))
	}
}

func TestG11Dock_ModelEndpoint_TokenStoredHashed(t *testing.T) {
	store := NewTokenStore()
	tok := issueAgent(t, store, "agent-1")
	store.mu.RLock()
	defer store.mu.RUnlock()
	if len(store.byDigest) != 1 {
		t.Fatalf("the store holds %d entries, want 1", len(store.byDigest))
	}
	for digest, agent := range store.byDigest {
		if agent != "agent-1" {
			t.Fatalf("the store maps a digest to %q, want agent-1", agent)
		}
		if digest == sha256.Sum256([]byte(tok)) {
			t.Fatal("the store holds the plaintext token digest of a token it can echo")
		}
		if strings.Contains(fmt.Sprintf("%x", digest), tok) {
			t.Fatal("the stored digest contains the token")
		}
	}
	if got := store.Agents(); len(got) != 1 || got[0] != "agent-1" {
		t.Fatalf("Agents() returned %v, want [agent-1]", got)
	}
}

func TestG11Dock_ModelEndpoint_ConstantTimeCompareUsed(t *testing.T) {
	orig := tokenCompare
	var calls int
	var sawPlaintext bool
	tokenCompare = func(a, b []byte) int {
		calls++
		if len(a) != sha256.Size || len(b) != sha256.Size {
			sawPlaintext = true
		}
		return subtle.ConstantTimeCompare(a, b)
	}
	defer func() { tokenCompare = orig }()

	rt := &fakeRouter{}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")

	calls = 0
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a valid token gave status %d, want 200", rec.Code)
	}
	if calls == 0 {
		t.Fatal("the bearer token was never compared")
	}
	if sawPlaintext {
		t.Fatal("the comparison saw a non-digest input, so the plaintext token was compared")
	}

	calls = 0
	rec = do(h, http.MethodPost, PathChatCompletions, "not-the-token", `{"model":"model-a"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong token gave status %d, want 401", rec.Code)
	}
	if calls == 0 {
		t.Fatal("a wrong token was never compared")
	}
}

func TestG11Dock_ModelEndpoint_RouterReceivesAgentID(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1", Object: ObjectChatCompletion, Model: "model-a"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a","messages":[{"role":"user","content":"hello"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a valid request gave status %d, want 200", rec.Code)
	}
	if len(rt.calls) != 1 {
		t.Fatalf("the router was called %d times, want 1", len(rt.calls))
	}
	if rt.calls[0].agent != "agent-1" {
		t.Fatalf("the router saw agent %q, want agent-1", rt.calls[0].agent)
	}
	if rt.calls[0].model != "model-a" {
		t.Fatalf("the router saw model %q, want model-a", rt.calls[0].model)
	}
}

func TestG11Dock_ModelEndpoint_AgentFromTokenNotBody(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	body := `{"model":"model-a","agent":"agent-2"}`
	rec := do(h, http.MethodPost, PathChatCompletions, tok, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("a valid request gave status %d, want 200", rec.Code)
	}
	if rt.calls[0].agent != "agent-1" {
		t.Fatalf("the router saw agent %q, want the token's agent-1", rt.calls[0].agent)
	}
}

func TestG11Dock_ModelEndpoint_HandlerDoesNotPickModel(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"messages":[{"role":"user","content":"hello"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a request with no model gave status %d, want 200", rec.Code)
	}
	if rt.calls[0].model != "" {
		t.Fatalf("the handler substituted model %q, it must pass the empty model through", rt.calls[0].model)
	}
}

func TestG11Dock_ModelEndpoint_BodyCap(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")

	over := strings.Repeat("a", MaxBodyBytes+1)
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"`+over+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over 4 MiB gave status %d, want 413", rec.Code)
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times on an oversized body", len(rt.calls))
	}

	under := strings.Repeat("a", MaxBodyBytes-64)
	rec = do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"`+under+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a body under 4 MiB gave status %d, want 200", rec.Code)
	}
}

func TestG11Dock_ModelEndpoint_BodyCapCustom(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	h, store := newTestEndpoint(t, rt, 64, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"`+strings.Repeat("a", 200)+`"}`)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the custom cap gave status %d, want 413", rec.Code)
	}
}

func TestG11Dock_ModelEndpoint_ModelsFromRouter(t *testing.T) {
	rt := &fakeRouter{models: []ModelInfo{{ID: "model-a", Object: ObjectModel, OwnedBy: "agent-1"}}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodGet, PathModels, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the model list gave status %d, want 200", rec.Code)
	}
	var got ModelList
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("the model list is not valid json: %v", err)
	}
	if got.Object != ObjectModelList {
		t.Fatalf("the model list object is %q, want %q", got.Object, ObjectModelList)
	}
	if len(got.Data) != 1 || got.Data[0].ID != "model-a" {
		t.Fatalf("the model list did not come from the router: %s", rec.Body.String())
	}
	if len(rt.listed) != 1 || rt.listed[0] != "agent-1" {
		t.Fatalf("the router listed models for %v, want [agent-1]", rt.listed)
	}
}

func TestG11Dock_ModelEndpoint_UnknownPathRefused(t *testing.T) {
	rt := &fakeRouter{}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, "/v1/completions", tok, `{}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("an unknown path gave status %d, want 404", rec.Code)
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times on an unknown path", len(rt.calls))
	}
}

func TestG11Dock_ModelEndpoint_MethodRefused(t *testing.T) {
	rt := &fakeRouter{}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	if rec := do(h, http.MethodGet, PathChatCompletions, tok, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on completions gave status %d, want 405", rec.Code)
	}
	if rec := do(h, http.MethodPost, PathModels, tok, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST on the model list gave status %d, want 405", rec.Code)
	}
	if len(rt.calls) != 0 || len(rt.listed) != 0 {
		t.Fatal("the router was called on a refused method")
	}
}

func TestG11Dock_ModelEndpoint_StreamingRefused(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a","stream":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a streaming request gave status %d, want 400", rec.Code)
	}
	if len(rt.calls) != 0 {
		t.Fatalf("the router was called %d times on a streaming request", len(rt.calls))
	}
}

func TestG11Dock_ModelEndpoint_PolicyRefusalIs403(t *testing.T) {
	rt := &fakeRouter{err: &PolicyRefusal{Rule: "machine"}}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a policy refusal gave status %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "machine") {
		t.Fatalf("the refusal echoed the rule: %s", rec.Body.String())
	}
}

func TestG11Dock_ModelEndpoint_RouterErrorIs502(t *testing.T) {
	rt := &fakeRouter{err: errors.New("the planner refused")}
	h, store := newTestEndpoint(t, rt, 0, nil)
	tok := issueAgent(t, store, "agent-1")
	rec := do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("a router error gave status %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "planner") {
		t.Fatalf("the error echoed the router message: %s", rec.Body.String())
	}
}

func TestG11Dock_ModelEndpoint_TokenNeverLogged(t *testing.T) {
	rt := &fakeRouter{resp: CompletionResponse{ID: "chatcmpl-1"}}
	var lines []string
	h, store := newTestEndpoint(t, rt, 0, func(line string) { lines = append(lines, line) })
	tok := issueAgent(t, store, "agent-1")

	do(h, http.MethodPost, PathChatCompletions, tok, `{"model":"model-a"}`)
	do(h, http.MethodPost, PathChatCompletions, "wrong-token", `{"model":"model-a"}`)
	do(h, http.MethodPost, PathChatCompletions, "", `{}`)

	if len(lines) == 0 {
		t.Fatal("the endpoint logged nothing")
	}
	for _, line := range lines {
		if strings.Contains(line, tok) || strings.Contains(line, "wrong-token") {
			t.Fatalf("a log line carries a token: %s", line)
		}
	}
}

func TestG11Dock_ModelEndpoint_NeedsRouterAndTokens(t *testing.T) {
	if _, err := NewModelEndpoint(ModelEndpointConfig{Tokens: NewTokenStore()}); err == nil {
		t.Fatal("a nil router was accepted")
	}
	if _, err := NewModelEndpoint(ModelEndpointConfig{Router: &fakeRouter{}}); err == nil {
		t.Fatal("a nil token store was accepted")
	}
}

func TestG11Dock_ModelEndpoint_TokenShape(t *testing.T) {
	store := NewTokenStore()
	tok := issueAgent(t, store, "agent-1")
	raw, err := hex.DecodeString(tok)
	if err != nil {
		t.Fatalf("the issued token is not hex: %v", err)
	}
	if len(raw) != TokenBytes {
		t.Fatalf("the issued token carries %d bytes, want %d", len(raw), TokenBytes)
	}
	if len(tok) != TokenBytes*2 {
		t.Fatalf("the issued token is %d characters, want %d", len(tok), TokenBytes*2)
	}
}

func TestG11Dock_ModelEndpoint_TokenIsRandomAndDistinct(t *testing.T) {
	store := NewTokenStore()
	tokA := issueAgent(t, store, "agent-1")
	tokB, err := store.IssueWith("agent-2", rand.Reader)
	if err != nil {
		t.Fatalf("the token could not be issued from the random source: %v", err)
	}
	if tokA == tokB {
		t.Fatal("two agents were issued the same token")
	}
	if len(tokA) == 0 || len(tokB) == 0 {
		t.Fatal("an issued token is empty")
	}
	rawB, err := hex.DecodeString(tokB)
	if err != nil {
		t.Fatalf("a token drawn from the random source is not hex: %v", err)
	}
	if len(rawB) != TokenBytes {
		t.Fatalf("a token drawn from the random source carries %d bytes, want %d", len(rawB), TokenBytes)
	}
	if sha256.Sum256([]byte(tokA)) == sha256.Sum256([]byte(tokB)) {
		t.Fatal("two tokens have the same digest")
	}
	if _, err := store.IssueWith("", &fixedReader{seed: 1}); err == nil {
		t.Fatal("an empty agent id was accepted")
	}
	if _, err := store.IssueWith("agent-3", nil); err == nil {
		t.Fatal("a nil random source was accepted")
	}
}
