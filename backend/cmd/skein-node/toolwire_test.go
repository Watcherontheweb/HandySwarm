// G5-20: the tests for the tool check route. They drive the mounted handler
// through httptest and through the node's own mount registry, and they cover the
// four cases the slice names: 401 without a proof, a low call allowed, a high
// call answered card, and an unknown tool refused.
//
// Synthetic data only (CONTRACT 6, 11): session-1, agent-1, room-1, a relative
// root "ws" and a path like notes.txt. No secret, no real hostname, no absolute
// home path. No sleeps and no wall-clock reads (CONTRACT 4): the freshness fact
// is a function the test supplies.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/toolpolicy"
)

// toolWirePoP is the session registry stand-in. It records the method and target
// it was asked about, so a test can prove the proof is bound to this route.
type toolWirePoP struct {
	gotMethod string
	gotTarget string
	calls     int
}

func (p *toolWirePoP) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	p.calls++
	p.gotMethod, p.gotTarget = method, target
	if sessionID != "session-1" || nonce != "nonce-1" || string(sig) != "sig-1" {
		return errors.New("skein-node: proof of possession refused")
	}
	return nil
}

// toolWireSet is the room tool table the tests answer against: a read primitive,
// a writer and an interpreter, all held by agent-1 only.
func toolWireSet() toolpolicy.ToolSet {
	tools := map[string]toolpolicy.ToolEntry{
		"stat": {Spec: toolpolicy.ToolSpec{Allowed: true},
			Schema: toolpolicy.ToolSchema{Name: "stat", Flags: []toolpolicy.FlagSpec{{Name: "--mode", Kind: toolpolicy.FlagKindEnum, Values: []string{"fast"}}}}},
		"writefile": {Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: "writefile"}},
		"python":    {Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: "python"}},
	}
	return toolpolicy.ToolSet{Room: "room-1", ByAgent: map[string]map[string]toolpolicy.ToolEntry{"agent-1": tools}}
}

// toolWireTrusted is the workspace context the node would read from its own
// workspace state. The route never takes it from the request body.
func toolWireTrusted() toolpolicy.Context {
	return toolpolicy.Context{WorkspaceTrusted: true, WorkspaceClean: true, ContextTainted: false}
}

// toolWireHandler builds the route with the fakes a test needs.
func toolWireHandler(t *testing.T, pop toolPoP) (*toolWirePoP, http.Handler) {
	t.Helper()
	fake, _ := pop.(*toolWirePoP)
	h := NewToolCheckHandler(toolCheckConfig{
		PoP:     pop,
		Fresh:   func(sessionID string) bool { return sessionID == "session-1" },
		Context: toolWireTrusted,
		Sets:    func() toolpolicy.ToolSet { return toolWireSet() },
		Grants:  func() []toolpolicy.Grant { return nil },
	})
	return fake, h
}

// toolWireBody is one well-formed proof for this route.
func toolWireBody() toolCheckRequest {
	return toolCheckRequest{Session: "session-1", Nonce: "nonce-1", Method: http.MethodPost,
		Target: toolCheckPath, Sig: "sig-1"}
}

// toolWirePost sends one body to the handler and returns the recorder.
func toolWirePost(t *testing.T, h http.Handler, in toolCheckRequest) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal the body: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, toolCheckPath, bytes.NewReader(raw))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// toolWireAnswer decodes the answer and fails on anything else.
func toolWireAnswer(t *testing.T, w *httptest.ResponseRecorder) toolCheckAnswer {
	t.Helper()
	var out toolCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode the answer %q: %v", w.Body.String(), err)
	}
	return out
}

// TestG5ToolWire_NoProofIsUnauthorized is the negative for the proof rule: a
// call with no session proof is refused with 401 and no decision is made.
func TestG5ToolWire_NoProofIsUnauthorized(t *testing.T) {
	fake, h := toolWireHandler(t, &toolWirePoP{})
	in := toolWireBody()
	in.Sig = ""
	w := toolWirePost(t, h, in)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
	if fake.calls != 0 {
		t.Fatal("the route asked the session registry about a call with no proof")
	}
	if strings.Contains(w.Body.String(), "sig-1") {
		t.Fatal("the refusal echoes the proof")
	}
}

// TestG5ToolWire_ProofForAnotherRouteIsUnauthorized is the negative for the
// binding rule: a proof taken for another method or another target is refused.
// The request itself is always a POST to this route, because the route answers a
// GET with 405 before it reads any body; what is bound is the method and the
// target the proof was taken for, which the body carries.
func TestG5ToolWire_ProofForAnotherRouteIsUnauthorized(t *testing.T) {
	fake, h := toolWireHandler(t, &toolWirePoP{})
	for _, tc := range []struct{ name, method, target string }{
		{"another target", http.MethodPost, "/v1/pending/decide"},
		{"another method", http.MethodGet, toolCheckPath},
		{"another method and target", http.MethodDelete, "/v1/lock/check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := toolWireBody()
			in.Method, in.Target = tc.method, tc.target
			w := toolWirePost(t, h, in)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
			}
			if fake.calls != 0 {
				t.Fatal("the route asked the session registry about a proof taken for another route")
			}
		})
	}
}

// TestG5ToolWire_LowCallIsAllowed is the positive for the low rule.
func TestG5ToolWire_LowCallIsAllowed(t *testing.T) {
	fake, h := toolWireHandler(t, &toolWirePoP{})
	in := toolWireBody()
	in.Tool, in.Agent, in.Root = "stat", "agent-1", "ws"
	in.Argv = []string{"--mode", "fast"}
	w := toolWirePost(t, h, in)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	out := toolWireAnswer(t, w)
	if out.Verdict != toolpolicy.VerdictAllow || out.Class != "low" {
		t.Fatalf("verdict = %q class = %q, want allow low", out.Verdict, out.Class)
	}
	if fake.gotMethod != http.MethodPost || fake.gotTarget != toolCheckPath {
		t.Fatalf("the proof was checked for %q %q, want POST %q", fake.gotMethod, fake.gotTarget, toolCheckPath)
	}
}

// TestG5ToolWire_HighCallIsACard is the negative for the high rule: a live grant
// would not lift it, and the node holds none anyway.
func TestG5ToolWire_HighCallIsACard(t *testing.T) {
	_, h := toolWireHandler(t, &toolWirePoP{})
	in := toolWireBody()
	in.Tool, in.Agent, in.Root = "python", "agent-1", "ws"
	in.Argv = []string{"run.py"}
	w := toolWirePost(t, h, in)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	out := toolWireAnswer(t, w)
	if out.Verdict != toolpolicy.VerdictCard || out.Class != "high" {
		t.Fatalf("verdict = %q class = %q, want card high", out.Verdict, out.Class)
	}
}

// TestG5ToolWire_UnknownToolIsRefused is the negative for the effective tool set
// rule: a tool no agent holds is refused, and so is a tool another agent holds.
func TestG5ToolWire_UnknownToolIsRefused(t *testing.T) {
	_, h := toolWireHandler(t, &toolWirePoP{})
	for _, tc := range []struct{ name, tool, agent string }{
		{"no agent holds it", "nope", "agent-1"},
		{"another agent holds it", "stat", "agent-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := toolWireBody()
			in.Tool, in.Agent, in.Root = tc.tool, tc.agent, "ws"
			in.Argv = []string{"--mode", "fast"}
			w := toolWirePost(t, h, in)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
			}
			out := toolWireAnswer(t, w)
			if out.Verdict != toolpolicy.VerdictRefuse || out.Class != toolpolicy.VerdictRefuse {
				t.Fatalf("verdict = %q class = %q, want refuse refuse", out.Verdict, out.Class)
			}
		})
	}
}

// TestG5ToolWire_MediumCallWithoutAGrantIsACard is the negative for the grant
// rule: the node holds no signed grant, so a write is a card and never an allow.
func TestG5ToolWire_MediumCallWithoutAGrantIsACard(t *testing.T) {
	_, h := toolWireHandler(t, &toolWirePoP{})
	in := toolWireBody()
	in.Tool, in.Agent, in.Root = "writefile", "agent-1", "ws"
	in.Argv = []string{"notes.txt"}
	w := toolWirePost(t, h, in)
	out := toolWireAnswer(t, w)
	if out.Verdict != toolpolicy.VerdictCard || out.Class != "medium" {
		t.Fatalf("verdict = %q class = %q, want card medium", out.Verdict, out.Class)
	}
	for _, r := range out.Reasons {
		if r == toolpolicy.ReasonLiveGrant {
			t.Fatal("a medium call was allowed with no grant")
		}
	}
}

// TestG5ToolWire_StaleSessionIsRefused is the negative for the freshness rule:
// the node computes freshness itself, so a session it does not admit refuses.
func TestG5ToolWire_StaleSessionIsRefused(t *testing.T) {
	h := NewToolCheckHandler(toolCheckConfig{
		PoP:     &toolWirePoP{},
		Fresh:   func(string) bool { return false },
		Context: toolWireTrusted,
		Sets:    func() toolpolicy.ToolSet { return toolWireSet() },
	})
	in := toolWireBody()
	in.Tool, in.Agent, in.Root = "stat", "agent-1", "ws"
	in.Argv = []string{"--mode", "fast"}
	out := toolWireAnswer(t, toolWirePost(t, h, in))
	if out.Verdict != toolpolicy.VerdictRefuse {
		t.Fatalf("verdict = %q, want %q", out.Verdict, toolpolicy.VerdictRefuse)
	}
}

// TestG5ToolWire_BadRequestIsRefused covers the route's own refusals: a GET and
// a body that is not JSON. Neither carries argument text.
func TestG5ToolWire_BadRequestIsRefused(t *testing.T) {
	_, h := toolWireHandler(t, &toolWirePoP{})
	r := httptest.NewRequest(http.MethodGet, toolCheckPath, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
	req := httptest.NewRequest(http.MethodPost, toolCheckPath, strings.NewReader("not json"))
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, req)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad body status = %d, want %d", bad.Code, http.StatusBadRequest)
	}
	if strings.Contains(bad.Body.String(), "not json") {
		t.Fatal("the refusal echoes the body")
	}
}

// TestG5ToolWire_AnswerCarriesNoArgumentText is CONTRACT 6: the answer holds the
// verdict, the class and fixed reason codes, and nothing the caller sent.
func TestG5ToolWire_AnswerCarriesNoArgumentText(t *testing.T) {
	_, h := toolWireHandler(t, &toolWirePoP{})
	in := toolWireBody()
	in.Tool, in.Agent, in.Root = "writefile", "agent-1", "ws"
	in.Argv = []string{"../outside"}
	w := toolWirePost(t, h, in)
	body := w.Body.String()
	for _, bad := range []string{"outside", "agent-1", "session-1", "sig-1", "notes.txt"} {
		if strings.Contains(body, bad) {
			t.Fatalf("the answer carries %q", bad)
		}
	}
}

// TestG5ToolWire_RegisterToolNeedsANode is the wiring's own negative: with no
// node API or no session registry there is nothing to mount on, and the route is
// not silently skipped.
func TestG5ToolWire_RegisterToolNeedsANode(t *testing.T) {
	if err := registerTool(nil); err == nil {
		t.Fatal("registerTool(nil) mounted the tool check on nothing")
	}
	if err := registerTool(&nodeProc{}); err == nil {
		t.Fatal("registerTool with no node API mounted the tool check on nothing")
	}
}
