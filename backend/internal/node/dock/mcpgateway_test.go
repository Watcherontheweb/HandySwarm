package dock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	testAgentID  = "agent-1"
	testToolName = "read_note"
)

type fakePolicy struct {
	decision ToolDecision
	granted  []string
	calls    []ToolAction
	agents   []string
}

func (p *fakePolicy) Decide(_ context.Context, agentID string, act ToolAction) ToolDecision {
	p.agents = append(p.agents, agentID)
	p.calls = append(p.calls, act)
	return p.decision
}

func (p *fakePolicy) Granted(string) []string { return append([]string(nil), p.granted...) }

type fakeSource struct {
	tools []MCPTool
}

func (s *fakeSource) Tools(string) []MCPTool { return append([]MCPTool(nil), s.tools...) }

type fakeRunner struct {
	out   json.RawMessage
	err   error
	calls int
	agent string
	tool  string
	args  json.RawMessage
}

func (r *fakeRunner) RunTool(_ context.Context, agentID, tool string, arguments json.RawMessage) (json.RawMessage, error) {
	r.calls++
	r.agent = agentID
	r.tool = tool
	r.args = append(json.RawMessage(nil), arguments...)
	if r.err != nil {
		return nil, r.err
	}
	return append(json.RawMessage(nil), r.out...), nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
	ID      json.RawMessage `json:"id"`
}

func decodeResponse(t *testing.T, res MCPResult) rpcResponse {
	t.Helper()
	var out rpcResponse
	if err := json.Unmarshal(res.Bytes(), &out); err != nil {
		t.Fatalf("response is not valid json-rpc: %v", err)
	}
	return out
}

func newTestGateway(t *testing.T, p ToolPolicy, s ToolSource, r ToolRunner) *Gateway {
	t.Helper()
	g, err := NewGateway(GatewayConfig{Policy: p, Source: s, Runner: r})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	return g
}

func callRequest(name string, arguments string) []byte {
	return []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"` + name + `","arguments":` + arguments + `},"id":7}`)
}

func TestG3MCPGateway_NewGatewayNeedsEverySeam(t *testing.T) {
	p := &fakePolicy{}
	s := &fakeSource{}
	r := &fakeRunner{}
	if _, err := NewGateway(GatewayConfig{}); err == nil {
		t.Fatal("a gateway with no seams must not be built")
	}
	if _, err := NewGateway(GatewayConfig{Policy: p, Source: s}); err == nil {
		t.Fatal("a gateway with no runner must not be built")
	}
	if _, err := NewGateway(GatewayConfig{Policy: p, Runner: r}); err == nil {
		t.Fatal("a gateway with no tool source must not be built")
	}
	if _, err := NewGateway(GatewayConfig{Source: s, Runner: r}); err == nil {
		t.Fatal("a gateway with no policy must not be built")
	}
	if _, err := NewGateway(GatewayConfig{Policy: p, Source: s, Runner: r}); err != nil {
		t.Fatalf("a gateway with every seam: %v", err)
	}
}

func TestG3MCPGateway_RefusesBadJSON(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: json.RawMessage(`{not json`)})
	if err != nil {
		t.Fatalf("a parse refusal is answered, not returned as an error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest || out.Error.Message != MessageInvalidRequest {
		t.Fatalf("bad json must be an invalid request: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesNonObjectRequest(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: json.RawMessage(`[1,2,3]`)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("an array request must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesEmptyRequest(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("an empty request must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesWrongVersion(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"1.0","method":"tools/call","params":{"name":"read_note","arguments":{}},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest || out.Error.Message != MessageInvalidRequest {
		t.Fatalf("a wrong jsonrpc version must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesWrongMethod(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/run","params":{"name":"read_note","arguments":{}},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeMethodNotFound || out.Error.Message != MessageMethodNotFound {
		t.Fatalf("a wrong method must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesMissingID(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note","arguments":{}}}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("a request without an id must be refused: %+v", out.Error)
	}
	if string(out.ID) != "null" {
		t.Fatalf("the answer carries no id: %s", string(out.ID))
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesObjectID(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note","arguments":{}},"id":{"a":1}}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("an object id must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesMissingParams(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams || out.Error.Message != MessageInvalidParams {
		t.Fatalf("missing params must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesArrayParams(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":[],"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("array params must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesMissingName(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{}},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("a missing name must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesNonStringName(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":7,"arguments":{}},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("a non-string name must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesEmptyName(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"","arguments":{}},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("an empty name must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesMissingArguments(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note"},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("missing arguments must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesArrayArguments(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note","arguments":[]},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("array arguments must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesNullArguments(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note","arguments":null},"id":7}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("null arguments must be refused: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a parse refusal")
	}
}

func TestG3MCPGateway_RefusesEmptyAgent(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: true}}
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), "", MCPCall{Raw: callRequest(testToolName, `{}`)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("an empty agent must be refused: %+v", out.Error)
	}
	if len(p.calls) != 0 {
		t.Fatal("policy must not be asked for an empty agent")
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run for an empty agent")
	}
}

func TestG3MCPGateway_DeniesWithoutDetail(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: false, Reason: "secret internal reason read_note"}}
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{"path":"note-1"}`)})
	if err != nil {
		t.Fatalf("a denial is answered, not returned as an error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil {
		t.Fatal("a denial must carry a json-rpc error")
	}
	if out.Error.Code != CodeDenied || out.Error.Message != MessageDenied {
		t.Fatalf("a denial must carry the fixed message: %+v", out.Error)
	}
	if string(out.ID) != "7" {
		t.Fatalf("the denial keeps the request id: %s", string(out.ID))
	}
	if out.Result != nil {
		t.Fatal("a denial carries no result")
	}
	body := string(res.Bytes())
	if strings.Contains(body, "secret") || strings.Contains(body, "internal") || strings.Contains(body, "note-1") {
		t.Fatalf("a denial leaks internal detail: %s", body)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a denial")
	}
	if len(p.calls) != 1 {
		t.Fatalf("policy is asked once: %d", len(p.calls))
	}
}

func TestG3MCPGateway_AskedWithToolKind(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: true}}
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	if _, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{"path":"note-1"}`)}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.calls) != 1 {
		t.Fatalf("policy is asked once: %d", len(p.calls))
	}
	act := p.calls[0]
	if act.Kind != ActionTool {
		t.Fatalf("the action kind is tool: %q", act.Kind)
	}
	if act.Agent != testAgentID || act.Tool != testToolName {
		t.Fatalf("the action names the agent and the tool: %+v", act)
	}
	if string(act.Arguments) != `{"path":"note-1"}` {
		t.Fatalf("the action carries the arguments: %s", string(act.Arguments))
	}
	if len(p.agents) != 1 || p.agents[0] != testAgentID {
		t.Fatalf("policy is asked for the calling agent: %v", p.agents)
	}
}

func TestG3MCPGateway_PendingIsAnError(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Pending: true, Reason: "waiting on owner-1"}}
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{}`)})
	if !errors.Is(err, ErrApprovalPending) {
		t.Fatalf("a pending call reports that approval is pending: %v", err)
	}
	if len(res.Bytes()) != 0 {
		t.Fatalf("a pending call answers nothing: %s", string(res.Bytes()))
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run while approval is pending")
	}
}

func TestG3MCPGateway_AllowForwards(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: true}}
	r := &fakeRunner{out: json.RawMessage(`{"content":"note-1"}`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{"path":"note-1"}`)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error != nil {
		t.Fatalf("an allowed call carries no error: %+v", out.Error)
	}
	if string(out.Result) != `{"content":"note-1"}` {
		t.Fatalf("the runner output is the result: %s", string(out.Result))
	}
	if string(out.ID) != "7" {
		t.Fatalf("the answer keeps the request id: %s", string(out.ID))
	}
	if r.calls != 1 || r.agent != testAgentID || r.tool != testToolName || string(r.args) != `{"path":"note-1"}` {
		t.Fatalf("the runner is called once with the call: %+v", r)
	}
}

func TestG3MCPGateway_RunnerFailureHasNoDetail(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: true}}
	r := &fakeRunner{err: errors.New("secret internal runner failure")}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{}`)})
	if err != nil {
		t.Fatalf("a failed tool is answered, not returned as an error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeToolFailed || out.Error.Message != MessageToolFailed {
		t.Fatalf("a failed tool carries the fixed message: %+v", out.Error)
	}
	if strings.Contains(string(res.Bytes()), "secret") {
		t.Fatalf("a failed tool leaks internal detail: %s", string(res.Bytes()))
	}
}

func TestG3MCPGateway_RunnerOutputMustBeJSON(t *testing.T) {
	p := &fakePolicy{decision: ToolDecision{Allow: true}}
	r := &fakeRunner{out: json.RawMessage(`not json at all`)}
	g := newTestGateway(t, p, &fakeSource{}, r)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: callRequest(testToolName, `{}`)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeToolFailed {
		t.Fatalf("non-json tool output is refused: %+v", out.Error)
	}
	if strings.Contains(string(res.Bytes()), "not json") {
		t.Fatalf("tool output leaks into the answer: %s", string(res.Bytes()))
	}
}

func TestG3MCPGateway_ListReturnsOnlyGrantedTools(t *testing.T) {
	p := &fakePolicy{granted: []string{"read_note", "write_note"}}
	src := &fakeSource{tools: []MCPTool{
		{Name: "read_note", Description: "read a note", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "write_note", Description: "write a note"},
		{Name: "delete_note", Description: "delete a note"},
	}}
	g := newTestGateway(t, p, src, &fakeRunner{})
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/list","id":"abc"}`)
	res, err := g.HandleToolList(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error != nil {
		t.Fatalf("a list carries no error: %+v", out.Error)
	}
	var payload struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(out.Result, &payload); err != nil {
		t.Fatalf("list result: %v", err)
	}
	if len(payload.Tools) != 2 {
		t.Fatalf("only granted tools are listed: %+v", payload.Tools)
	}
	if payload.Tools[0].Name != "read_note" || payload.Tools[1].Name != "write_note" {
		t.Fatalf("the granted tools are listed: %+v", payload.Tools)
	}
	if string(payload.Tools[0].InputSchema) != `{"type":"object"}` {
		t.Fatalf("the schema is carried: %s", string(payload.Tools[0].InputSchema))
	}
	if string(payload.Tools[1].InputSchema) != `{}` {
		t.Fatalf("a missing schema becomes an empty object: %s", string(payload.Tools[1].InputSchema))
	}
	if string(out.ID) != `"abc"` {
		t.Fatalf("the answer keeps the request id: %s", string(out.ID))
	}
}

func TestG3MCPGateway_ListWithNoGrantsIsEmpty(t *testing.T) {
	src := &fakeSource{tools: []MCPTool{{Name: "read_note"}}}
	g := newTestGateway(t, &fakePolicy{}, src, &fakeRunner{})
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	res, err := g.HandleToolList(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error != nil {
		t.Fatalf("a list carries no error: %+v", out.Error)
	}
	if string(out.Result) != `{"tools":[]}` {
		t.Fatalf("an agent with no grants sees no tools: %s", string(out.Result))
	}
}

func TestG3MCPGateway_ListRefusesWrongMethod(t *testing.T) {
	src := &fakeSource{tools: []MCPTool{{Name: "read_note"}}}
	g := newTestGateway(t, &fakePolicy{granted: []string{"read_note"}}, src, &fakeRunner{})
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_note","arguments":{}},"id":1}`)
	res, err := g.HandleToolList(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeMethodNotFound {
		t.Fatalf("a list refuses a call request: %+v", out.Error)
	}
}

func TestG3MCPGateway_ListRefusesArrayParams(t *testing.T) {
	g := newTestGateway(t, &fakePolicy{}, &fakeSource{}, &fakeRunner{})
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/list","params":[],"id":1}`)
	res, err := g.HandleToolList(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidParams {
		t.Fatalf("a list refuses array params: %+v", out.Error)
	}
}

func TestG3MCPGateway_ListRefusesEmptyAgent(t *testing.T) {
	src := &fakeSource{tools: []MCPTool{{Name: "read_note"}}}
	g := newTestGateway(t, &fakePolicy{granted: []string{"read_note"}}, src, &fakeRunner{})
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	res, err := g.HandleToolList(context.Background(), "", MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeInvalidRequest {
		t.Fatalf("a list refuses an empty agent: %+v", out.Error)
	}
}

func TestG3MCPGateway_CallRefusesListMethod(t *testing.T) {
	r := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	g := newTestGateway(t, &fakePolicy{decision: ToolDecision{Allow: true}}, &fakeSource{}, r)
	raw := []byte(`{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	res, err := g.HandleToolCall(context.Background(), testAgentID, MCPCall{Raw: raw})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeResponse(t, res)
	if out.Error == nil || out.Error.Code != CodeMethodNotFound {
		t.Fatalf("a call refuses a list request: %+v", out.Error)
	}
	if r.calls != 0 {
		t.Fatal("the runner must not run on a method refusal")
	}
}

func TestMCPHandler_BearerAuthAndSpoofedAgentIgnored(t *testing.T) {
	pol := &fakePolicy{
		decision: ToolDecision{Allow: true},
		granted:  []string{testToolName},
	}
	src := &fakeSource{tools: []MCPTool{{Name: testToolName, InputSchema: json.RawMessage(`{}`)}}}
	run := &fakeRunner{out: json.RawMessage(`{"ok":true}`)}
	gw, err := NewGateway(GatewayConfig{Policy: pol, Source: src, Runner: run})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	tokens := NewTokenStore()
	tok, err := tokens.Issue("agent-real")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	h, err := NewMCPHandler(MCPHandlerConfig{Gateway: gw, Tokens: tokens})
	if err != nil {
		t.Fatalf("NewMCPHandler: %v", err)
	}

	callBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_note","arguments":{}}}`)

	// 1. Missing bearer token -> 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: expected 401, got %d", rec.Code)
	}

	// 2. Bad bearer token -> 401.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody))
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("00", TokenBytes))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: expected 401, got %d", rec.Code)
	}

	// 3. Valid bearer token with spoofed X-Agent-ID header routes to authenticated agent-real.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Agent-ID", "agent-spoofed")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token tools/call: expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if run.calls != 1 || run.agent != "agent-real" {
		t.Fatalf("expected runner to receive agent-real, got calls=%d agent=%q", run.calls, run.agent)
	}
	if len(pol.agents) != 1 || pol.agents[0] != "agent-real" {
		t.Fatalf("expected policy to receive agent-real, got %v", pol.agents)
	}

	// 4. Valid bearer token routes tools/list cleanly.
	listBody := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(listBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), testToolName) {
		t.Fatalf("valid token tools/list failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMCPGateway_LoopbackListenerEnforcement(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "198.51.100.5:8787", "example.com:8787", "not-an-addr"} {
		if _, err := ListenMCP(bad); !errors.Is(err, ErrMCPNotLoopback) {
			t.Fatalf("ListenMCP(%q): expected ErrMCPNotLoopback, got %v", bad, err)
		}
	}
	ln, err := ListenMCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenMCP(127.0.0.1:0): %v", err)
	}
	_ = ln.Close()
}
