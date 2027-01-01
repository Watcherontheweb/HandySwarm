package dock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ActionTool is the policy kind the gateway asks about.
const ActionTool = "tool"

// Fixed json-rpc error codes and messages. Nothing else ever reaches the wire.
const (
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeToolFailed     = -32603
	CodeDenied         = -32001

	MessageInvalidRequest = "invalid request"
	MessageMethodNotFound = "method not found"
	MessageInvalidParams  = "invalid params"
	MessageToolFailed     = "tool failed"
	MessageDenied         = "refused"
)

// ErrApprovalPending says a signed approval is still outstanding. Nothing is
// approved by a timer, an agent or the server.
var ErrApprovalPending = errors.New("dock: approval is pending")

// ToolAction is what the gateway asks policy about.
type ToolAction struct {
	Kind      string
	Agent     string
	Tool      string
	Arguments json.RawMessage
}

// ToolDecision is the policy answer. Reason stays on this side of the node and
// is never written to a log, an error string or the wire.
type ToolDecision struct {
	Allow   bool
	Pending bool
	Reason  string
}

// MCPTool is one tool as it is offered to an agent.
type MCPTool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
}

// ToolPolicy is the policy seam. The node wires an adapter over PolicyProxy
// here; the gateway itself never starts a process or opens a socket.
type ToolPolicy interface {
	Decide(ctx context.Context, agentID string, act ToolAction) ToolDecision
	Granted(agentID string) []string
}

// ToolSource lists the tools an agent could be offered before grants are
// applied.
type ToolSource interface {
	Tools(agentID string) []MCPTool
}

// ToolRunner is the seam that actually runs a tool. It is injected; this
// package never starts a real agent process.
type ToolRunner interface {
	RunTool(ctx context.Context, agentID, tool string, arguments json.RawMessage) (json.RawMessage, error)
}

// MCPCall is one json-rpc 2.0 request as it arrived on the wire.
type MCPCall struct {
	Raw json.RawMessage
}

// Bytes returns the request bytes.
func (c MCPCall) Bytes() []byte { return append([]byte(nil), c.Raw...) }

// MCPResult is one json-rpc 2.0 answer, ready to write back.
type MCPResult struct {
	Raw json.RawMessage
}

// Bytes returns the answer bytes, empty when there is no answer.
func (r MCPResult) Bytes() []byte { return append([]byte(nil), r.Raw...) }

// GatewayConfig wires the gateway. Every seam is required: default deny.
type GatewayConfig struct {
	Policy ToolPolicy
	Source ToolSource
	Runner ToolRunner
}

// Gateway is the MCP route of the agent dock.
type Gateway struct {
	policy ToolPolicy
	source ToolSource
	runner ToolRunner
}

// NewGateway builds the route. It refuses to build with a missing seam.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	if cfg.Policy == nil {
		return nil, errors.New("dock: the mcp gateway needs a policy")
	}
	if cfg.Source == nil {
		return nil, errors.New("dock: the mcp gateway needs a tool source")
	}
	if cfg.Runner == nil {
		return nil, errors.New("dock: the mcp gateway needs a tool runner")
	}
	return &Gateway{policy: cfg.Policy, source: cfg.Source, runner: cfg.Runner}, nil
}

type mcpErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpAnswer struct {
	JSONRPC string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *mcpErrorBody   `json:"error,omitempty"`
	ID      json.RawMessage `json:"id"`
}

type callEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	ID      json.RawMessage `json:"id"`
}

type parsedCall struct {
	Name      string
	Arguments json.RawMessage
}

func validID(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	switch raw[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return json.Valid(raw)
	}
	return false
}

func parseEnvelope(raw []byte, want string) (callEnvelope, *mcpErrorBody) {
	var env callEnvelope
	if len(raw) == 0 || !json.Valid(raw) {
		return env, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}
	}
	if env.JSONRPC != "2.0" {
		return env, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}
	}
	if env.Method != want {
		return env, &mcpErrorBody{Code: CodeMethodNotFound, Message: MessageMethodNotFound}
	}
	if !validID(env.ID) {
		return env, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}
	}
	return env, nil
}

func parseCallParams(raw json.RawMessage) (parsedCall, *mcpErrorBody) {
	var out parsedCall
	if len(raw) == 0 {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	nameRaw, ok := fields["name"]
	if !ok {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	var name string
	if err := json.Unmarshal(nameRaw, &name); err != nil || name == "" {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	argsRaw, ok := fields["arguments"]
	if !ok {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	if len(argsRaw) == 0 || argsRaw[0] != '{' || !json.Valid(argsRaw) {
		return out, &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	out.Name = name
	out.Arguments = append(json.RawMessage(nil), argsRaw...)
	return out, nil
}

func parseListParams(raw json.RawMessage) *mcpErrorBody {
	if len(raw) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return &mcpErrorBody{Code: CodeInvalidParams, Message: MessageInvalidParams}
	}
	return nil
}

func (g *Gateway) answer(id json.RawMessage, result json.RawMessage, e *mcpErrorBody) MCPResult {
	if id == nil {
		id = json.RawMessage("null")
	}
	body := mcpAnswer{JSONRPC: "2.0", Result: result, Error: e, ID: id}
	out, err := json.Marshal(body)
	if err != nil {
		return MCPResult{}
	}
	return MCPResult{Raw: out}
}

// HandleToolCall answers one strict json-rpc 2.0 tools/call request. It asks
// policy first and forwards to the runner only on Allow.
func (g *Gateway) HandleToolCall(ctx context.Context, agentID string, req MCPCall) (MCPResult, error) {
	env, bad := parseEnvelope(req.Raw, "tools/call")
	if bad != nil {
		return g.answer(env.ID, nil, bad), nil
	}
	if agentID == "" {
		return g.answer(env.ID, nil, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}), nil
	}
	call, bad := parseCallParams(env.Params)
	if bad != nil {
		return g.answer(env.ID, nil, bad), nil
	}
	decision := g.policy.Decide(ctx, agentID, ToolAction{
		Kind:      ActionTool,
		Agent:     agentID,
		Tool:      call.Name,
		Arguments: call.Arguments,
	})
	if decision.Pending {
		return MCPResult{}, ErrApprovalPending
	}
	if !decision.Allow {
		return g.answer(env.ID, nil, &mcpErrorBody{Code: CodeDenied, Message: MessageDenied}), nil
	}
	out, err := g.runner.RunTool(ctx, agentID, call.Name, call.Arguments)
	if err != nil || len(out) == 0 || !json.Valid(out) {
		return g.answer(env.ID, nil, &mcpErrorBody{Code: CodeToolFailed, Message: MessageToolFailed}), nil
	}
	return g.answer(env.ID, append(json.RawMessage(nil), out...), nil), nil
}

// HandleToolList answers one strict json-rpc 2.0 tools/list request with the
// granted tools only.
func (g *Gateway) HandleToolList(ctx context.Context, agentID string, req MCPCall) (MCPResult, error) {
	env, bad := parseEnvelope(req.Raw, "tools/list")
	if bad != nil {
		return g.answer(env.ID, nil, bad), nil
	}
	if agentID == "" {
		return g.answer(env.ID, nil, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest}), nil
	}
	if bad := parseListParams(env.Params); bad != nil {
		return g.answer(env.ID, nil, bad), nil
	}
	granted := map[string]bool{}
	for _, name := range g.policy.Granted(agentID) {
		granted[name] = true
	}
	type toolWire struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		InputSchema json.RawMessage `json:"inputSchema"`
	}
	tools := []toolWire{}
	for _, t := range g.source.Tools(agentID) {
		if !granted[t.Name] {
			continue
		}
		schema := t.InputSchema
		if len(schema) == 0 || schema[0] != '{' || !json.Valid(schema) {
			schema = json.RawMessage(`{}`)
		}
		tools = append(tools, toolWire{Name: t.Name, Description: t.Description, InputSchema: schema})
	}
	result, err := json.Marshal(map[string]any{"tools": tools})
	if err != nil {
		return MCPResult{}, fmt.Errorf("dock: the tool list could not be encoded")
	}
	return g.answer(env.ID, result, nil), nil
}

// ErrMCPNotLoopback is returned when the MCP gateway listener is asked to bind
// to a non-loopback address.
var ErrMCPNotLoopback = errors.New("dock: the MCP gateway binds to loopback only")

// MCPHandlerConfig wires the authenticated loopback HTTP handler for the MCP
// gateway.
type MCPHandlerConfig struct {
	Gateway *Gateway
	Tokens  *TokenStore
	MaxBody int64
	Log     func(line string)
}

// NewMCPHandler builds an HTTP handler for the MCP gateway that authenticates
// every caller with its per-agent bearer token from TokenStore (constant-time
// digest match) and derives agentID solely from that verified token.
func NewMCPHandler(cfg MCPHandlerConfig) (http.Handler, error) {
	if cfg.Gateway == nil {
		return nil, errors.New("dock: the MCP HTTP handler needs a gateway")
	}
	if cfg.Tokens == nil {
		return nil, errors.New("dock: the MCP HTTP handler needs a token store")
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = MaxBodyBytes
	}
	return &mcpHTTPHandler{
		gw:      cfg.Gateway,
		tokens:  cfg.Tokens,
		maxBody: maxBody,
		log:     cfg.Log,
	}, nil
}

type mcpHTTPHandler struct {
	gw      *Gateway
	tokens  *TokenStore
	maxBody int64
	log     func(string)
}

func (h *mcpHTTPHandler) note(line string) {
	if h.log != nil {
		h.log("dock: mcp gateway " + line)
	}
}

func (h *mcpHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.note("refused: method not allowed")
		writeJSON(w, http.StatusMethodNotAllowed, errMethodBody)
		return
	}
	presented, ok := bearerToken(r)
	if !ok {
		h.note("refused: no bearer token")
		writeJSON(w, http.StatusUnauthorized, Refusal)
		return
	}
	agent, ok := h.tokens.agent(presented)
	if !ok {
		h.note("refused: unknown bearer token")
		writeJSON(w, http.StatusUnauthorized, Refusal)
		return
	}
	if r.ContentLength > h.maxBody {
		h.note("refused: body too large")
		writeJSON(w, http.StatusRequestEntityTooLarge, errTooLargeBody)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBody+1))
	if err != nil {
		h.note("refused: body read error")
		writeJSON(w, http.StatusBadRequest, errBadJSONBody)
		return
	}
	if int64(len(body)) > h.maxBody {
		h.note("refused: body too large")
		writeJSON(w, http.StatusRequestEntityTooLarge, errTooLargeBody)
		return
	}

	var peek struct {
		Method string          `json:"method"`
		ID     json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(body, &peek); err != nil {
		res := h.gw.answer(nil, nil, &mcpErrorBody{Code: CodeInvalidRequest, Message: MessageInvalidRequest})
		writeJSON(w, http.StatusOK, string(res.Raw))
		return
	}

	var (
		res  MCPResult
		herr error
	)
	switch peek.Method {
	case "tools/call":
		res, herr = h.gw.HandleToolCall(r.Context(), agent, MCPCall{Raw: body})
	case "tools/list":
		res, herr = h.gw.HandleToolList(r.Context(), agent, MCPCall{Raw: body})
	default:
		res = h.gw.answer(peek.ID, nil, &mcpErrorBody{Code: CodeMethodNotFound, Message: MessageMethodNotFound})
	}
	if errors.Is(herr, ErrApprovalPending) {
		h.note("pending: approval required")
		writeJSON(w, http.StatusAccepted, `{"error":"approval_pending"}`)
		return
	}
	if herr != nil {
		h.note("refused: gateway error")
		writeJSON(w, http.StatusInternalServerError, errRouterBody)
		return
	}
	writeJSON(w, http.StatusOK, string(res.Raw))
}

// CheckMCPLoopback reports whether addr binds to a loopback address only.
func CheckMCPLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrMCPNotLoopback
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return ErrMCPNotLoopback
	}
	return nil
}

// ListenMCP binds a TCP listener for the MCP gateway on a loopback address
// only. Non-loopback bind addresses are refused with ErrMCPNotLoopback.
func ListenMCP(addr string) (net.Listener, error) {
	if err := CheckMCPLoopback(addr); err != nil {
		return nil, err
	}
	return net.Listen("tcp", addr)
}
