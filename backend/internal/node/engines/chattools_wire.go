package engines

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// This file carries tool calls between the chat engine and the model
// (chat bot tools, slice S1). It only builds requests and reads replies.
// Nothing here runs a tool: the turn loop decides that later, after the
// node's policy check.

// Limits for one model reply.
const (
	// MaxToolArgumentBytes is the firm cap on one tool call's arguments.
	// It leaves room for the largest 0.1 tool input (a 256 KiB write_file
	// body) plus JSON escaping.
	MaxToolArgumentBytes = 1 << 20
	// MaxToolCallsPerReply is the firm cap on tool calls kept from one
	// model reply. The turn loop applies the smaller per-round limit.
	MaxToolCallsPerReply = 16
)

// Problem codes on a parsed tool call. They are fixed codes and never
// contain argument values.
const (
	ToolCallInvalidArguments  = "invalid_arguments"
	ToolCallUnknownTool       = "unknown_tool"
	ToolCallDuplicateID       = "duplicate_id"
	ToolCallArgumentsTooLarge = "arguments_too_large"
	ToolCallIncomplete        = "incomplete"
	ToolCallTooManyCalls      = "too_many_calls_in_round"
)

// ToolsUnsupportedNotice is the fixed one-line notice for a model or
// provider that cannot take tools. The UI may show it later.
const ToolsUnsupportedNotice = "This model server does not support tool calling"

// ToolDef is one tool offered to the model (OpenAI "tools" entry).
type ToolDef struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

// ToolFunction describes a function tool.
type ToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// NewToolDef builds a function tool definition.
func NewToolDef(name, description string, parameters json.RawMessage) ToolDef {
	return ToolDef{Type: "function", Function: ToolFunction{Name: name, Description: description, Parameters: parameters}}
}

// ChatToolCall is one tool call as sent back to the model inside an
// assistant message.
type ChatToolCall struct {
	ID       string               `json:"id"`
	Type     string               `json:"type"`
	Function ChatToolCallFunction `json:"function"`
}

// ChatToolCallFunction is the name and raw JSON arguments of a call.
type ChatToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ChatToolMessage is one chat message. With no tool fields set it encodes
// exactly like the plain {role, content} message used today.
type ChatToolMessage struct {
	Role       string         `json:"role"`
	Content    string         `json:"content"`
	Name       string         `json:"name,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
	ToolCalls  []ChatToolCall `json:"tool_calls,omitempty"`
}

// ChatToolRequest is a chat completion request that may carry tools.
// Field order matches the request built by the chat worker today, so with
// no tools and no tool fields the bytes are identical.
type ChatToolRequest struct {
	Model      string            `json:"model"`
	Messages   []ChatToolMessage `json:"messages"`
	Stream     bool              `json:"stream"`
	IDSlot     *int              `json:"id_slot,omitempty"`
	Tools      []ToolDef         `json:"tools,omitempty"`
	ToolChoice string            `json:"tool_choice,omitempty"`
}

// EncodeChatToolRequest encodes req. When req.Tools is empty, tools and
// tool_choice are left out entirely.
func EncodeChatToolRequest(req ChatToolRequest) ([]byte, error) {
	if len(req.Tools) == 0 {
		req.Tools = nil
		req.ToolChoice = ""
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, errors.New("engines: failed to encode chat request")
	}
	return b, nil
}

// AssistantToolCallMessage builds the assistant message that repeats the
// model's tool calls back to it before the tool results.
func AssistantToolCallMessage(text string, calls []ParsedToolCall) ChatToolMessage {
	m := ChatToolMessage{Role: "assistant", Content: text}
	for _, c := range calls {
		m.ToolCalls = append(m.ToolCalls, ChatToolCall{
			ID: c.ID, Type: "function",
			Function: ChatToolCallFunction{Name: c.Name, Arguments: c.Arguments},
		})
	}
	return m
}

// ToolResultMessage builds a role "tool" message carrying one result (or a
// fixed error string) for the call with the given id.
func ToolResultMessage(callID, name, content string) ChatToolMessage {
	return ChatToolMessage{Role: "tool", Content: content, Name: name, ToolCallID: callID}
}

// ToolCallErrorContent returns the fixed role "tool" error text for a
// problem code, for the turn loop to feed back to the model.
func ToolCallErrorContent(problem string) string {
	switch problem {
	case "":
		return ""
	case ToolCallInvalidArguments, ToolCallUnknownTool, ToolCallDuplicateID,
		ToolCallArgumentsTooLarge, ToolCallIncomplete, ToolCallTooManyCalls:
		return "ERROR: " + problem
	}
	return "ERROR: invalid_arguments"
}

// ParsedToolCall is one tool call read from a model reply. Problem is
// empty when the call is well formed and names a known tool; otherwise it
// is one of the ToolCall* codes and the call must not be run.
type ParsedToolCall struct {
	Index         int    `json:"index"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	Arguments     string `json:"arguments"`
	IDSynthesized bool   `json:"id_synthesized,omitempty"`
	Problem       string `json:"problem,omitempty"`
}

// ChatToolReply is everything read from one model reply.
type ChatToolReply struct {
	Text         string           `json:"text"`
	ToolCalls    []ParsedToolCall `json:"tool_calls,omitempty"`
	FinishReason string           `json:"finish_reason,omitempty"`
	// Incomplete is true when a stream ended before [DONE] or a finish
	// reason, for example a connection cut off mid-call.
	Incomplete bool `json:"incomplete,omitempty"`
	// DroppedCalls counts calls beyond MaxToolCallsPerReply.
	DroppedCalls int `json:"dropped_calls,omitempty"`
}

// ToolParseOptions tunes how a reply is read.
type ToolParseOptions struct {
	// Round is the tool round number (0 for the first model call). It is
	// only used to synthesize missing ids: call_<round>_<index>.
	Round int
	// KnownTools lists the tool names offered to the model. When nil, tool
	// names are not checked. When non-nil, any other name is unknown_tool.
	KnownTools []string
}

// ---- reading replies ----

type wireToolCall struct {
	Index    *int   `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

type wireChoice struct {
	Delta struct {
		Content   *string        `json:"content"`
		ToolCalls []wireToolCall `json:"tool_calls"`
	} `json:"delta"`
	Message struct {
		Content   *string        `json:"content"`
		ToolCalls []wireToolCall `json:"tool_calls"`
	} `json:"message"`
	Text         string  `json:"text"`
	FinishReason *string `json:"finish_reason"`
}

type wireChunk struct {
	Choices []wireChoice `json:"choices"`
}

type callAcc struct {
	id, name string
	args     strings.Builder
	tooBig   bool
	sawAny   bool
}

type replyAcc struct {
	text         strings.Builder
	calls        map[int]*callAcc
	order        []int
	dropped      int
	finishReason string
	sawDone      bool
	nextAuto     int
}

func (a *replyAcc) call(idx int) *callAcc {
	if a.calls == nil {
		a.calls = map[int]*callAcc{}
	}
	if c, ok := a.calls[idx]; ok {
		return c
	}
	if len(a.calls) >= MaxToolCallsPerReply {
		a.dropped++
		return nil
	}
	c := &callAcc{}
	a.calls[idx] = c
	a.order = append(a.order, idx)
	return c
}

func (c *callAcc) addArgs(s string) {
	if c.tooBig || s == "" {
		return
	}
	if c.args.Len()+len(s) > MaxToolArgumentBytes {
		c.tooBig = true
		return
	}
	c.args.WriteString(s)
}

// argString turns the arguments field into text. Servers send a JSON
// string; a few send the object itself, which is kept as its JSON text.
func argString(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
	}
	return string(raw)
}

// addDelta joins streamed pieces by index.
func (a *replyAcc) addDelta(tcs []wireToolCall) {
	for pos, tc := range tcs {
		idx := pos
		if tc.Index != nil {
			idx = *tc.Index
		}
		if idx < 0 {
			idx = pos
		}
		c := a.call(idx)
		if c == nil {
			continue
		}
		c.sawAny = true
		if tc.ID != "" && c.id == "" {
			c.id = tc.ID
		}
		if tc.Function.Name != "" && c.name == "" {
			c.name = tc.Function.Name
		}
		c.addArgs(argString(tc.Function.Arguments))
	}
}

// addWhole records complete calls from a non-streamed message.
func (a *replyAcc) addWhole(tcs []wireToolCall) {
	for pos, tc := range tcs {
		idx := pos
		if tc.Index != nil {
			idx = *tc.Index
		}
		c := a.call(idx)
		if c == nil {
			continue
		}
		c.sawAny = true
		if tc.ID != "" {
			c.id = tc.ID
		}
		if tc.Function.Name != "" {
			c.name = tc.Function.Name
		}
		c.addArgs(argString(tc.Function.Arguments))
	}
}

func validArgsObject(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return true // no arguments means {}
	}
	if t[0] != '{' || !json.Valid([]byte(t)) {
		return false
	}
	return true
}

func (a *replyAcc) finish(opt ToolParseOptions, streamed bool) ChatToolReply {
	out := ChatToolReply{Text: a.text.String(), FinishReason: a.finishReason, DroppedCalls: a.dropped}
	if streamed && !a.sawDone && a.finishReason == "" {
		out.Incomplete = true
	}
	idxs := append([]int(nil), a.order...)
	// insertion sort keeps replies deterministic and small.
	for i := 1; i < len(idxs); i++ {
		for j := i; j > 0 && idxs[j] < idxs[j-1]; j-- {
			idxs[j], idxs[j-1] = idxs[j-1], idxs[j]
		}
	}
	var known map[string]bool
	if opt.KnownTools != nil {
		known = map[string]bool{}
		for _, k := range opt.KnownTools {
			known[k] = true
		}
	}
	for _, idx := range idxs {
		c := a.calls[idx]
		p := ParsedToolCall{Index: idx, ID: strings.TrimSpace(c.id), Name: strings.TrimSpace(c.name)}
		if !c.tooBig {
			p.Arguments = c.args.String()
		}
		if p.ID == "" {
			p.ID = fmt.Sprintf("call_%d_%d", opt.Round, idx)
			p.IDSynthesized = true
		}
		switch {
		case c.tooBig:
			p.Problem = ToolCallArgumentsTooLarge
		case out.Incomplete || a.finishReason == "length":
			p.Problem = ToolCallIncomplete
		case !validArgsObject(p.Arguments):
			p.Problem = ToolCallInvalidArguments
		case p.Name == "" || (known != nil && !known[p.Name]):
			p.Problem = ToolCallUnknownTool
		}
		out.ToolCalls = append(out.ToolCalls, p)
	}
	// Calls that share an id cannot be matched to their results, so none
	// of them may be run. This also covers a synthesized id that happens
	// to equal an id the server gave another call.
	count := map[string]int{}
	for _, c := range out.ToolCalls {
		count[c.ID]++
	}
	for i := range out.ToolCalls {
		if count[out.ToolCalls[i].ID] > 1 && out.ToolCalls[i].Problem == "" {
			out.ToolCalls[i].Problem = ToolCallDuplicateID
		}
	}
	return out
}

// ReadChatToolStream reads one model reply, streaming or not, and returns
// its text, assembled tool calls and finish reason. Text is passed to
// onToken as it arrives, exactly as ReadChatStream does. Tool calls are
// only taken from the structured tool_calls fields; text that looks like a
// tool call stays text and is never turned into a call.
func ReadChatToolStream(ctx context.Context, resp *http.Response, onToken func(string) error, opt ToolParseOptions) (ChatToolReply, error) {
	if resp == nil || resp.Body == nil {
		return ChatToolReply{}, errors.New("engines: empty response")
	}
	if onToken == nil {
		onToken = func(string) error { return nil }
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	acc := &replyAcc{}
	if strings.Contains(ct, "text/event-stream") {
		err := readToolSSE(ctx, resp.Body, acc, onToken)
		reply := acc.finish(opt, true)
		return reply, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return ChatToolReply{}, err
	}
	reply, err := parseWholeReply(raw, acc, opt)
	if err != nil {
		return ChatToolReply{}, err
	}
	if reply.Text != "" {
		if err := onToken(reply.Text); err != nil {
			return reply, err
		}
	}
	return reply, nil
}

// ParseChatToolReply reads a complete non-streamed JSON reply body.
func ParseChatToolReply(raw []byte, opt ToolParseOptions) (ChatToolReply, error) {
	return parseWholeReply(raw, &replyAcc{}, opt)
}

func parseWholeReply(raw []byte, acc *replyAcc, opt ToolParseOptions) (ChatToolReply, error) {
	var parsed wireChunk
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		return ChatToolReply{}, errors.New("engines: invalid completion response")
	}
	ch := parsed.Choices[0]
	switch {
	case ch.Message.Content != nil && *ch.Message.Content != "":
		acc.text.WriteString(*ch.Message.Content)
	case ch.Text != "":
		acc.text.WriteString(ch.Text)
	}
	acc.addWhole(ch.Message.ToolCalls)
	if len(ch.Message.ToolCalls) == 0 {
		acc.addWhole(ch.Delta.ToolCalls)
	}
	if ch.FinishReason != nil {
		acc.finishReason = *ch.FinishReason
	}
	return acc.finish(opt, false), nil
}

func readToolSSE(ctx context.Context, body io.Reader, acc *replyAcc, onToken func(string) error) error {
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64<<10), MaxToolArgumentBytes+(1<<20))
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			acc.sawDone = true
			return nil
		}
		var chunk wireChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			return errors.New("engines: invalid SSE completion chunk")
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		ch := chunk.Choices[0]
		tok := ""
		if ch.Delta.Content != nil {
			tok = *ch.Delta.Content
		}
		if tok == "" && ch.Message.Content != nil {
			tok = *ch.Message.Content
		}
		if tok == "" {
			tok = ch.Text
		}
		if tok != "" {
			acc.text.WriteString(tok)
			if err := onToken(tok); err != nil {
				return err
			}
		}
		acc.addDelta(ch.Delta.ToolCalls)
		if len(ch.Delta.ToolCalls) == 0 && len(acc.calls) == 0 {
			acc.addWhole(ch.Message.ToolCalls)
		}
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			acc.finishReason = *ch.FinishReason
		}
	}
	return sc.Err()
}

// ---- fallback when tools are not supported ----

var toolSupportMu sync.Mutex

// toolUnsupported remembers endpoint+model pairs that rejected tools, so a
// later message is sent once, without tools, instead of failing again.
var toolUnsupported = map[string]bool{}

func toolSupportKey(base, model string) string {
	return strings.TrimRight(strings.TrimSpace(base), "/") + "\x00" + strings.TrimSpace(model)
}

// ToolsKnownUnsupported reports whether this endpoint and model already
// rejected tools in this process.
func ToolsKnownUnsupported(base, model string) bool {
	toolSupportMu.Lock()
	defer toolSupportMu.Unlock()
	return toolUnsupported[toolSupportKey(base, model)]
}

func markToolsUnsupported(base, model string) {
	toolSupportMu.Lock()
	toolUnsupported[toolSupportKey(base, model)] = true
	toolSupportMu.Unlock()
}

// ChatToolOpen is the outcome of opening a chat reply that may carry tools.
type ChatToolOpen struct {
	Resp *http.Response
	// ToolsUnsupported is true when the request was sent without tools
	// because the model or provider does not support them. The UI can show
	// ToolsUnsupportedNotice later.
	ToolsUnsupported bool
	Notice           string
	// SentTools is true when the request that produced Resp carried tools.
	SentTools bool
}

func bodyHasTools(body []byte) (bool, string) {
	var obj struct {
		Model string            `json:"model"`
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return false, ""
	}
	return len(obj.Tools) > 0, obj.Model
}

// StripChatTools returns body without tools, tool_choice and tool-call
// fields, for a plain chat retry. Messages keep role and content.
func StripChatTools(body []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, errors.New("engines: chat body is not JSON")
	}
	delete(obj, "tools")
	delete(obj, "tool_choice")
	delete(obj, "parallel_tool_calls")
	if raw, ok := obj["messages"]; ok {
		var msgs []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &msgs); err == nil {
			kept := make([]map[string]json.RawMessage, 0, len(msgs))
			for _, m := range msgs {
				var role string
				_ = json.Unmarshal(m["role"], &role)
				if role == "tool" {
					continue // a tool result means nothing without tools
				}
				delete(m, "tool_calls")
				delete(m, "tool_call_id")
				kept = append(kept, m)
			}
			if b, err := json.Marshal(kept); err == nil {
				obj["messages"] = b
			}
		}
	}
	return json.Marshal(obj)
}

// toolsRejected reports whether an error status and body say the model or
// provider does not support tools. Only these rejections trigger the
// text-only fallback.
func toolsRejected(status int, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusNotFound && status != http.StatusUnprocessableEntity && status != http.StatusNotImplemented {
		return false
	}
	s := strings.ToLower(string(body))
	if !strings.Contains(s, "tool") && !strings.Contains(s, "function") {
		return false
	}
	for _, hint := range []string{"support", "not supported", "unsupported", "unavailable", "no endpoints", "does not", "doesn't", "cannot", "unknown", "unrecognized", "not allowed", "invalid"} {
		if strings.Contains(s, hint) {
			return true
		}
	}
	return false
}

func postChat(ctx context.Context, base, prefix, apiKey string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURLPrefix(base, prefix, "/chat/completions"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream, application/json")
	if k := strings.TrimSpace(apiKey); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	if IsOpenRouterEndpoint(base) {
		applyOpenRouterHeaders(req.Header.Set)
	}
	return loopbackClient(ChatTimeout).Do(req)
}

// OpenChatToolStream sends a chat request that may carry tools and returns
// the open reply. When the body has no tools it behaves like
// OpenChatStreamPrefixWithKey and sends body unchanged.
//
// If the model or provider rejects the tools (HTTP 400, 404, 422 or 501
// with an error that names tools), the same request is sent once more
// without tools, and ToolsUnsupported is set. A rejection happens before
// any reply is generated, so nothing is answered twice. The endpoint and
// model are remembered, so later requests go out once, without tools.
// Any other error is returned as today, with no retry.
func OpenChatToolStream(ctx context.Context, base, prefix, apiKey string, body []byte) (ChatToolOpen, error) {
	if err := ValidateLoopbackEndpoint(base); err != nil {
		return ChatToolOpen{}, err
	}
	hasTools, model := bodyHasTools(body)
	if IsOpenRouterEndpoint(base) {
		var err error
		body, err = ApplyOpenRouterProvider(body, openRouterRoutingFrom(ctx))
		if err != nil {
			return ChatToolOpen{}, err
		}
	}
	if !hasTools {
		resp, err := postChat(ctx, base, prefix, apiKey, body)
		if err != nil {
			return ChatToolOpen{}, err
		}
		if resp.StatusCode != http.StatusOK {
			st := resp.Status
			_ = resp.Body.Close()
			return ChatToolOpen{}, errors.New("engines: completion returned status " + st)
		}
		return ChatToolOpen{Resp: resp}, nil
	}
	if ToolsKnownUnsupported(base, model) {
		plain, err := StripChatTools(body)
		if err != nil {
			return ChatToolOpen{}, err
		}
		resp, err := postChat(ctx, base, prefix, apiKey, plain)
		if err != nil {
			return ChatToolOpen{}, err
		}
		if resp.StatusCode != http.StatusOK {
			st := resp.Status
			_ = resp.Body.Close()
			return ChatToolOpen{}, errors.New("engines: completion returned status " + st)
		}
		return ChatToolOpen{Resp: resp, ToolsUnsupported: true, Notice: ToolsUnsupportedNotice}, nil
	}
	resp, err := postChat(ctx, base, prefix, apiKey, body)
	if err != nil {
		return ChatToolOpen{}, err
	}
	if resp.StatusCode == http.StatusOK {
		return ChatToolOpen{Resp: resp, SentTools: true}, nil
	}
	st := resp.Status
	code := resp.StatusCode
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if !toolsRejected(code, errBody) {
		return ChatToolOpen{}, errors.New("engines: completion returned status " + st)
	}
	markToolsUnsupported(base, model)
	plain, err := StripChatTools(body)
	if err != nil {
		return ChatToolOpen{}, err
	}
	resp2, err := postChat(ctx, base, prefix, apiKey, plain)
	if err != nil {
		return ChatToolOpen{}, err
	}
	if resp2.StatusCode != http.StatusOK {
		st2 := resp2.Status
		_ = resp2.Body.Close()
		return ChatToolOpen{}, errors.New("engines: completion returned status " + st2)
	}
	return ChatToolOpen{Resp: resp2, ToolsUnsupported: true, Notice: ToolsUnsupportedNotice}, nil
}
