package engines

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

var knownTestTools = []string{"read_file", "list_dir", "search_files", "write_file"}

func sseResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func jsonResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func readSSE(t *testing.T, body string, round int) (ChatToolReply, string) {
	t.Helper()
	var streamed strings.Builder
	reply, err := ReadChatToolStream(context.Background(), sseResponse(body), func(s string) error {
		streamed.WriteString(s)
		return nil
	}, ToolParseOptions{Round: round, KnownTools: knownTestTools})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if streamed.String() != reply.Text {
		t.Fatalf("streamed text %q != reply text %q", streamed.String(), reply.Text)
	}
	return reply, streamed.String()
}

func TestToolStreamJoinsPiecesByIndex(t *testing.T) {
	body := "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":null}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"abc1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"path\\\"\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\": \\\"notes.txt\\\"}\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"
	reply, _ := readSSE(t, body, 0)
	if reply.FinishReason != "tool_calls" || reply.Incomplete {
		t.Fatalf("finish=%q incomplete=%v", reply.FinishReason, reply.Incomplete)
	}
	if len(reply.ToolCalls) != 1 {
		t.Fatalf("calls=%d", len(reply.ToolCalls))
	}
	c := reply.ToolCalls[0]
	if c.ID != "abc1" || c.Name != "read_file" || c.Arguments != `{"path": "notes.txt"}` || c.Problem != "" {
		t.Fatalf("call=%+v", c)
	}
}

func TestToolStreamSeveralCallsInterleaved(t *testing.T) {
	body := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"list_dir\",\"arguments\":\"{\\\"path\\\"\"}},{\"index\":1,\"id\":\"b\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"function\":{\"arguments\":\"\\\"path\\\":\\\"x\\\"}\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\": \\\".\\\"}\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"
	reply, _ := readSSE(t, body, 0)
	if len(reply.ToolCalls) != 2 {
		t.Fatalf("calls=%+v", reply.ToolCalls)
	}
	if c := reply.ToolCalls[0]; c.ID != "a" || c.Name != "list_dir" || c.Arguments != `{"path": "."}` || c.Problem != "" {
		t.Fatalf("call0=%+v", c)
	}
	if c := reply.ToolCalls[1]; c.ID != "b" || c.Name != "read_file" || c.Arguments != `{"path":"x"}` || c.Problem != "" {
		t.Fatalf("call1=%+v", c)
	}
}

func TestToolNonStreamingParity(t *testing.T) {
	body := `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[` +
		`{"id":"n1","type":"function","function":{"name":"list_dir","arguments":"{\"path\":\".\"}"}},` +
		`{"id":"n2","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}]},` +
		`"finish_reason":"tool_calls"}]}`
	reply, err := ReadChatToolStream(context.Background(), jsonResponse(body), nil, ToolParseOptions{KnownTools: knownTestTools})
	if err != nil {
		t.Fatal(err)
	}
	if reply.FinishReason != "tool_calls" || len(reply.ToolCalls) != 2 {
		t.Fatalf("reply=%+v", reply)
	}
	if reply.ToolCalls[1].ID != "n2" || reply.ToolCalls[1].Arguments != `{"path":"a.txt"}` || reply.ToolCalls[1].Problem != "" {
		t.Fatalf("call=%+v", reply.ToolCalls[1])
	}
	// arguments sent as an object rather than a string
	body2 := `{"choices":[{"message":{"content":null,"tool_calls":[{"id":"o1","function":{"name":"read_file","arguments":{"path":"b.txt"}}}]},"finish_reason":"tool_calls"}]}`
	r2, err := ParseChatToolReply([]byte(body2), ToolParseOptions{KnownTools: knownTestTools})
	if err != nil || len(r2.ToolCalls) != 1 || r2.ToolCalls[0].Problem != "" || r2.ToolCalls[0].Arguments != `{"path":"b.txt"}` {
		t.Fatalf("object args: %+v %v", r2, err)
	}
}

func TestToolBadCallsAreMarkedNotFatal(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"broken json", `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"read_file","arguments":"{\"path\": "}}]},"finish_reason":"tool_calls"}]}`, []string{ToolCallInvalidArguments}},
		{"array args", `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"read_file","arguments":"[1]"}}]},"finish_reason":"tool_calls"}]}`, []string{ToolCallInvalidArguments}},
		{"unknown tool", `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"delete_all","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`, []string{ToolCallUnknownTool}},
		{"missing name", `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`, []string{ToolCallUnknownTool}},
		{"duplicate ids", `{"choices":[{"message":{"tool_calls":[{"id":"d","function":{"name":"read_file","arguments":"{}"}},{"id":"d","function":{"name":"list_dir","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`, []string{ToolCallDuplicateID, ToolCallDuplicateID}},
		{"cut by length", `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"write_file","arguments":"{\"path\":\"a\""}}]},"finish_reason":"length"}]}`, []string{ToolCallIncomplete}},
	}
	for _, tc := range cases {
		r, err := ParseChatToolReply([]byte(tc.body), ToolParseOptions{KnownTools: knownTestTools})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(r.ToolCalls) != len(tc.want) {
			t.Errorf("%s: calls=%+v", tc.name, r.ToolCalls)
			continue
		}
		for i, w := range tc.want {
			if r.ToolCalls[i].Problem != w {
				t.Errorf("%s: call %d problem=%q want %q", tc.name, i, r.ToolCalls[i].Problem, w)
			}
		}
	}
}

func TestToolMissingIDGetsDeterministicFallback(t *testing.T) {
	body := `{"choices":[{"message":{"tool_calls":[{"function":{"name":"read_file","arguments":"{}"}},{"function":{"name":"list_dir","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`
	r, err := ParseChatToolReply([]byte(body), ToolParseOptions{Round: 2, KnownTools: knownTestTools})
	if err != nil {
		t.Fatal(err)
	}
	if r.ToolCalls[0].ID != "call_2_0" || r.ToolCalls[1].ID != "call_2_1" || !r.ToolCalls[0].IDSynthesized {
		t.Fatalf("ids=%+v", r.ToolCalls)
	}
	if r.ToolCalls[0].Problem != "" || r.ToolCalls[1].Problem != "" {
		t.Fatalf("problems=%+v", r.ToolCalls)
	}
	// synthesized id collides with a server id
	body = `{"choices":[{"message":{"tool_calls":[{"function":{"name":"read_file","arguments":"{}"}},{"id":"call_0_0","function":{"name":"list_dir","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`
	r, _ = ParseChatToolReply([]byte(body), ToolParseOptions{KnownTools: knownTestTools})
	if r.ToolCalls[0].Problem != ToolCallDuplicateID || r.ToolCalls[1].Problem != ToolCallDuplicateID {
		t.Fatalf("collision=%+v", r.ToolCalls)
	}
}

func TestToolStreamCutOffMidCall(t *testing.T) {
	body := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\"\"}}]}}]}\n\n"
	reply, _ := readSSE(t, body, 0)
	if !reply.Incomplete || len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Problem != ToolCallIncomplete {
		t.Fatalf("reply=%+v", reply)
	}
	// cut off after complete JSON arguments but before the end is still incomplete
	body = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}\n\n"
	reply, _ = readSSE(t, body, 0)
	if !reply.Incomplete || reply.ToolCalls[0].Problem != ToolCallIncomplete {
		t.Fatalf("reply=%+v", reply)
	}
}

func TestToolOversizedArguments(t *testing.T) {
	big := strings.Repeat("a", MaxToolArgumentBytes+10)
	piece, _ := json.Marshal(`{"path":"` + big)
	chunk, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "z", "function": map[string]any{"name": "write_file", "arguments": json.RawMessage(piece)}}}}}}})
	body := "data: " + string(chunk) + "\n\n" + `data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
	reply, _ := readSSE(t, body, 0)
	if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Problem != ToolCallArgumentsTooLarge || reply.ToolCalls[0].Arguments != "" {
		t.Fatalf("reply calls=%d problem=%q", len(reply.ToolCalls), reply.ToolCalls[0].Problem)
	}
	args, _ := json.Marshal(`{"content":"` + big + `"}`)
	whole := `{"choices":[{"message":{"tool_calls":[{"id":"z","function":{"name":"write_file","arguments":` + string(args) + `}}]},"finish_reason":"tool_calls"}]}`
	r, err := ParseChatToolReply([]byte(whole), ToolParseOptions{KnownTools: knownTestTools})
	if err != nil || r.ToolCalls[0].Problem != ToolCallArgumentsTooLarge {
		t.Fatalf("whole: %+v %v", r.ToolCalls, err)
	}
}

func TestToolCallWrittenAsPlainTextStaysText(t *testing.T) {
	text := `<tool_call>{"name": "read_file", "arguments": {"path": "notes.txt"}}</tool_call>`
	enc, _ := json.Marshal(text)
	body := "data: {\"choices\":[{\"delta\":{\"content\":" + string(enc) + "}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	reply, streamed := readSSE(t, body, 0)
	if len(reply.ToolCalls) != 0 || reply.Text != text || streamed != text || reply.FinishReason != "stop" {
		t.Fatalf("reply=%+v", reply)
	}
	whole := `{"choices":[{"message":{"content":` + string(enc) + `},"finish_reason":"stop"}]}`
	r, _ := ParseChatToolReply([]byte(whole), ToolParseOptions{KnownTools: knownTestTools})
	if len(r.ToolCalls) != 0 || r.Text != text {
		t.Fatalf("whole=%+v", r)
	}
}

func TestToolTooManyCallsAreDroppedAndCounted(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"choices":[{"message":{"tool_calls":[`)
	for i := 0; i < MaxToolCallsPerReply+3; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"id":"i` + string(rune('a'+i)) + `","function":{"name":"list_dir","arguments":"{}"}}`)
	}
	sb.WriteString(`]},"finish_reason":"tool_calls"}]}`)
	r, err := ParseChatToolReply([]byte(sb.String()), ToolParseOptions{KnownTools: knownTestTools})
	if err != nil || len(r.ToolCalls) != MaxToolCallsPerReply || r.DroppedCalls != 3 {
		t.Fatalf("kept=%d dropped=%d err=%v", len(r.ToolCalls), r.DroppedCalls, err)
	}
}

// today's request shapes, copied from the chat worker and the node turn route
type todayWorkerMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type todayWorkerReq struct {
	Model    string           `json:"model"`
	Messages []todayWorkerMsg `json:"messages"`
	Stream   bool             `json:"stream"`
	IDSlot   *int             `json:"id_slot,omitempty"`
}
type todayRouteReq struct {
	Model    string           `json:"model,omitempty"`
	Messages []todayWorkerMsg `json:"messages"`
	Stream   bool             `json:"stream"`
}

func TestToolsOffRequestIsByteForByteToday(t *testing.T) {
	slot := 2
	msgs := []todayWorkerMsg{{Role: "system", Content: "Be <brief> & kind."}, {Role: "user", Content: "héllo \"quoted\"\nline"}}
	newMsgs := []ChatToolMessage{{Role: "system", Content: "Be <brief> & kind."}, {Role: "user", Content: "héllo \"quoted\"\nline"}}
	for _, s := range []*int{nil, &slot} {
		want, _ := json.Marshal(todayWorkerReq{Model: "m1", Messages: msgs, Stream: true, IDSlot: s})
		got, err := EncodeChatToolRequest(ChatToolRequest{Model: "m1", Messages: newMsgs, Stream: true, IDSlot: s, ToolChoice: "auto"})
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("worker shape differs:\nwant %s\ngot  %s (%v)", want, got, err)
		}
	}
	want, _ := json.Marshal(todayRouteReq{Model: "default", Messages: msgs[1:], Stream: true})
	got, _ := EncodeChatToolRequest(ChatToolRequest{Model: "default", Messages: newMsgs[1:], Stream: true})
	if !bytes.Equal(want, got) {
		t.Fatalf("route shape differs:\nwant %s\ngot  %s", want, got)
	}
	withTools, _ := EncodeChatToolRequest(ChatToolRequest{Model: "m1", Messages: newMsgs, Stream: true,
		Tools: []ToolDef{NewToolDef("read_file", "Read a file", json.RawMessage(`{"type":"object"}`))}, ToolChoice: "auto"})
	if !bytes.Contains(withTools, []byte(`"tools":[{"type":"function"`)) || !bytes.Contains(withTools, []byte(`"tool_choice":"auto"`)) {
		t.Fatalf("tools missing: %s", withTools)
	}
	if !bytes.HasPrefix(withTools, want[:10]) {
		t.Fatalf("prefix changed: %s", withTools)
	}
}

func TestToolRoundTripMessages(t *testing.T) {
	calls := []ParsedToolCall{{ID: "a", Name: "read_file", Arguments: `{"path":"n.txt"}`}}
	req := ChatToolRequest{Model: "m", Stream: true, Messages: []ChatToolMessage{
		{Role: "user", Content: "read n.txt"},
		AssistantToolCallMessage("", calls),
		ToolResultMessage("a", "read_file", "hello"),
	}}
	b, err := EncodeChatToolRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `{"role":"assistant","content":"","tool_calls":[{"id":"a","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"n.txt\"}"}}]}`) {
		t.Fatalf("assistant tool call message: %s", s)
	}
	if !strings.Contains(s, `{"role":"tool","content":"hello","name":"read_file","tool_call_id":"a"}`) {
		t.Fatalf("tool result message: %s", s)
	}
	if strings.Contains(s, "tools") && !strings.Contains(s, "tool_calls") {
		t.Fatalf("unexpected tools: %s", s)
	}
	if ToolCallErrorContent(ToolCallUnknownTool) != "ERROR: unknown_tool" || ToolCallErrorContent("") != "" {
		t.Fatal("error content")
	}
}

// stub provider that rejects tools with HTTP 400, like a routed provider
// that does not support tool use.
type stubProvider struct {
	mu     sync.Mutex
	bodies []string
	status int
	errMsg string
}

func (s *stubProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, string(raw))
	s.mu.Unlock()
	if bytes.Contains(raw, []byte(`"tools"`)) && s.status != 0 {
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.errMsg))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"plain answer"},"finish_reason":"stop"}]}`))
}

func resetToolSupport() {
	toolSupportMu.Lock()
	toolUnsupported = map[string]bool{}
	toolSupportMu.Unlock()
}

func TestToolsRejectedFallsBackOnceToPlainChat(t *testing.T) {
	resetToolSupport()
	stub := &stubProvider{status: 400, errMsg: `{"error":{"message":"No endpoints found that support tool use.","code":404}}`}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "stub-model", Stream: false,
		Messages: []ChatToolMessage{{Role: "user", Content: "hi"}},
		Tools:    []ToolDef{NewToolDef("read_file", "", nil)}, ToolChoice: "auto"})
	open, err := OpenChatToolStream(context.Background(), srv.URL, "/v1", "", body)
	if err != nil {
		t.Fatal(err)
	}
	if !open.ToolsUnsupported || open.Notice != ToolsUnsupportedNotice || open.SentTools {
		t.Fatalf("open=%+v", open)
	}
	reply, err := ReadChatToolStream(context.Background(), open.Resp, nil, ToolParseOptions{})
	open.Resp.Body.Close()
	if err != nil || reply.Text != "plain answer" || len(reply.ToolCalls) != 0 {
		t.Fatalf("reply=%+v %v", reply, err)
	}
	if len(stub.bodies) != 2 || !strings.Contains(stub.bodies[0], `"tools"`) || strings.Contains(stub.bodies[1], `"tools"`) {
		t.Fatalf("requests=%v", stub.bodies)
	}
	// next message: sent once, without tools, still flagged
	open, err = OpenChatToolStream(context.Background(), srv.URL, "/v1", "", body)
	if err != nil {
		t.Fatal(err)
	}
	open.Resp.Body.Close()
	if !open.ToolsUnsupported || len(stub.bodies) != 3 || strings.Contains(stub.bodies[2], `"tools"`) {
		t.Fatalf("second turn requests=%v open=%+v", stub.bodies, open)
	}
	if !ToolsKnownUnsupported(srv.URL, "stub-model") {
		t.Fatal("not remembered")
	}
}

func TestToolsSupportedNoRetry(t *testing.T) {
	resetToolSupport()
	stub := &stubProvider{}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "ok-model", Messages: []ChatToolMessage{{Role: "user", Content: "hi"}},
		Tools: []ToolDef{NewToolDef("read_file", "", nil)}})
	open, err := OpenChatToolStream(context.Background(), srv.URL, "/v1", "", body)
	if err != nil {
		t.Fatal(err)
	}
	open.Resp.Body.Close()
	if open.ToolsUnsupported || !open.SentTools || len(stub.bodies) != 1 {
		t.Fatalf("open=%+v n=%d", open, len(stub.bodies))
	}
}

func TestUnrelatedErrorIsNotRetried(t *testing.T) {
	resetToolSupport()
	stub := &stubProvider{status: 400, errMsg: `{"error":"context length exceeded"}`}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "m", Messages: []ChatToolMessage{{Role: "user", Content: "hi"}},
		Tools: []ToolDef{NewToolDef("read_file", "", nil)}})
	_, err := OpenChatToolStream(context.Background(), srv.URL, "/v1", "", body)
	if err == nil || len(stub.bodies) != 1 || ToolsKnownUnsupported(srv.URL, "m") {
		t.Fatalf("err=%v n=%d", err, len(stub.bodies))
	}
	stub2 := &stubProvider{status: 500, errMsg: `{"error":"tools failed"}`}
	srv2 := httptest.NewServer(stub2)
	defer srv2.Close()
	if _, err := OpenChatToolStream(context.Background(), srv2.URL, "/v1", "", body); err == nil || len(stub2.bodies) != 1 {
		t.Fatalf("500 retried: err=%v n=%d", err, len(stub2.bodies))
	}
}

func TestToolsOffOpenSendsBodyUnchanged(t *testing.T) {
	resetToolSupport()
	stub := &stubProvider{}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	body, _ := json.Marshal(todayWorkerReq{Model: "m", Messages: []todayWorkerMsg{{Role: "user", Content: "<hi>"}}, Stream: true})
	open, err := OpenChatToolStream(context.Background(), srv.URL, "/v1", "", body)
	if err != nil {
		t.Fatal(err)
	}
	open.Resp.Body.Close()
	if len(stub.bodies) != 1 || stub.bodies[0] != string(body) || open.ToolsUnsupported {
		t.Fatalf("sent=%q want=%q", stub.bodies, body)
	}
}

func TestStripChatToolsDropsToolTraffic(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"a"},{"role":"assistant","content":"","tool_calls":[{"id":"1"}]},{"role":"tool","tool_call_id":"1","content":"r"}],"stream":true,"tools":[{}],"tool_choice":"auto"}`
	out, err := StripChatTools([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "tool") {
		t.Fatalf("still has tools: %s", s)
	}
}
