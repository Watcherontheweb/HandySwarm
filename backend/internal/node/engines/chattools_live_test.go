package engines

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestLiveToolCallsRealModel runs only when HS_LIVE_MODEL_URL is set to a
// temporary local model server. HS_LIVE_MODEL_URL_NOJINJA optionally names a
// second temporary server started without --jinja, to compare plain chat.
func TestLiveToolCallsRealModel(t *testing.T) {
	base := os.Getenv("HS_LIVE_MODEL_URL")
	if base == "" {
		t.Skip("no temporary model server")
	}
	resetToolSupport()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	tools := []ToolDef{
		NewToolDef("read_file", "Read a file from the workspace", json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)),
		NewToolDef("list_dir", "List a directory in the workspace", json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)),
	}
	known := []string{"read_file", "list_dir"}
	ask := []ChatToolMessage{
		{Role: "system", Content: "You are a helper. Use the tools when asked about files."},
		{Role: "user", Content: "Read the file notes.txt using the read_file tool."},
	}
	var first ParsedToolCall
	for _, stream := range []bool{false, true} {
		body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "triage", Messages: ask, Stream: stream, Tools: tools, ToolChoice: "auto"})
		body = withSampling(t, body)
		open, err := OpenChatToolStream(ctx, base, "/v1", "", body)
		if err != nil {
			t.Fatalf("stream=%v open: %v", stream, err)
		}
		reply, err := ReadChatToolStream(ctx, open.Resp, nil, ToolParseOptions{KnownTools: known})
		open.Resp.Body.Close()
		if err != nil {
			t.Fatalf("stream=%v read: %v", stream, err)
		}
		t.Logf("stream=%v unsupported=%v finish=%q text=%q calls=%+v", stream, open.ToolsUnsupported, reply.FinishReason, reply.Text, reply.ToolCalls)
		if open.ToolsUnsupported || len(reply.ToolCalls) == 0 {
			t.Fatalf("stream=%v: expected a tool call", stream)
		}
		if reply.FinishReason != "tool_calls" {
			t.Errorf("stream=%v finish=%q", stream, reply.FinishReason)
		}
		for _, c := range reply.ToolCalls {
			if c.Problem != "" || c.ID == "" {
				t.Errorf("stream=%v call=%+v", stream, c)
			}
		}
		first = reply.ToolCalls[0]
	}

	// several calls in one streamed reply
	multi := []ChatToolMessage{
		{Role: "system", Content: "You are a helper. Use the tools."},
		{Role: "user", Content: "List the directory . with list_dir and also read notes.txt with read_file. Call both tools."},
	}
	body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "triage", Messages: multi, Stream: true, Tools: tools, ToolChoice: "auto"})
	open, err := OpenChatToolStream(ctx, base, "/v1", "", withSampling(t, body))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := ReadChatToolStream(ctx, open.Resp, nil, ToolParseOptions{KnownTools: known})
	open.Resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("multi finish=%q calls=%+v", reply.FinishReason, reply.ToolCalls)
	if len(reply.ToolCalls) < 2 {
		t.Errorf("expected two calls in one reply, got %d", len(reply.ToolCalls))
	}
	ids := map[string]bool{}
	for _, c := range reply.ToolCalls {
		if c.Problem != "" || ids[c.ID] {
			t.Errorf("multi call=%+v", c)
		}
		ids[c.ID] = true
	}

	// several rounds: feed the result back as role tool
	msgs := append([]ChatToolMessage{}, ask...)
	msgs = append(msgs, AssistantToolCallMessage("", []ParsedToolCall{first}), ToolResultMessage(first.ID, first.Name, "Buy milk.\nCall the plumber."))
	for round := 1; round <= 2; round++ {
		body, _ := EncodeChatToolRequest(ChatToolRequest{Model: "triage", Messages: msgs, Stream: round == 2, Tools: tools, ToolChoice: "auto"})
		open, err := OpenChatToolStream(ctx, base, "/v1", "", withSampling(t, body))
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		reply, err := ReadChatToolStream(ctx, open.Resp, nil, ToolParseOptions{Round: round, KnownTools: known})
		open.Resp.Body.Close()
		if err != nil {
			t.Fatalf("round %d read: %v", round, err)
		}
		t.Logf("round=%d finish=%q text=%q calls=%+v", round, reply.FinishReason, reply.Text, reply.ToolCalls)
		if reply.Incomplete {
			t.Errorf("round %d incomplete", round)
		}
		if len(reply.ToolCalls) == 0 {
			break
		}
		msgs = append(msgs, AssistantToolCallMessage(reply.Text, reply.ToolCalls))
		for _, c := range reply.ToolCalls {
			msgs = append(msgs, ToolResultMessage(c.ID, c.Name, "Buy milk.\nCall the plumber."))
		}
	}

	// plain chat without tools: same text with and without --jinja
	if other := os.Getenv("HS_LIVE_MODEL_URL_NOJINJA"); other != "" {
		plain, _ := EncodeChatToolRequest(ChatToolRequest{Model: "triage", Stream: false, Messages: []ChatToolMessage{
			{Role: "system", Content: "You are a helpful assistant."},
			{Role: "user", Content: "Name three colors, separated by commas."},
		}})
		a := liveText(t, ctx, base, withSampling(t, plain))
		b := liveText(t, ctx, other, withSampling(t, plain))
		t.Logf("jinja=%q nojinja=%q", a, b)
		if a != b {
			t.Errorf("plain chat differs with and without --jinja")
		}
	}
}

func withSampling(t *testing.T, body []byte) []byte {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatal(err)
	}
	obj["temperature"] = json.RawMessage("0")
	obj["seed"] = json.RawMessage("7")
	obj["max_tokens"] = json.RawMessage("200")
	obj["cache_prompt"] = json.RawMessage("false")
	b, _ := json.Marshal(obj)
	return b
}

func liveText(t *testing.T, ctx context.Context, base string, body []byte) string {
	t.Helper()
	open, err := OpenChatToolStream(ctx, base, "/v1", "", body)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Resp.Body.Close()
	var buf bytes.Buffer
	reply, err := ReadChatToolStream(ctx, open.Resp, func(s string) error { buf.WriteString(s); return nil }, ToolParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return reply.Text
}
