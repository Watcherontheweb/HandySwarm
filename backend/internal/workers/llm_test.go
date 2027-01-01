package workers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLLM_StreamsLiveReplyAndRecordsModel(t *testing.T) {
	var gotModel string
	var gotSystem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen-test-7b"}]}`))
		case "/v1/chat/completions":
			var req chatCompletionReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotModel = req.Model
			if len(req.Messages) > 0 {
				gotSystem = req.Messages[0].Content
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"Doing great! "}}]}`)
			fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"How can I help?"}}]}`)
			fmt.Fprintln(w, `data: [DONE]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := NewLLM(func() EngineEndpoint {
		return EngineEndpoint{ID: "llama.cpp", Endpoint: srv.URL, Prefix: "/v1"}
	})
	stream, err := a.Dispatch(context.Background(), JobRequest{
		JobID:         "j-1",
		AgentName:     "Nova",
		AgentTitle:    "Personal Assistant",
		RequesterName: "Alex",
		Prompt:        "Hey there, how is it going?",
		PinnedModel:   "auto",
		HistorySnippets: []HistorySnippet{{
			ChannelID: "dm-old",
			Author:    "Alex",
			Content:   "My favorite color is teal",
			CreatedAt: "2026-12-19T12:00:00Z",
		}},
	})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	var text strings.Builder
	var resolvedModel string
	var done bool
	for ev := range stream {
		if ev.Model != "" {
			resolvedModel = ev.Model
		}
		if ev.Type == EvChunk {
			text.WriteString(ev.Text)
		}
		if ev.Type == EvDone {
			done = true
		}
	}
	if !done {
		t.Fatal("expected EvDone")
	}
	if gotModel != "qwen-test-7b" || resolvedModel != "qwen-test-7b" {
		t.Fatalf("model got=%q resolved=%q, want qwen-test-7b", gotModel, resolvedModel)
	}
	if !strings.Contains(gotSystem, "favorite color is teal") {
		t.Fatalf("expected history snippet in system prompt, got %q", gotSystem)
	}
	if text.String() != "Doing great! How can I help?" {
		t.Fatalf("unexpected reply %q", text.String())
	}
}

func TestLLM_UnreachableEngineReturnsHonestError(t *testing.T) {
	a := NewLLM(func() EngineEndpoint {
		return EngineEndpoint{ID: "llama.cpp", Endpoint: "http://127.0.0.1:1", Prefix: "/v1"}
	})
	stream, err := a.Dispatch(context.Background(), JobRequest{
		JobID: "j-2", AgentName: "Nova", RequesterName: "Alex", Prompt: "hello",
	})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	var text strings.Builder
	var failed bool
	for ev := range stream {
		if ev.Type == EvChunk {
			text.WriteString(ev.Text)
		}
		if ev.Type == EvFailed {
			failed = true
		}
	}
	if !failed {
		t.Fatal("expected EvFailed when engine is unreachable")
	}
	if strings.Contains(text.String(), "Understood") {
		t.Fatalf("must never return canned stub, got %q", text.String())
	}
}
