package workers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLLMEmitsModelBusyWhenSlotsBusy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"test-model"}]}`))
		case "/slots":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":0,"is_processing":true}]`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: " + `{"choices":[{"delta":{"content":"hello"}}]}` + "\n\ndata: [DONE]\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	l := NewLLM(func() EngineEndpoint {
		return EngineEndpoint{ID: "llama.cpp", Endpoint: srv.URL}
	})
	stream, err := l.Dispatch(context.Background(), JobRequest{JobID: "j-busy-1", Prompt: "hi"})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	sawBusy := false
	sawChunk := false
	for ev := range stream {
		if ev.Type == EvProgress && ev.Phase == "model_busy" {
			sawBusy = true
		}
		if ev.Type == EvChunk && ev.Text == "hello" {
			sawChunk = true
		}
	}
	if !sawBusy {
		t.Fatalf("expected EvProgress phase=model_busy when /slots are all busy")
	}
	if !sawChunk {
		t.Fatalf("expected streamed reply chunk")
	}
}

func TestLLMEmitsWaitingForModelAfterDelay(t *testing.T) {
	origDelay := waitingPhaseDelay
	waitingPhaseDelay = 25 * time.Millisecond
	defer func() { waitingPhaseDelay = origDelay }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"test-model"}]}`))
		case "/v1/chat/completions":
			time.Sleep(80 * time.Millisecond)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: " + `{"choices":[{"delta":{"content":"ok"}}]}` + "\n\ndata: [DONE]\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	l := NewLLM(func() EngineEndpoint {
		return EngineEndpoint{ID: "ollama", Endpoint: srv.URL}
	})
	stream, err := l.Dispatch(context.Background(), JobRequest{JobID: "j-wait-1", Prompt: "hi"})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	sawWaiting := false
	for ev := range stream {
		if ev.Type == EvProgress && ev.Phase == "waiting_for_model" {
			sawWaiting = true
		}
	}
	if !sawWaiting {
		t.Fatalf("expected EvProgress phase=waiting_for_model after delay")
	}
}

func TestLLMEmitsPeerModelBusyAndTimeoutMessage(t *testing.T) {
	l := NewLLM(func() EngineEndpoint { return EngineEndpoint{} })
	l.SetPeerChatFallback(func(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error) {
		NotifyModelBusy(ctx, "paired-computer")
		return nil, "", "", context.DeadlineExceeded
	})
	stream, err := l.Dispatch(context.Background(), JobRequest{JobID: "j-peer-busy-1", Prompt: "hi"})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	sawPeerBusy := false
	sawTimeoutMsg := false
	for ev := range stream {
		if ev.Type == EvProgress && ev.Phase == "peer_model_busy" {
			sawPeerBusy = true
		}
		if ev.Type == EvFailed && strings.Contains(ev.Error, "busy finishing another request") {
			sawTimeoutMsg = true
		}
	}
	if !sawPeerBusy {
		t.Fatalf("expected EvProgress phase=peer_model_busy")
	}
	if !sawTimeoutMsg {
		t.Fatalf("expected busy timeout error message")
	}

	// Also verify non-deadline timeout errors get the busy timeout message.
	if !isTimeoutErr(errors.New("Client.Timeout exceeded while awaiting headers")) {
		t.Fatalf("expected Client.Timeout error to be classified as timeout")
	}
	_ = json.Valid
}
