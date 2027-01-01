package workers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLLMPinnedLocalModel(t *testing.T) {
	wrong, pinned := 0, 0
	fallback := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrong++
		http.Error(w, "wrong engine", 500)
	}))
	defer other.Close()
	chosen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatCompletionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Model == "local-test" {
			pinned++
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}")
		fmt.Fprintln(w, "data: [DONE]")
	}))
	defer chosen.Close()
	l := NewLLM(func() EngineEndpoint { return EngineEndpoint{Endpoint: other.URL, Prefix: "/v1"} })
	l.SetPinnedResolver(func(model string) (EngineEndpoint, bool) {
		if model == "local-test" {
			return EngineEndpoint{ID: model, Endpoint: chosen.URL, Prefix: "/v1"}, true
		}
		return EngineEndpoint{}, false
	})
	l.SetPeerChatFallback(func(context.Context, string, []byte) (*http.Response, string, string, error) {
		fallback++
		return nil, "", "", fmt.Errorf("unexpected fallback")
	})
	run := func(id string) bool {
		stream, err := l.Dispatch(context.Background(), JobRequest{JobID: id, Prompt: "hello", PinnedModel: "local-test"})
		if err != nil {
			t.Fatal(err)
		}
		done := false
		for ev := range stream {
			if ev.Type == EvDone {
				done = true
			}
		}
		return done
	}
	if !run("one") || pinned != 1 || wrong != 0 {
		t.Fatalf("pinned=%d wrong=%d", pinned, wrong)
	}
	chosen.Close()
	if run("two") || wrong != 0 || fallback != 0 {
		t.Fatalf("stopped pinned model fell back: wrong=%d fallback=%d", wrong, fallback)
	}
	if ep := l.EndpointForModel("auto"); ep.Endpoint != other.URL {
		t.Fatal("dynamic routing changed")
	}
}
