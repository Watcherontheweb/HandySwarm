package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/chatwire"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/workers"
)

func TestImportedBotPresetsAppliedAtGeneration(t *testing.T) {
	zero, warm, topP, topK := 0.0, 0.75, 0.6, 35.0
	for _, tc := range []struct {
		name  string
		tools bool
		temp  *float64
		extra *botpreset.Sampling
	}{
		{name: "saved", temp: &warm, extra: &botpreset.Sampling{TopP: &topP, TopK: &topK}},
		{name: "zero", temp: &zero},
		{name: "unset"},
		{name: "tools", tools: true, temp: &warm, extra: &botpreset.Sampling{TopP: &topP, TopK: &topK}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := newStubEngine(t, true, func(int, []byte) string { return sseText("hello there") })
			path := filepath.Join(t.TempDir(), "bot-profiles.json")
			e := chatEnv(t, eng, path)
			c := e.login("u-owner")
			id, err := e.srv.setupCloneCreateBot("u-owner", "Imported bot", "Answer as a gardener.", "Calm and precise.", tc.temp, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := e.srv.setupCloneSetBotSampling(id, tc.extra); err != nil {
				t.Fatal(err)
			}
			saved, ok := newBotProfileStore(path).Get(id)
			if !ok {
				t.Fatal("imported profile was not saved")
			}
			if (saved.Temperature == nil) != (tc.temp == nil) {
				t.Fatalf("saved temperature: %+v", saved)
			}
			if tc.tools {
				wantStatus(t, e.do("PATCH", "/api/agents/"+id, map[string]any{"tools_enabled": true}, reqOpt{cookie: c}), 200, "")
			}
			dmBot(t, e, c, id, "hi bot")
			bodies := waitBodies(t, eng, 1)
			var got map[string]any
			if err := json.Unmarshal(bodies[0], &got); err != nil {
				t.Fatal(err)
			}
			if tc.tools {
				if _, ok := got["tools"]; !ok {
					t.Fatalf("expected a tool chat request: %s", bodies[0])
				}
			}
			if tc.temp == nil {
				if v, ok := got["temperature"]; ok {
					t.Fatalf("unexpected temperature %v", v)
				}
			} else if got["temperature"] != *tc.temp {
				t.Fatalf("temperature = %v, want %v: %s", got["temperature"], *tc.temp, bodies[0])
			}
			if tc.extra != nil {
				if got["top_p"] != topP || got["top_k"] != topK {
					t.Fatalf("other presets missing: %s", bodies[0])
				}
			}
			if !strings.Contains(string(bodies[0]), "Answer as a gardener.") || !strings.Contains(string(bodies[0]), "Calm and precise.") {
				t.Fatalf("saved personality missing: %s", bodies[0])
			}
		})
	}
}

func TestBotPresetsAppliedToFastAndPeerChat(t *testing.T) {
	temp, topP, maxTokens := 0.0, 0.5, 90.0
	sampling := &botpreset.Sampling{TopP: &topP, MaxTokens: &maxTokens}
	var mu sync.Mutex
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}"))
	}))
	defer srv.Close()

	req := workers.JobRequest{Temperature: &temp, Sampling: sampling}
	if _, err := callFrontmanModel(withBotPresets(context.Background(), req), frontmanModel{model: "fast", endpoint: srv.URL}, []map[string]string{{"role": "user", "content": "hi"}}, 160); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if got["temperature"] != 0.0 || got["top_p"] != topP || got["max_tokens"] != maxTokens {
		t.Errorf("fast chat request: %v", got)
	}
	mu.Unlock()

	var peerBody map[string]any
	peer := chatwire.RoutedModel{
		Local: chatwire.EngineModel{Temperature: &temp, Sampling: sampling},
		Peer: func(ctx context.Context, model string, body []byte) (*http.Response, string, string, error) {
			_ = json.Unmarshal(body, &peerBody)
			return nil, "", "", context.Canceled
		},
	}
	_, _, _ = peer.Complete(context.Background(), engines.ChatToolRequest{Model: "test"})
	if peerBody["temperature"] != 0.0 || peerBody["top_p"] != topP {
		t.Errorf("peer request: %v", peerBody)
	}
}
