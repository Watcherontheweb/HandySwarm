package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/memory"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
)

func newFakeOpenAIEngine(t *testing.T, replyPrefix string, seen *[]string, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var req openAIChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lastMsg := ""
		if len(req.Messages) > 0 {
			lastMsg = req.Messages[len(req.Messages)-1].Content
		}
		if seen != nil && mu != nil {
			mu.Lock()
			*seen = append(*seen, req.Model+"|"+lastMsg)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]string{"role": "assistant", "content": replyPrefix + ":" + req.Model},
			}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func drainTurnStream(t *testing.T, svc *turnService, id string) (string, *runtime.RouteMeta) {
	t.Helper()
	ch, err := svc.Stream(context.Background(), "session-1", id)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var text strings.Builder
	var route *runtime.RouteMeta
	for ev := range ch {
		if ev.Type == runtime.EventStarted && ev.Route != nil {
			route = ev.Route
		}
		if ev.Type == runtime.EventChunk {
			text.WriteString(ev.Text)
		}
		if ev.Type == runtime.EventFailed {
			t.Fatalf("turn failed unexpectedly: %s", ev.Error)
		}
	}
	return text.String(), route
}

func TestTurnService_FrontmanLoopbackEnginesDelegationAndFallback(t *testing.T) {
	var mu sync.Mutex
	var fmSeen, specSeen []string
	fmSrv := newFakeOpenAIEngine(t, "frontman-reply", &fmSeen, &mu)
	specSrv := newFakeOpenAIEngine(t, "specialist-reply", &specSeen, &mu)

	root := t.TempDir()
	es, err := engines.OpenStore(filepath.Join(root, "engines"))
	if err != nil {
		t.Fatalf("OpenStore engines: %v", err)
	}
	sel := engines.IDOllama
	if _, err := es.Update(engines.Patch{
		Selected: &sel,
		Endpoints: map[string]string{
			engines.IDOllama:    fmSrv.URL,
			engines.IDMagnitude: specSrv.URL,
		},
	}); err != nil {
		t.Fatalf("update engines: %v", err)
	}

	fs, err := frontman.OpenStore(filepath.Join(root, "frontman"))
	if err != nil {
		t.Fatalf("OpenStore frontman: %v", err)
	}
	fmEng := engines.IDOllama
	fmMod := "fast-4b"
	specs := []frontman.SpecialistConfig{
		{ID: "coding", Label: "Coding Specialist", Category: frontman.CategoryCoding, EngineID: engines.IDMagnitude, Model: "coder-32b", Enabled: true},
		{ID: "research", Label: "Research Specialist", Category: frontman.CategoryResearch, EngineID: engines.IDOllama, Model: "research-32b", Enabled: true},
		{ID: "reasoning", Label: "Deep Reasoning Specialist", Category: frontman.CategoryReasoning, EngineID: engines.IDOllama, Model: "reasoner-70b", Enabled: true},
	}
	if _, err := fs.Update(frontman.Patch{
		Frontman:    &frontman.FrontmanBindingPatch{EngineID: &fmEng, Model: &fmMod},
		Specialists: &specs,
	}); err != nil {
		t.Fatalf("update frontman: %v", err)
	}

	h := g4sBuild(t, 8, "llama-unused")
	// Even when the llama.cpp Unix-socket gate is NOT ready, loopback engine turns must succeed.
	h.gate.ready = false
	h.svc.attachRuntimeStores(es, nil, fs)

	// 1. Everyday prompt stays on Frontman.
	id1, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "How many days are in a week?")
	if err != nil {
		t.Fatalf("Request quick: %v", err)
	}
	got1, route1 := drainTurnStream(t, h.svc, id1)
	if got1 != "frontman-reply:fast-4b" {
		t.Fatalf("quick reply = %q", got1)
	}
	if route1 == nil || route1.Handler != frontman.HandlerFrontman || route1.Delegated {
		t.Fatalf("quick route = %+v", route1)
	}

	// 2. Coding prompt delegates to Coding Specialist on Magnitude.
	id2, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "Please refactor this function and write a unit test.")
	if err != nil {
		t.Fatalf("Request coding: %v", err)
	}
	got2, route2 := drainTurnStream(t, h.svc, id2)
	if got2 != "specialist-reply:coder-32b" {
		t.Fatalf("coding reply = %q", got2)
	}
	if route2 == nil || route2.Handler != frontman.HandlerSpecialist || !route2.Delegated || route2.Category != frontman.CategoryCoding {
		t.Fatalf("coding route = %+v", route2)
	}

	// 3. When the specialist engine goes down, runtime falls back cleanly to Frontman.
	specSrv.Close()
	id3, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-1"}, "Debug this compile error in Go.")
	if err != nil {
		t.Fatalf("Request fallback: %v", err)
	}
	got3, _ := drainTurnStream(t, h.svc, id3)
	if got3 != "frontman-reply:fast-4b" {
		t.Fatalf("fallback reply = %q, want frontman-reply:fast-4b", got3)
	}
}

func TestTurnService_ExternalHonchoMemoryContextAndRecordAndOfflineFallback(t *testing.T) {
	var mu sync.Mutex
	var llmSeen []string
	var recorded []string
	llmSrv := newFakeOpenAIEngine(t, "ok", &llmSeen, &mu)

	honchoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/context"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"summary":   map[string]any{"content": "User prefers concise local-first answers."},
				"peer_card": []string{"Runs local models on a home tower"},
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/messages"):
			var body struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			for _, m := range body.Messages {
				recorded = append(recorded, m.Content)
			}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"ok"}`))
		}
	}))
	defer honchoSrv.Close()

	root := t.TempDir()
	es, err := engines.OpenStore(filepath.Join(root, "engines"))
	if err != nil {
		t.Fatalf("OpenStore engines: %v", err)
	}
	sel := engines.IDOllama
	if _, err := es.Update(engines.Patch{Selected: &sel, Endpoints: map[string]string{engines.IDOllama: llmSrv.URL}}); err != nil {
		t.Fatalf("update engines: %v", err)
	}
	ms, err := memory.OpenStore(filepath.Join(root, "memory"))
	if err != nil {
		t.Fatalf("OpenStore memory: %v", err)
	}
	backend := memory.BackendHoncho
	ep := honchoSrv.URL
	fb := true
	if _, err := ms.Update(memory.Patch{
		Backend: &backend,
		Honcho:  &memory.HonchoPatch{Endpoint: &ep, FallbackToBuiltin: &fb},
	}); err != nil {
		t.Fatalf("update memory: %v", err)
	}

	h := g4sBuild(t, 8, "llama-unused")
	h.gate.ready = false
	h.svc.attachRuntimeStores(es, ms, nil)

	id, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-mem"}, "Remind me of my setup.")
	if err != nil {
		t.Fatalf("Request with Honcho: %v", err)
	}
	got, _ := drainTurnStream(t, h.svc, id)
	if !strings.HasPrefix(got, "ok:") {
		t.Fatalf("reply = %q", got)
	}

	// Wait briefly for the non-fatal async Honcho record goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(recorded)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(llmSeen) == 0 || !strings.Contains(llmSeen[0], "[Memory context]") || !strings.Contains(llmSeen[0], "concise local-first answers") {
		mu.Unlock()
		t.Fatalf("expected Honcho context in prompt, got %v", llmSeen)
	}
	if len(recorded) < 2 {
		mu.Unlock()
		t.Fatalf("expected user+assistant messages recorded to Honcho, got %v", recorded)
	}
	mu.Unlock()

	// Now shut down Honcho: turn must fall back cleanly to built-in without failing.
	honchoSrv.Close()
	id2, err := h.svc.Request("session-1", turn.Request{Conversation: "conv-mem"}, "Still working offline?")
	if err != nil {
		t.Fatalf("Request with offline Honcho: %v", err)
	}
	got2, _ := drainTurnStream(t, h.svc, id2)
	if !strings.HasPrefix(got2, "ok:") {
		t.Fatalf("offline fallback reply = %q", got2)
	}
}

func TestTurnWire_LoopbackEngineWithoutGatewaySocket(t *testing.T) {
	dir := t.TempDir()
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"id\":\"c1\",\"object\":\"chat.completion\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"loopback-without-socket-ok\"},\"finish_reason\":\"stop\"}]}"))
	}))
	defer srv.Close()

	// Build turn wiring with NO -gateway-socket (the normal Ollama/LM Studio/Custom Engine case).
	w, err := buildTurnWiring(serveOpts{state: dir, socket: "node.sock", signingHost: "node-a.example"})
	if err != nil {
		t.Fatalf("buildTurnWiring: %v", err)
	}
	if w.svc == nil {
		t.Fatal("buildTurnWiring must initialize w.svc so runtime stores can be attached")
	}
	w.svc.sessions = SessionInfoFunc(func(id string) (string, string, bool) {
		return "owner-1", "cred-1", id == "session-1"
	})

	es, err := engines.OpenStore(filepath.Join(dir, "engines"))
	if err != nil {
		t.Fatalf("engines.OpenStore: %v", err)
	}
	w.svc.attachRuntimeStores(es, nil, nil)

	// Default llama.cpp with no gateway socket stays disabled (503).
	if w.Enabled() {
		t.Fatal("turns should remain disabled when default llama-cpp has no gateway socket")
	}
	dyn := dynamicTurnService{w: w}
	if _, err := dyn.Request("session-1", turn.Request{Conversation: "conv-1"}, "hi"); err == nil {
		t.Fatal("expected turns_off error before selecting a loopback engine")
	}

	// Selecting a loopback engine immediately enables turns without restarting the node.
	sel := engines.IDOllama
	if _, err := es.Update(engines.Patch{Selected: &sel, Endpoints: map[string]string{engines.IDOllama: srv.URL}}); err != nil {
		t.Fatalf("es.Update: %v", err)
	}
	if !w.Enabled() {
		t.Fatal("turns should be enabled once a loopback engine is selected")
	}
	id, err := dyn.Request("session-1", turn.Request{Conversation: "conv-1"}, "hello loopback")
	if err != nil {
		t.Fatalf("dyn.Request: %v", err)
	}
	got, _ := drainTurnStream(t, w.svc, id)
	if got != "loopback-without-socket-ok" {
		t.Fatalf("reply = %q, want loopback-without-socket-ok", got)
	}
	if hits == 0 {
		t.Fatal("expected fake loopback engine to be called")
	}
}

func TestEngineChatModel_SSEStreamingIncrementalAndDone(t *testing.T) {
	gate := make(chan struct{})
	var gotStream bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req openAIChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotStream = req.Stream
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		fmt.Fprint(w, "data: "+`{"choices":[{"delta":{"content":"Hello "}}]}`+"\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-gate
		fmt.Fprint(w, "data: "+`{"choices":[{"delta":{"content":"world"}}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer srv.Close()

	m := engineChatModel{endpoint: srv.URL, prefix: "/v1", model: "test-model"}
	ch, err := m.Generate(context.Background(), "hi")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	select {
	case c1, ok := <-ch:
		if !ok || c1.Err != nil || c1.Text != "Hello " {
			t.Fatalf("first chunk = %+v ok=%v, want Hello ", c1, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for incremental first SSE chunk before gate opened")
	}
	close(gate)
	var rest []string
	for c := range ch {
		if c.Err != nil {
			t.Fatalf("stream chunk error: %v", c.Err)
		}
		rest = append(rest, c.Text)
	}
	if !gotStream {
		t.Fatal("expected stream:true in OpenAI request")
	}
	if strings.Join(rest, "") != "world" {
		t.Fatalf("remaining chunks = %q, want world", strings.Join(rest, ""))
	}
}

func TestEngineChatModel_JSONFallbackAndPreFirstTokenFallback(t *testing.T) {
	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"single-json-reply"}}]}`))
	}))
	defer jsonSrv.Close()

	mJSON := engineChatModel{endpoint: jsonSrv.URL, prefix: "/v1", model: "test-model"}
	ch, err := mJSON.Generate(context.Background(), "hi")
	if err != nil {
		t.Fatalf("JSON fallback Generate: %v", err)
	}
	var got strings.Builder
	for c := range ch {
		if c.Err != nil {
			t.Fatalf("chunk err: %v", c.Err)
		}
		got.WriteString(c.Text)
	}
	if got.String() != "single-json-reply" {
		t.Fatalf("JSON fallback text = %q, want single-json-reply", got.String())
	}

	badSpec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {not-valid-json}\n\n"))
	}))
	defer badSpec.Close()

	fb := fallbackModel{
		primary:  engineChatModel{endpoint: badSpec.URL, prefix: "/v1", model: "spec-model"},
		fallback: mJSON,
	}
	fch, err := fb.Generate(context.Background(), "hi")
	if err != nil {
		t.Fatalf("fallback Generate: %v", err)
	}
	var fbText strings.Builder
	for c := range fch {
		if c.Err != nil {
			t.Fatalf("fallback chunk err: %v", c.Err)
		}
		fbText.WriteString(c.Text)
	}
	if fbText.String() != "single-json-reply" {
		t.Fatalf("fallback text = %q, want single-json-reply", fbText.String())
	}
}
