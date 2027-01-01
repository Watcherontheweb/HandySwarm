package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/workers"
)

func fakeProps(t *testing.T, nctx int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/props" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_slots": 2, "default_generation_settings": map[string]any{"n_ctx": nctx}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readyAgent(t *testing.T, e *env, cookie, id string) model.AgentInfo {
	t.Helper()
	var ready model.ReadyPayload
	r := e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookie})
	wantStatus(t, r, 200, "")
	r.json(t, &ready)
	for _, u := range ready.Users {
		if u.ID == id && u.Agent != nil {
			return *u.Agent
		}
	}
	t.Fatalf("bot %s not in ready", id)
	return model.AgentInfo{}
}

func TestChatBotShowsRealModelContext(t *testing.T) {
	engine := fakeProps(t, 8192)
	llm := workers.NewLLM(func() workers.EngineEndpoint { return workers.EngineEndpoint{Endpoint: engine.URL, Prefix: "/v1"} })
	e := newEnv(t, func(o *Options) { o.Adapter = llm })
	c := e.login("u-owner")
	var bot model.User
	r := e.do("POST", "/api/agents", map[string]any{"display_name": "Ctx Bot"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &bot)
	if bot.Agent.ContextWindow != 8192 || bot.Agent.OutputReservation != 1024 {
		t.Fatalf("created bot context = %d/%d, want 8192/1024", bot.Agent.ContextWindow, bot.Agent.OutputReservation)
	}
	a := readyAgent(t, e, c, bot.ID)
	if a.ContextWindow != 8192 || a.OutputReservation != 1024 {
		t.Fatalf("ready bot context = %d/%d, want 8192/1024", a.ContextWindow, a.OutputReservation)
	}
}

func TestChatBotContextFallsBackWhenNoServer(t *testing.T) {
	llm := workers.NewLLM(func() workers.EngineEndpoint { return workers.EngineEndpoint{} })
	e := newEnv(t, func(o *Options) { o.Adapter = llm })
	c := e.login("u-owner")
	var bot model.User
	r := e.do("POST", "/api/agents", map[string]any{"display_name": "No Engine"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &bot)
	if bot.Agent.ContextWindow != 32768 {
		t.Fatalf("fallback context = %d, want 32768", bot.Agent.ContextWindow)
	}
}

func TestChatContextOverrideWins(t *testing.T) {
	real := workers.ContextBudget{Window: 8192, OutputReservation: 1024, Known: true}
	if b := effectiveChatBudget(&model.AgentInfo{ContextWindow: 32768, OutputReservation: 4096}, real); b.Window != 8192 || b.OutputReservation != 1024 {
		t.Fatalf("legacy defaults should not override: %+v", b)
	}
	if b := effectiveChatBudget(&model.AgentInfo{ContextWindow: 6000, OutputReservation: 4096}, real); b.Window != 6000 {
		t.Fatalf("stored override ignored: %+v", b)
	}
	if b := effectiveChatBudget(&model.AgentInfo{ContextWindow: 32768, OutputReservation: 512}, real); b.OutputReservation != 512 {
		t.Fatalf("stored output override ignored: %+v", b)
	}
}

func TestFitHistoryRespectsWindow(t *testing.T) {
	var hist []workers.ChatMessage
	for i := 0; i < 20; i++ {
		hist = append(hist, workers.ChatMessage{Role: "user", Content: fmt.Sprintf("%02d ", i) + strings.Repeat("word ", 200)})
	}
	small := workers.ContextBudget{Window: 2048, OutputReservation: 1024}
	kept, used := fitHistory(hist, func(m workers.ChatMessage) string { return m.Content }, 100, small)
	if len(kept) == 0 || len(kept) >= len(hist) {
		t.Fatalf("kept %d of %d", len(kept), len(hist))
	}
	if used > small.Window-small.OutputReservation {
		t.Fatalf("used %d exceeds budget", used)
	}
	if !strings.HasPrefix(kept[len(kept)-1].Content, "19 ") {
		t.Fatalf("newest turn was dropped")
	}
	big := workers.ContextBudget{Window: 131072, OutputReservation: 16384}
	if kept, _ := fitHistory(hist, func(m workers.ChatMessage) string { return m.Content }, 100, big); len(kept) != len(hist) {
		t.Fatalf("large window dropped turns: %d", len(kept))
	}
}
