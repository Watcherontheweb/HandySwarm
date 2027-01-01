package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/workers"
)

func collectAnswers(t *testing.T, ch <-chan workers.Event, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for e := range ch {
		if e.Type == workers.EvChunk {
			b.WriteString(e.Text)
		}
	}
	return b.String()
}

func TestBotAnswersSavePerBot(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	path := filepath.Join(t.TempDir(), "profiles.json")
	e.srv.botProfiles = newBotProfileStore(path)
	body := map[string]any{"answers": BotAnswers{Main: "api:writer", Tasks: map[string]string{"code": "local:coder", "writing": ""}}}
	if r := e.do("PATCH", "/api/agents/a-aide", body, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("save: %d %s", r.status, r.body)
	}
	m, _ := newBotProfileStore(path).Get("a-aide")
	if m.AnswerWith != "api:writer" || m.TaskAnswers["code"] != "local:coder" || len(m.TaskAnswers) != 1 {
		t.Fatalf("not persisted: %+v", m)
	}
	r := e.do("GET", "/api/agents/a-aide/answers", nil, reqOpt{cookie: owner})
	var got BotAnswers
	r.json(t, &got)
	if r.status != 200 || got.Main != "api:writer" || got.Tasks["code"] != "local:coder" {
		t.Fatalf("read: %d %s", r.status, r.body)
	}
	if r := e.do("PATCH", "/api/agents/a-aide", map[string]any{"title": "Helper"}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("other edit: %d %s", r.status, r.body)
	}
	if m, _ := e.srv.botProfiles.Get("a-aide"); m.AnswerWith != "api:writer" {
		t.Fatal("unrelated edit cleared the answer choice")
	}
	bad := map[string]any{"answers": BotAnswers{Tasks: map[string]string{"invented": "agent:direct"}}}
	if r := e.do("PATCH", "/api/agents/a-aide", bad, reqOpt{cookie: owner}); r.status != 400 {
		t.Fatalf("unknown class: %d %s", r.status, r.body)
	}
	kid := e.login("u-ym")
	if r := e.do("GET", "/api/agents/a-aide/answers", nil, reqOpt{cookie: kid}); r.status != 403 {
		t.Fatalf("kid read: %d %s", r.status, r.body)
	}
	adult := e.login("u-miss")
	web := map[string]any{"answers": BotAnswers{Main: "web:outside"}}
	if r := e.do("PATCH", "/api/agents/a-aide", web, reqOpt{cookie: adult}); r.status != 403 {
		t.Fatalf("non-admin chose web bot: %d %s", r.status, r.body)
	}
}

func TestBotAnswersRouteAndFallback(t *testing.T) {
	e := newEnv(t, nil)
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"choices\":[{\"message\":{\"content\":\"main model\"}}]}"))
	}))
	defer engine.Close()
	e.srv.adapter = workers.NewRouter(workers.NewLLM(func() workers.EngineEndpoint {
		return workers.EngineEndpoint{Endpoint: engine.URL, Prefix: "/v1"}
	}))
	busy := false
	failCall := false
	text := func(s string) func(context.Context, []byte) (*http.Response, error) {
		return func(context.Context, []byte) (*http.Response, error) { return workers.TextAnswerResponse(s), nil }
	}
	SetAnswerSources(func(context.Context) []AnswerOption {
		return []AnswerOption{
			{ID: "local:coder", Group: "local", Label: "coder", Busy: busy, Execution: &workers.AnswerExecution{Label: "coder", Call: func(context.Context, []byte) (*http.Response, error) {
				if failCall {
					return nil, errors.New("coder stopped")
				}
				return workers.TextAnswerResponse("coder"), nil
			}}},
			{ID: "peer:node/writer", Group: "paired", Label: "writer", Execution: &workers.AnswerExecution{Label: "writer", Call: text("writer")}},
		}
	})
	defer SetAnswerSources(nil)
	if err := e.srv.botProfiles.Set("a-aide", BotProfileMeta{AnswerWith: "peer:node/writer", TaskAnswers: map[string]string{"code": "local:coder"}}); err != nil {
		t.Fatal(err)
	}
	workers.SetRoutingPrefs(workers.RoutingPrefs{Mode: "auto", CodingModel: "household-model"})
	defer workers.SetRoutingPrefs(workers.RoutingPrefs{})

	run := func(id, prompt, intake string) string {
		req, fb, refused := e.srv.routeBotAnswer(workers.JobRequest{JobID: id, AgentID: "a-aide", RequestedBy: "u-owner", Prompt: prompt, IntakeClass: intake}, prompt)
		ch, err := e.srv.dispatchBotAnswer(req, fb, refused)
		return collectAnswers(t, ch, err)
	}
	if got := run("1", "hello", "code"); got != "coder" {
		t.Errorf("intake class: %q", got)
	}
	if got := run("2", "debug this python script", ""); got != "coder" {
		t.Errorf("router classifier: %q", got)
	}
	if got := run("3", "debug this python script", "writing"); got != "writer" {
		t.Errorf("unset class should use main: %q", got)
	}
	busy = true
	if got := run("4", "hello", "code"); got != "writer" {
		t.Errorf("busy fallback: %q", got)
	}
	busy = false
	failCall = true
	if got := run("5", "hello", "code"); got != "writer" {
		t.Errorf("failed fallback: %q", got)
	}
	if err := e.srv.botProfiles.Set("a-aide", BotProfileMeta{TaskAnswers: map[string]string{"code": "local:missing"}}); err != nil {
		t.Fatal(err)
	}
	req, fb, refused := e.srv.routeBotAnswer(workers.JobRequest{JobID: "6", AgentID: "a-aide", RequestedBy: "u-owner", Prompt: "hello", IntakeClass: "code"}, "hello")
	if fb != nil || refused != "" || req.Answer != nil {
		t.Errorf("missing agent should retain original main choice: %+v %s", req, refused)
	}
	other, otherFallback, _ := e.srv.routeBotAnswer(workers.JobRequest{AgentID: "another-bot", Prompt: "debug this"}, "debug this")
	if other.Answer != nil || otherFallback != nil {
		t.Error("one bot's settings affected another bot")
	}
}
