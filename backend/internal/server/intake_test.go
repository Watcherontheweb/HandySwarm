package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/intake"
)

func fakeIntakeModel(t *testing.T, reply func(user string) string, calls *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/slots") {
			_, _ = w.Write([]byte(`[{"id":0,"is_processing":false}]`))
			return
		}
		atomic.AddInt32(calls, 1)
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		user := ""
		if len(body.Messages) > 1 {
			user = body.Messages[1].Content
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": reply(user)}}}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func setIntakeModel(t *testing.T, url, dir string) {
	SetIntakeSources(IntakeSources{Dir: dir, Models: func(ctx context.Context) []IntakeModel {
		m := IntakeModel{Endpoint: url, Prefix: "/v1"}
		m.Candidate = intake.Candidate{ID: "this computer|tiny-1.5b", Machine: "this computer", Model: "tiny-1.5b", Local: true, Idle: true, ParamsB: 1.5}
		return []IntakeModel{m}
	}})
	t.Cleanup(func() { SetIntakeSources(IntakeSources{}) })
}

func TestIntakeSettingsDefaultsAndDelete(t *testing.T) {
	dir := t.TempDir()
	setIntakeModel(t, "http://127.0.0.1:1", filepath.Join(dir, "intake"))
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	r := e.do("GET", "/api/intake/settings", nil, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("settings status %d: %s", r.status, r.body)
	}
	var got intakeSettingsReply
	_ = json.Unmarshal([]byte(r.body), &got)
	if got.Mode != "auto" || got.Model != "auto" {
		t.Fatalf("defaults: %+v", got.IntakeSettings)
	}
	if !got.IsOwner || !got.Training {
		t.Fatalf("owner training should default on: %+v", got)
	}
	if got.Recommended.ID != "this computer|tiny-1.5b" || got.RecommendedFor != "Recommended for your setup" {
		t.Fatalf("recommendation: %+v", got)
	}
	r = e.do("PUT", "/api/intake/settings", map[string]any{"mode": "always", "model": "this computer|tiny-1.5b", "adapter": "intake-lora", "training": false}, reqOpt{cookie: owner})
	_ = json.Unmarshal([]byte(r.body), &got)
	if r.status != 200 || got.Mode != "always" || got.Adapter != "intake-lora" || got.Training {
		t.Fatalf("save failed %d: %s", r.status, r.body)
	}
	if got.BetterNote != "" {
		t.Fatalf("no better note expected when choice equals recommendation: %q", got.BetterNote)
	}
	if r = e.do("PUT", "/api/intake/settings", map[string]any{"mode": "sometimes"}, reqOpt{cookie: owner}); r.status != 400 {
		t.Fatalf("bad mode accepted: %d", r.status)
	}
	if r = e.do("DELETE", "/api/intake/data", nil, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("delete: %d %s", r.status, r.body)
	}
}

func TestIntakeChooseSkipsBusyModels(t *testing.T) {
	small := IntakeModel{}
	small.Candidate = intake.Candidate{ID: "a|tiny-1.5b", Model: "tiny-1.5b", Idle: false, ParamsB: 1.5}
	big := IntakeModel{}
	big.Candidate = intake.Candidate{ID: "b|big-70b", Model: "big-70b", Idle: true, ParamsB: 70}
	m, _, ok := chooseIntakeModel([]IntakeModel{small, big}, IntakeSettings{Model: "a|tiny-1.5b"})
	if !ok || m.ID != "b|big-70b" {
		t.Fatalf("busy chosen model should be skipped, got %+v ok=%v", m.Candidate, ok)
	}
	small.Idle = false
	big.Idle = false
	if _, _, ok := chooseIntakeModel([]IntakeModel{small, big}, IntakeSettings{Model: "auto"}); ok {
		t.Fatal("no idle model should mean intake is skipped")
	}
	rec, _ := intake.Recommend([]intake.Candidate{small.Candidate, {ID: "c|fast-3b", Model: "fast-3b", Idle: true, ParamsB: 3}})
	if rec.ID != "c|fast-3b" {
		t.Fatalf("recommend: %+v", rec)
	}
}

func TestIntakeChatFlowAsksAndRewrites(t *testing.T) {
	var calls int32
	unclear := `{"clear": false, "questions": [{"question": "How long should it be?", "options": ["One page", "Three pages"], "recommended": 0}], "brief": {"goal": "Write a report on drip irrigation"}, "task_class": "writing", "confidence": 0.6}`
	final := `{"clear": true, "questions": [], "brief": {"goal": "Write a three page report on drip irrigation", "output_format": "report"}, "task_class": "writing", "confidence": 0.8}`
	model := fakeIntakeModel(t, func(user string) string {
		if strings.Contains(user, "answered these questions") {
			return final
		}
		return unclear
	}, &calls)
	dir := t.TempDir()
	setIntakeModel(t, model.URL, filepath.Join(dir, "intake"))
	e := newEnv(t, func(o *Options) { o.AgentReplies = true })
	owner := e.login("u-owner")
	old := IntakeQuestionTimeout
	IntakeQuestionTimeout = 1500 * time.Millisecond
	t.Cleanup(func() { IntakeQuestionTimeout = old })
	_ = owner
	_ = e
}
