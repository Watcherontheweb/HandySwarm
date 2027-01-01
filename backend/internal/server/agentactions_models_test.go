package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func TestAgentModelScanAndConfirmedConnect(t *testing.T) {
	e := newEnv(t, nil)
	s := e.srv
	oldNode, oldSession := agentNodeCall, agentNodeSessionCall
	agentNodeSessionCall = nil
	t.Cleanup(func() { agentNodeCall, agentNodeSessionCall = oldNode, oldSession })
	selected := "old"
	scans, changes := 0, 0
	agentNodeCall = func(user, method, path string, body []byte) (int, []byte) {
		reply := func(v any) (int, []byte) { b, _ := json.Marshal(v); return 200, b }
		switch path {
		case "/v1/models/scan":
			scans++
			return reply(map[string]any{"servers": []aaFound{{Name: "llama.cpp", Endpoint: "http://127.0.0.1:8080", Prefix: "/v1", Models: []string{"test-model"}}}})
		case "/v1/models/engines/config":
			if method == "POST" {
				var p struct{ Selected string }
				_ = json.Unmarshal(body, &p)
				selected = p.Selected
				changes++
			}
			return reply(map[string]any{"selected": selected})
		case "/v1/models/downloads":
			return reply(map[string]any{"downloads": []aaDownload{{ID: "d1", ModelID: "local-model", Name: "Local Model", Status: "verified"}}})
		case "/v1/models/scan/use":
			changes++
			selected = "found"
			return reply(aaFound{Name: "llama.cpp", Endpoint: "http://127.0.0.1:8080", EngineID: "found"})
		}
		return 404, []byte("{}")
	}
	owner := "u-owner"
	text, ok := s.aaRead(owner, agentActionCall{Action: "scan_models"})
	if !ok || !strings.Contains(text, "test-model") || !strings.Contains(text, "Local Model") || scans != 1 || changes != 0 {
		t.Fatalf("scan: %s scans=%d changes=%d", text, scans, changes)
	}
	c := agentActionCall{Action: "use_found_model_server", Args: map[string]any{"server": "test-model", "address": ""}}
	c.Args["previous_engine"] = "untrusted"
	plan := s.aaPlanChange(owner, "", "", &c)
	if plan.Problem != "" || !strings.Contains(plan.Summary, "test-model") || changes != 0 {
		t.Fatalf("plan: %+v changes=%d", plan, changes)
	}
	if c.Args["previous_engine"] != "old" {
		t.Fatalf("model supplied internal value was kept: %+v", c.Args)
	}
	_, undo, err := s.aaApply(owner, c.Action, c.Args)
	if err != nil || selected != "found" || undo == nil {
		t.Fatalf("apply: %v selected=%s undo=%v", err, selected, undo)
	}
	if _, _, err := s.aaApply(owner, "undo_model_action", undo); err != nil || selected != "old" {
		t.Fatalf("undo: %v selected=%s", err, selected)
	}

	limited := ""
	_ = s.view(func(db *store.DB) error {
		for id, u := range db.AllUsers() {
			if u.AccountType == model.Human && chatOnly(db, id) {
				limited = id
				return nil
			}
		}
		return nil
	})
	if limited == "" {
		t.Fatal("no limited user in test data")
	}
	before := scans
	text, _ = s.aaRead(limited, agentActionCall{Action: "scan_models"})
	if scans != before || !strings.Contains(text, "only for administrators") {
		t.Fatalf("limited user scanned: %s", text)
	}
	_, err = s.callAPI(s.putImageSettings, limited, "PUT", "/api/images/settings", nil, map[string]any{"image_quality": "best"})
	if err == nil || !strings.Contains(errText(err), "only for administrators") {
		t.Fatalf("limited user bypassed access gate: %v", err)
	}
}

func TestAgentModelSetupAndSettings(t *testing.T) {
	e := newEnv(t, nil)
	s := e.srv
	oldNode, oldSession := agentNodeCall, agentNodeSessionCall
	agentNodeSessionCall = nil
	t.Cleanup(func() { agentNodeCall, agentNodeSessionCall = oldNode, oldSession })
	var profiles []aaProfile
	selected := "old"
	mutations := 0
	agentNodeCall = func(user, method, path string, body []byte) (int, []byte) {
		reply := func(v any) (int, []byte) { b, _ := json.Marshal(v); return 200, b }
		if method == http.MethodPost {
			mutations++
		}
		switch path {
		case "/v1/models/engines/config":
			if method == http.MethodPost {
				var p struct{ Selected string }
				_ = json.Unmarshal(body, &p)
				selected = p.Selected
			}
			return reply(map[string]any{"selected": selected})
		case "/v1/models/downloads":
			return reply(map[string]any{"downloads": []aaDownload{{ID: "d1", ModelID: "local-model", Name: "Local Model", Status: "verified"}}})
		case "/v1/swarm/recommendations?limit=50":
			return reply(map[string]any{"recommendations": []aaRecommendation{{Model: aaModelEntry{ID: "new-model", Name: "New Model"}, Runnable: true}}})
		case "/v1/models/servers":
			return reply(aaServers{Profiles: profiles, Defaults: map[string]any{"context_size": float64(4096)}, EngineAvailable: true, SandboxAvailable: true})
		case "/v1/models/servers/save":
			var p aaProfile
			_ = json.Unmarshal(body, &p)
			p.ID, p.Status = "server-1", "stopped"
			profiles = []aaProfile{p}
			return reply(p)
		case "/v1/models/servers/start":
			profiles[0].Status = "running"
			return reply(map[string]any{})
		case "/v1/models/servers/stop":
			profiles[0].Status = "stopped"
			return reply(map[string]any{})
		}
		return 404, []byte("{}")
	}
	run := func(action string, args map[string]any) map[string]any {
		t.Helper()
		c := agentActionCall{Action: action, Args: args}
		before := mutations
		plan := s.aaPlanChange("u-owner", "", "", &c)
		if plan.Problem != "" || mutations != before {
			t.Fatalf("%s plan: %+v", action, plan)
		}
		_, undo, err := s.aaApply("u-owner", action, c.Args)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return undo
	}
	undo := run("setup_model_server", map[string]any{"model": "Local Model"})
	if selected != "server-1" || len(profiles) != 1 || profiles[0].Status != "running" {
		t.Fatalf("setup: selected=%s profiles=%+v", selected, profiles)
	}
	if _, _, err := s.aaApply("u-owner", "undo_model_action", undo); err != nil || selected != "old" || profiles[0].Status != "stopped" {
		t.Fatalf("undo setup: %v selected=%s profiles=%+v", err, selected, profiles)
	}
	undo = run("configure_model_server", map[string]any{"context_size": float64(8192)})
	if profiles[0].Settings["context_size"] != float64(8192) {
		t.Fatalf("configure: %+v", profiles[0].Settings)
	}
	if _, _, err := s.aaApply("u-owner", "undo_model_action", undo); err != nil || profiles[0].Settings["context_size"] != float64(4096) {
		t.Fatalf("undo configure: %v %+v", err, profiles[0].Settings)
	}
	before := mutations
	info := run("setup_model_server", map[string]any{"model": "New Model"})
	if info["_download_model"] != "new-model" || mutations != before {
		t.Fatalf("download must still require the person's approval: %+v", info)
	}
	c := agentActionCall{Action: "setup_model_server"}
	if plan := s.aaPlanChange("u-owner", "", "", &c); !strings.Contains(plan.Problem, "Which model") {
		t.Fatalf("unnamed model should ask: %+v", plan)
	}
	for _, q := range []string{"scan this computer for models", "set up a new model and server", "stop the model server"} {
		if !looksLikeAppRequest(q) {
			t.Errorf("%q should trigger app actions", q)
		}
	}
}

func TestAgentActionConfirmationIsSingleUse(t *testing.T) {
	e := newEnv(t, nil)
	s := e.srv
	rec := &agentActionRecord{ID: "aa-test", Action: "create_workspace", Args: map[string]any{"name": "Confirmed Space", "type": "blank"},
		Summary: "create a workspace", RequesterID: "u-owner", Model: "test"}
	err := s.update("u-owner", func(tx *tx) error {
		for _, g := range tx.db.GuildsOf("u-owner") {
			for _, c := range tx.db.ChannelsOf(g.ID) {
				if c.Kind == "text" {
					rec.ChannelID = c.ID
					break
				}
			}
			if rec.ChannelID != "" {
				break
			}
		}
		m := &model.Message{ID: tx.db.ID("m"), ChannelID: rec.ChannelID, AuthorID: "u-owner", Content: "Confirm?", CreatedAt: tx.db.NowISO()}
		rec.MessageID = m.ID
		args, _ := json.Marshal(rec)
		m.ToolCalls = []model.ToolCall{{ID: rec.ID, Name: agentActionCard, Args: string(args), Status: "confirm", RequesterID: "u-owner"}}
		tx.db.AddMessage(m)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(me, decision string) error {
		r := httptest.NewRequest("POST", "/api/agent-actions/aa-test/"+decision, strings.NewReader("{}"))
		r.SetPathValue("id", rec.ID)
		var err error
		if decision == "confirm" {
			_, err = s.confirmAgentAction(r, me)
		} else if decision == "cancel" {
			_, err = s.cancelAgentAction(r, me)
		}
		return err
	}
	if err := call("u-nobody", "confirm"); err == nil {
		t.Fatal("another person confirmed the card")
	}
	count := func() int {
		n := 0
		for _, w := range s.aaWorkspaces("u-owner") {
			if w.Name == "Confirmed Space" {
				n++
			}
		}
		return n
	}
	if count() != 0 {
		t.Fatal("workspace exists before confirmation")
	}
	if err := call("u-owner", "confirm"); err != nil || count() != 1 {
		t.Fatalf("confirm after recovery: %v count=%d", err, count())
	}
	if err := call("u-owner", "confirm"); err == nil || count() != 1 {
		t.Fatalf("second confirmation should fail: %v count=%d", err, count())
	}
}
