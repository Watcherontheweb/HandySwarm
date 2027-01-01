package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/workers"
)

func TestAgents_CreateAndChangeWhichAgentAnswersAndOwnLine(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")

	var coder model.User
	r := e.do("POST", "/api/agents", map[string]any{"display_name": "Forge", "agent_software": "opencode", "own_line": true}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &coder)
	if coder.Agent.AgentSoftware != "opencode" || !coder.Agent.OwnLine {
		t.Fatalf("created bot = %+v", coder.Agent)
	}
	var helper model.User
	r = e.do("POST", "/api/agents", map[string]any{"display_name": "Alfred", "agent_software": "Hermes"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &helper)
	if helper.Agent.AgentSoftware != "hermes" || helper.Agent.OwnLine {
		t.Fatalf("created bot = %+v", helper.Agent)
	}
	// a bot made the old way still answers directly
	var plain model.User
	r = e.do("POST", "/api/agents", map[string]any{"display_name": "Plain"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &plain)
	if plain.Agent.AgentSoftware != "" || plain.Agent.OwnLine {
		t.Fatalf("plain bot = %+v", plain.Agent)
	}

	wantStatus(t, e.do("POST", "/api/agents", map[string]any{"display_name": "X", "agent_software": "skynet"}, reqOpt{cookie: c}), 400, "Unknown agent choice")
	wantStatus(t, e.do("POST", "/api/agents", map[string]any{"display_name": "X", "agent_software": "hermes", "own_line": true}, reqOpt{cookie: c}), 400, "reserved line")

	// Hermes can't hold a reserved line; asking for one is refused and nothing changes
	wantStatus(t, e.do("PATCH", "/api/agents/"+helper.ID, map[string]any{"own_line": true}, reqOpt{cookie: c}), 400, "reserved line")
	// switching the coder to Hermes quietly gives its line back
	var upd model.User
	r = e.do("PATCH", "/api/agents/"+coder.ID, map[string]any{"agent_software": "hermes"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &upd)
	if upd.Agent.AgentSoftware != "hermes" || upd.Agent.OwnLine {
		t.Fatalf("after switch = %+v", upd.Agent)
	}
	// and back to direct with its own line again
	r = e.do("PATCH", "/api/agents/"+coder.ID, map[string]any{"agent_software": "direct", "own_line": true}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	upd = model.User{}
	r.json(t, &upd)
	if upd.Agent.AgentSoftware != "" || !upd.Agent.OwnLine {
		t.Fatalf("after switch back = %+v", upd.Agent)
	}
	wantStatus(t, e.do("PATCH", "/api/agents/"+coder.ID, map[string]any{"agent_software": "nope"}, reqOpt{cookie: c}), 400, "Unknown agent choice")

	// the choice comes back in the workspace data the app loads
	var ready model.ReadyPayload
	r = e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &ready)
	seen := map[string]*model.AgentInfo{}
	for _, u := range ready.Users {
		if u.Agent != nil {
			seen[u.ID] = u.Agent
		}
	}
	if seen[coder.ID] == nil || !seen[coder.ID].OwnLine || seen[helper.ID] == nil || seen[helper.ID].AgentSoftware != "hermes" {
		t.Fatalf("ready payload lost the choice: coder=%+v helper=%+v", seen[coder.ID], seen[helper.ID])
	}
}

func TestJobs_BotChatCarriesItsAgentAndLine(t *testing.T) {
	e, rec := newJobEnv(t, workers.NewLocal(0.01), nil)
	c := e.login("u-owner")
	mk := func(name string, body map[string]any) model.User {
		body["display_name"] = name
		var u model.User
		r := e.do("POST", "/api/agents", body, reqOpt{cookie: c})
		wantStatus(t, r, 200, "")
		r.json(t, &u)
		return u
	}
	coder := mk("Forge", map[string]any{"agent_software": "opencode", "own_line": true})
	helper := mk("Alfred", map[string]any{"agent_software": "hermes"})
	say := func(bot model.User, text string) {
		var ch model.Channel
		r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot.ID}, reqOpt{cookie: c})
		wantStatus(t, r, 200, "")
		r.json(t, &ch)
		wantStatus(t, e.do("POST", "/api/channels/"+ch.ID+"/messages", map[string]string{"content": text}, reqOpt{cookie: c}), 200, "")
	}
	say(coder, "hello coder")
	say(helper, "hello helper")
	deadline := time.Now().Add(10 * time.Second)
	for len(rec.sent()) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	byAgent := map[string]workers.JobRequest{}
	for _, q := range rec.sent() {
		byAgent[q.AgentID] = q
	}
	if q := byAgent[coder.ID]; q.AgentSoftware != "opencode" || !q.OwnLine || q.LineRank != 0 || q.LineBots != 1 {
		t.Fatalf("coder job = %+v", q)
	}
	if q := byAgent[helper.ID]; q.AgentSoftware != "hermes" || q.OwnLine || q.LineBots != 1 {
		t.Fatalf("helper job = %+v", q)
	}
}

func TestAgentLinksAndLines_ReportConnectionsAndLines(t *testing.T) {
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/props" {
			_, _ = w.Write([]byte(`{"total_slots":2}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer engine.Close()
	direct := workers.NewLLM(func() workers.EngineEndpoint {
		return workers.EngineEndpoint{ID: "llama.cpp", Endpoint: engine.URL, Prefix: "/v1"}
	})
	router := workers.NewRouter(direct)
	router.Add(workers.AgentHermes, workers.NewHermesHTTP(""))
	router.Add(workers.AgentOpenClaw, workers.OpenClawStub{})
	e := newEnv(t, func(o *Options) { o.Adapter = router })
	c := e.login("u-owner")

	var links struct {
		Agents []workers.AgentStatus `json:"agents"`
	}
	r := e.do("GET", "/api/agent-links", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &links)
	ids := []string{}
	for _, a := range links.Agents {
		ids = append(ids, a.ID)
	}
	if strings.Join(ids, ",") != "direct,hermes,opencode,openclaw" {
		t.Fatalf("agents = %v", ids)
	}
	for _, a := range links.Agents {
		if a.ID == "openclaw" && a.Connected {
			t.Fatal("OpenClaw must not read as connected")
		}
	}
	wantStatus(t, e.do("PUT", "/api/agent-links/hermes", map[string]string{"address": "http://example.com:8642"}, reqOpt{cookie: c}), 400, "home network")
	wantStatus(t, e.do("PUT", "/api/agent-links/hermes", map[string]string{"address": "http://127.0.0.1:9", "api_key": "super-secret-key-1234"}, reqOpt{cookie: c}), 200, "")
	r = e.do("GET", "/api/agent-links", nil, reqOpt{cookie: c})
	if strings.Contains(string(r.body), "super-secret-key-1234") {
		t.Fatal("the key must never be sent back")
	}
	wantStatus(t, e.do("PUT", "/api/agent-links/direct", map[string]string{"address": "x"}, reqOpt{cookie: c}), 404, "Unknown agent")

	// one own-line bot on a two-line server gets line 0 and the other line stays shared
	wantStatus(t, e.do("POST", "/api/agents", map[string]any{"display_name": "Forge", "own_line": true}, reqOpt{cookie: c}), 200, "")
	var st workers.LineStatus
	r = e.do("GET", "/api/lines", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &st)
	if !st.Supported || st.TotalLines != 2 || len(st.OwnLineBots) != 1 || st.OwnLineBots[0].State != "own" || st.OwnLineBots[0].Slot != 0 || len(st.SharedLines) != 1 || st.SharedLines[0] != 1 {
		t.Fatalf("lines = %+v", st)
	}
	wantStatus(t, e.do("GET", "/api/lines", nil, reqOpt{}), 401, "")
	_ = context.Background()
}
