package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/workers"
)

type stubEngine struct {
	mu     sync.Mutex
	bodies [][]byte
	srv    *httptest.Server
	// reply decides the SSE body for the n-th chat request (1-based).
	reply func(n int, body []byte) string
	supportsTools bool
}

func newStubEngine(t *testing.T, supports bool, reply func(n int, body []byte) string) *stubEngine {
	s := &stubEngine{reply: reply, supportsTools: supports}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/props":
			_, _ = w.Write([]byte(`{"chat_template_caps":{"supports_tools":` + map[bool]string{true: "true", false: "false"}[s.supportsTools] + `}}`))
		case strings.HasSuffix(r.URL.Path, "/models"):
			_, _ = w.Write([]byte(`{"data":[{"id":"stub-model"}]}`))
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			b, _ := io.ReadAll(r.Body)
			s.mu.Lock()
			s.bodies = append(s.bodies, b)
			n := len(s.bodies)
			s.mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(s.reply(n, b)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubEngine) chatBodies() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.bodies...)
}

func sseText(text string) string {
	b, _ := json.Marshal(text)
	return "data: {\"choices\":[{\"delta\":{\"content\":" + string(b) + "}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
}

func sseCall(id, name, args string) string {
	a, _ := json.Marshal(args)
	return "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"" + id + "\",\"type\":\"function\",\"function\":{\"name\":\"" + name + "\",\"arguments\":" + string(a) + "}}]}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n"
}

func chatEnv(t *testing.T, eng *stubEngine, profiles string) *env {
	direct := workers.NewLLM(func() workers.EngineEndpoint {
		return workers.EngineEndpoint{ID: "llama.cpp", Endpoint: eng.srv.URL, Prefix: "/v1"}
	})
	return newEnv(t, func(o *Options) { o.Adapter = direct; o.BotProfilesPath = profiles; o.AgentReplies = true })
}

func makeBot(t *testing.T, e *env, c, name string) model.User {
	t.Helper()
	var u model.User
	r := e.do("POST", "/api/agents", map[string]any{"display_name": name}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &u)
	return u
}

func dmBot(t *testing.T, e *env, c, botID, text string) string {
	t.Helper()
	var ch model.Channel
	r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": botID}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &ch)
	wantStatus(t, e.do("POST", "/api/channels/"+ch.ID+"/messages", map[string]string{"content": text}, reqOpt{cookie: c}), 200, "")
	return ch.ID
}

func waitBodies(t *testing.T, eng *stubEngine, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if b := eng.chatBodies(); len(b) >= n {
			return b
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("engine saw %d requests, want %d", len(eng.chatBodies()), n)
	return nil
}

// TestChatToolsOffRequestIsUnchanged: with tools off (the default) the
// request sent to the model is the same whether or not the bot has a
// profile, and it carries no tools.
func TestChatToolsOffRequestIsUnchanged(t *testing.T) {
	run := func(explicitOff bool) string {
		eng := newStubEngine(t, true, func(int, []byte) string { return sseText("hello there") })
		e := chatEnv(t, eng, filepath.Join(t.TempDir(), "bot-profiles.json"))
		c := e.login("u-owner")
		bot := makeBot(t, e, c, "Plain")
		var ch model.Channel
		r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot.ID}, reqOpt{cookie: c})
		wantStatus(t, r, 200, "")
		r.json(t, &ch)
		time.Sleep(600 * time.Millisecond) // let the bot's greeting land first
		if explicitOff {
			wantStatus(t, e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"tools_enabled": false}, reqOpt{cookie: c}), 200, "")
		}
		wantStatus(t, e.do("POST", "/api/channels/"+ch.ID+"/messages", map[string]string{"content": "hi bot"}, reqOpt{cookie: c}), 200, "")
		return string(waitBodies(t, eng, 1)[0])
	}
	b, b2 := run(false), run(true)
	if strings.Contains(b, `"tools"`) || strings.Contains(b, "tool_choice") {
		t.Fatalf("tools sent while tools are off: %s", b)
	}
	if b != b2 {
		t.Fatalf("request changed after tools off:\n%s\n%s", b, b2)
	}
}

func TestChatToolsSwitchPermissions(t *testing.T) {
	eng := newStubEngine(t, true, func(int, []byte) string { return sseText("ok") })
	e := chatEnv(t, eng, filepath.Join(t.TempDir(), "bot-profiles.json"))
	owner := e.login("u-owner")
	bot := makeBot(t, e, owner, "Helper")
	var out model.User
	r := e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"tools_enabled": true}, reqOpt{cookie: owner})
	wantStatus(t, r, 200, "")
	r.json(t, &out)
	if out.Agent == nil || !out.Agent.ToolsEnabled {
		t.Fatalf("owner could not enable tools: %+v", out.Agent)
	}
	for _, who := range []string{"u-ym", "u-miss"} {
		c := e.login(who)
		r := e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"tools_enabled": false}, reqOpt{cookie: c})
		if r.status != 403 && r.status != 404 {
			t.Errorf("%s changed tools: status %d", who, r.status)
		}
		r = e.do("POST", "/api/agents/"+bot.ID+"/unpause", nil, reqOpt{cookie: c})
		if r.status != 403 && r.status != 404 {
			t.Errorf("%s unpaused: status %d", who, r.status)
		}
	}
	wantStatus(t, e.do("POST", "/api/agents/"+bot.ID+"/unpause", nil, reqOpt{cookie: owner}), 200, "")
	var caps map[string]any
	r = e.do("GET", "/api/tools/capabilities", nil, reqOpt{cookie: owner})
	wantStatus(t, r, 200, "")
	r.json(t, &caps)
	if _, ok := caps["commands_available"]; !ok {
		t.Fatalf("capabilities = %v", caps)
	}
	if m, _ := e.srv.botProfiles.Get(bot.ID); !m.ToolsEnabled {
		t.Fatal("tools switch was changed by someone not allowed")
	}
}

// TestChatToolsOnReadsAndWriteStopsAtApproval: with tools on, the bot lists
// and reads a file in its folder, and a write is refused while approvals
// are not connected.
func TestChatToolsOnReadsAndWriteStopsAtApproval(t *testing.T) {
	eng := newStubEngine(t, true, func(n int, body []byte) string {
		switch n {
		case 1:
			return sseCall("c1", "list_dir", `{"path":"."}`)
		case 2:
			return sseCall("c2", "read_file", `{"path":"notes.txt"}`)
		case 3:
			return sseCall("c3", "write_file", `{"path":"out.txt","content":"changed"}`)
		default:
			return sseText("The note says blue.")
		}
	})
	state := t.TempDir()
	e := chatEnv(t, eng, filepath.Join(state, "bot-profiles.json"))
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "Reader")
	wantStatus(t, e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"tools_enabled": true}, reqOpt{cookie: c}), 200, "")
	dir := filepath.Join(state, "bot-workspaces", bot.ID)
	if err := ctMkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := ctWriteFile(filepath.Join(dir, "notes.txt"), "the colour is blue\n"); err != nil {
		t.Fatal(err)
	}
	ch := dmBot(t, e, c, bot.ID, "What does notes.txt say?")
	bodies := waitBodies(t, eng, 4)
	if !strings.Contains(string(bodies[0]), `"tools"`) {
		t.Fatalf("tools not offered: %s", bodies[0])
	}
	if !strings.Contains(string(bodies[2]), "notes.txt") || !strings.Contains(string(bodies[2]), "blue") {
		t.Fatalf("read result not returned to model: %s", bodies[2])
	}
	if !strings.Contains(string(bodies[3]), "denied") && !strings.Contains(string(bodies[3]), "ERROR") {
		t.Fatalf("write was not refused: %s", bodies[3])
	}
	if _, err := ctStatFile(filepath.Join(dir, "out.txt")); err == nil {
		t.Fatal("write ran without approval")
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var msgs []messageRow
		r := e.do("GET", "/api/channels/"+ch+"/messages", nil, reqOpt{cookie: c})
		_ = json.Unmarshal(r.body, &msgs)
		if strings.Contains(string(r.body), "The note says blue.") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("answer not posted")
}
