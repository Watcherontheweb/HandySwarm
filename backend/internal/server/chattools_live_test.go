package server

import (
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// TestLiveChatToolsRealModel runs the real chat path against a temporary
// local model server named by HS_LIVE_MODEL_URL.
func TestLiveChatToolsRealModel(t *testing.T) {
	base := os.Getenv("HS_LIVE_MODEL_URL")
	if base == "" {
		t.Skip("no temporary model server")
	}
	target, _ := url.Parse(base)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var bodies []string
	var mu = make(chan struct{}, 1)
	mu <- struct{}{}
	srv := httptestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/chat/completions") {
			b, _ := ioReadAll(r)
			<-mu
			bodies = append(bodies, string(b))
			mu <- struct{}{}
			r.Body = ioNopCloser(b)
		}
		proxy.ServeHTTP(w, r)
	}))
	direct := workers.NewLLM(func() workers.EngineEndpoint {
		return workers.EngineEndpoint{ID: "llama.cpp", Endpoint: srv, Prefix: "/v1"}
	})
	state := t.TempDir()
	e := newEnv(t, func(o *Options) {
		o.Adapter, o.AgentReplies, o.BotProfilesPath = direct, true, filepath.Join(state, "bot-profiles.json")
	})
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "Filer")
	wantStatus(t, e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"tools_enabled": true}, reqOpt{cookie: c}), 200, "")
	dir := filepath.Join(state, "bot-workspaces", bot.ID)
	if err := ctMkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := ctWriteFile(filepath.Join(dir, "notes.txt"), "The secret word is marigold.\n"); err != nil {
		t.Fatal(err)
	}

	answer := func(ch string) string {
		deadline := time.Now().Add(4 * time.Minute)
		for time.Now().Before(deadline) {
			var jobs []model.Job
			r := e.do("GET", "/api/jobs", nil, reqOpt{cookie: c})
			_ = json.Unmarshal(r.body, &jobs)
			done := false
			for _, j := range jobs {
				if j.ChannelID == ch && model.JobTerminal(j.Status) {
					done = true
				}
			}
			if done {
				r := e.do("GET", "/api/channels/"+ch+"/messages", nil, reqOpt{cookie: c})
				return string(r.body)
			}
			time.Sleep(500 * time.Millisecond)
		}
		return "(timeout)"
	}

	ch := dmBot(t, e, c, bot.ID, "List the files in your folder, then read notes.txt and tell me the secret word in it.")
	msgs := answer(ch)
	_ = e.srv.view(func(db *store.DB) error {
		for _, j := range db.Ready("u-owner").Jobs {
			t.Logf("local job %s status=%s kind=%s calls=%d output=%q", j.ID, j.Status, j.Kind, len(j.ToolCalls), j.Output)
		}
		return nil
	})
	t.Logf("read turn messages: %s", msgs)
	if !strings.Contains(msgs, "marigold") {
		t.Errorf("answer did not use the file")
	}
		var jobs []model.Job
		e.do("GET", "/api/jobs", nil, reqOpt{cookie: c}).json(t, &jobs)
		seen := map[string]string{}
		for _, j := range jobs {
			for _, tc := range j.ToolCalls {
				seen[tc.Name] = tc.Status
				t.Logf("job %s call %s status=%s preview=%q", j.ID, tc.Name, tc.Status, tc.ActionPreview)
			}
		}
		if seen["read_file"] != "finished" {
			t.Errorf("read_file call not recorded as finished: %v", seen)
		}

	var before []model.Job
	e.do("GET", "/api/jobs", nil, reqOpt{cookie: c}).json(t, &before)
	ch2 := dmBot(t, e, c, bot.ID, "Create a new file called out.txt containing the word hello, using the write_file tool.")
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		var jobs []model.Job
		e.do("GET", "/api/jobs", nil, reqOpt{cookie: c}).json(t, &jobs)
		n := 0
		for _, j := range jobs {
			if j.ChannelID == ch2 && model.JobTerminal(j.Status) {
				n++
			}
		}
		if n >= 2 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	msgs = string(e.do("GET", "/api/channels/"+ch2+"/messages", nil, reqOpt{cookie: c}).body)
	_ = before
	t.Logf("write turn messages: %s", msgs)
	if _, err := ctStatFile(filepath.Join(dir, "out.txt")); err == nil {
		t.Errorf("write ran without approval")
	}
	_ = e.db.View(func(db *store.DB) error {
		for _, row := range db.ChatToolAuditAll() {
			t.Logf("audit %s tool=%s outcome=%s reason=%s", row.Kind, row.Tool, row.Outcome, row.Reason)
		}
		return nil
	})
	<-mu
	for i, b := range bodies {
		t.Logf("request %d tools=%v", i+1, strings.Contains(b, `"tools"`))
	}
	mu <- struct{}{}
}
