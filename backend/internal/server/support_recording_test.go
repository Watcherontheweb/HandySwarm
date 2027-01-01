package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/workers"
	"skeinworks/shim/pkg/bugreport"
)

func isolateSupportTest(t *testing.T) string {
	t.Helper()
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	supportInventory.RLock()
	old := supportInventory.fn
	supportInventory.RUnlock()
	SetSupportInventory(func(context.Context) []SupportMachine { return nil })
	t.Cleanup(func() {
		supportInventory.Lock()
		supportInventory.fn = old
		supportInventory.Unlock()
	})
	return cache
}

func TestSupportFollowupModelAndFallbacks(t *testing.T) {
	cases := []struct {
		name   string
		source string
		reason string
	}{
		{"working", "model", ""},
		{"vague", "model", ""},
		{"not configured", "fallback", "no_model"},
		{"empty endpoint", "fallback", "no_model"},
		{"unreachable", "fallback", "unreachable"},
		{"unauthorized", "fallback", "unauthorized"},
		{"chat unauthorized", "fallback", "unauthorized"},
		{"server error", "fallback", "error"},
		{"chat error", "fallback", "error"},
		{"timeout", "fallback", "timeout"},
		{"garbage", "fallback", "invalid"},
		{"external", "fallback", "no_model"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateSupportTest(t)
			var mu sync.Mutex
			var requests []map[string]any
			release := make(chan struct{})
			engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
					switch tc.name {
					case "unauthorized":
						http.Error(w, "unauthorized", 401)
						return
					case "server error":
						http.Error(w, "broken", 500)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte("{\"data\":[{\"id\":\"test-model\"}]}"))
					return
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions") {
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					mu.Lock()
					requests = append(requests, body)
					mu.Unlock()
					switch tc.name {
					case "chat unauthorized":
						http.Error(w, "unauthorized", 401)
						return
					case "chat error":
						http.Error(w, "broken", 500)
						return
					case "timeout":
						select {
						case <-r.Context().Done():
						case <-release:
						}
						return
					}
					answer := "garbage without any questions"
					if tc.source == "model" {
						answer = "[{\"kind\":\"steps\",\"question\":\"What did you do just before the window froze?\"}]"
					}
					if stream, _ := body["stream"].(bool); stream {
						w.Header().Set("Content-Type", "text/event-stream")
						b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": answer}, "finish_reason": "stop"}}})
						_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": answer}}}})
					return
				}
				http.NotFound(w, r)
			}))
			defer engine.Close()
			defer close(release)

			endpoint := workers.EngineEndpoint{Endpoint: engine.URL, Prefix: "/v1", APIKey: "private-model-key-for-test"}
			switch tc.name {
			case "empty endpoint":
				endpoint = workers.EngineEndpoint{}
			case "unreachable":
				closed := httptest.NewServer(http.NotFoundHandler())
				endpoint.Endpoint = closed.URL
				closed.Close()
			case "external":
				endpoint.Paid = true
			}
			e := newEnv(t, nil)
			if tc.name == "not configured" {
				e.srv.adapter = nil
			} else {
				e.srv.adapter = workers.NewRouter(workers.NewLLM(func() workers.EngineEndpoint { return endpoint }))
			}
			oldTimeout := supportFollowupTimeout
			if tc.name == "timeout" {
				supportFollowupTimeout = 400 * time.Millisecond
			}
			defer func() { supportFollowupTimeout = oldTimeout }()

			text := "Yesterday evening I opened the settings and the whole application crashed when I selected the display options twice."
			if tc.name == "vague" {
				text = "It crashed"
			}
			if r := e.do("POST", "/api/support/followups", map[string]any{"type": "bug", "what_happened": text}, reqOpt{}); r.status != 401 {
				t.Fatalf("anonymous follow-up: %d", r.status)
			}
			start := time.Now()
			r := e.do("POST", "/api/support/followups", map[string]any{"type": "bug", "what_happened": text, "language": "en"}, reqOpt{cookie: e.login("u-owner")})
			if r.status != 200 {
				t.Fatalf("follow-ups: %d %s", r.status, r.body)
			}
			var got supportFollowupReply
			r.json(t, &got)
			if got.Source != tc.source || got.Reason != tc.reason {
				t.Fatalf("got %s, want source=%s reason=%s", r.body, tc.source, tc.reason)
			}
			if len(got.Questions) == 0 || got.Category != "crash" {
				t.Fatalf("missing questions or category: %s", r.body)
			}
			if strings.Contains(string(r.body), "private-model-key-for-test") || strings.Contains(string(r.body), "127.0.0.1") {
				t.Fatalf("diagnostic leaked private connection information: %s", r.body)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.source == "model" {
				if len(requests) != 1 {
					t.Fatalf("model requests: %d", len(requests))
				}
				if requests[0]["max_tokens"] != float64(300) {
					t.Errorf("token limit: %v", requests[0]["max_tokens"])
				}
				if tc.name == "vague" && len(got.Questions) < 3 {
					t.Errorf("vague report did not get more detailed questions: %s", r.body)
				}
			} else {
				if got.ModelDiagnostics == "" {
					t.Error("fallback has no model diagnostics")
				}
				if got.Questions[0].Question != "Did the whole app close, or did it freeze and stay open?" {
					t.Errorf("fallback did not use crash questions: %s", r.body)
				}
			}
			if (tc.name == "external" || tc.name == "not configured") && len(requests) != 0 {
				t.Error("unexpected model request")
			}
			if tc.name == "timeout" && time.Since(start) > 5*time.Second {
				t.Errorf("timeout took %s", time.Since(start))
			}
		})
	}
}

func TestSupportFallbackCategoriesBranch(t *testing.T) {
	for text, want := range map[string]string{
		"Installation failed":             "install-setup",
		"Ollama won't connect":            "model-connection",
		"Everything is very slow":         "slow",
		"The app crashed":                 "crash",
		"The button overlaps":             "ui",
		"Pairing another computer failed": "pairing",
		"No reply in chat":                "chat",
		"Something unusual happened":      "other",
	} {
		if got := bugreport.Categorize(text); got != want {
			t.Errorf("%q: category %s, want %s", text, got, want)
		}
	}
	for _, category := range []string{"install-setup", "model-connection", "slow", "crash", "ui", "pairing", "chat", "other"} {
		for _, vague := range []bool{false, true} {
			for _, reason := range []string{"no_model", "unreachable", "unauthorized", "timeout", "error", "invalid"} {
				qs := supportFallbackQuestions(category, "bug", vague, reason)
				byID := map[string]supportQuestion{}
				for _, q := range qs {
					if _, dup := byID[q.ID]; dup {
						t.Fatalf("duplicate question %s", q.ID)
					}
					byID[q.ID] = q
				}
				paths := map[string]bool{}
				var walk func(id string, path []string)
				walk = func(id string, path []string) {
					if id == "" {
						if len(path) < 2 || len(path) > 5 {
							t.Errorf("%s vague=%t %s: path length %d: %v", category, vague, reason, len(path), path)
						}
						if reason != "invalid" && category != "model-connection" {
							found := false
							for _, p := range path {
								found = found || strings.HasPrefix(p, "model") && (p == "model" || p == "model-final")
							}
							if !found {
								t.Errorf("%s vague=%t %s: model question missing: %v", category, vague, reason, path)
							}
						}
						paths[strings.Join(path, ">")] = true
						return
					}
					q, ok := byID[id]
					if !ok {
						t.Fatalf("%s: missing question %s", category, id)
					}
					if len(path) > 10 {
						t.Fatalf("%s: question loop", category)
					}
					next := append(append([]string(nil), path...), id)
					walk(q.Next, next)
					for _, b := range q.Branches {
						walk(b, next)
					}
				}
				walk(qs[0].ID, nil)
				if len(paths) < 2 {
					t.Errorf("%s vague=%t %s: no branching", category, vague, reason)
				}
			}
		}
	}
}

func TestSupportRecordingAndAutomaticDetails(t *testing.T) {
	cache := isolateSupportTest(t)
	e := newEnv(t, nil)
	owner, other := e.login("u-owner"), e.login("u-ym")
	call := func(cookie, action string) bugreport.Recording {
		t.Helper()
		r := e.do("POST", "/api/support/recording", map[string]any{"action": action}, reqOpt{cookie: cookie})
		if r.status != 200 {
			t.Fatalf("%s recording: %d %s", action, r.status, r.body)
		}
		var out bugreport.Recording
		r.json(t, &out)
		return out
	}
	t.Cleanup(func() {
		ownerID := supportOwner(e.srv, "u-owner")
		bugreport.GetRecording(ownerID, "discard")
	})
	if r := e.do("POST", "/api/support/recording", map[string]any{"action": "start"}, reqOpt{}); r.status != 401 {
		t.Fatalf("anonymous recording: %d", r.status)
	}
	if call(owner, "status").Active {
		t.Fatal("recording started by itself")
	}
	bugreport.Debug("test", "before detailed recording")
	dir := filepath.Join(cache, "SkeinWorks")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	desktop := filepath.Join(dir, "desktop-node.log")
	if err := os.WriteFile(desktop, []byte("desktop warning: earlier desktop problem\n"), 0600); err != nil {
		t.Fatal(err)
	}
	started := call(owner, "start")
	if !started.Active || started.Remaining < 14*60 || started.Remaining > 15*60 {
		t.Fatalf("start: %+v", started)
	}
	bugreport.Debug("routing", "chose test route; token=recording-secret")
	f, err := os.OpenFile(desktop, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("desktop: window restored during recording\n")
	_ = f.Close()

	if got := call(other, "status"); got.Log != "" || got.Active {
		t.Fatalf("another user can read recording: %+v", got)
	}
	if r := e.do("POST", "/api/support/recording", map[string]any{"action": "start"}, reqOpt{cookie: other}); r.status != 409 {
		t.Fatalf("another user started recording: %d %s", r.status, r.body)
	}
	remote := e.do("POST", "/api/support/recording", map[string]any{"action": "status"}, reqOpt{cookie: owner, headers: map[string]string{"X-Forwarded-For": "198.51.100.10"}})
	var remoteOut bugreport.Recording
	remote.json(t, &remoteOut)
	if remoteOut.Log != "" || remoteOut.Active {
		t.Fatalf("remote request read host recording: %s", remote.body)
	}

	stopped := call(owner, "stop")
	if stopped.Active || bugreport.RecordingEnabled() {
		t.Fatal("recording did not stop")
	}
	for _, want := range []string{"chose test route", "window restored during recording"} {
		if !strings.Contains(stopped.Log, want) {
			t.Errorf("recorded log missing %q: %s", want, stopped.Log)
		}
	}
	for _, bad := range []string{"recording-secret", "before detailed recording"} {
		if strings.Contains(stopped.Log, bad) {
			t.Errorf("recorded log contains %q", bad)
		}
	}
	bugreport.Debug("test", "after stopping recording")
	if strings.Contains(call(owner, "status").Log, "after stopping recording") {
		t.Error("detailed logging continued after stop")
	}
	call(owner, "discard")
	if call(owner, "status").Log != "" {
		t.Error("discard kept recording")
	}

	SetSupportInventory(func(context.Context) []SupportMachine {
		return []SupportMachine{{Kind: "Paired computer", Model: "test-model", Status: "connected", Detail: "address 198.51.100.23"}}
	})
	bugreport.Problem("model server", "automatic diagnostic test error")
	r := e.do("POST", "/api/support/preview", map[string]any{
		"type": "bug", "what_happened": "The app crashed", "include_log": true,
		"client_log":      "error: frontend diagnostic test",
		"screen":          "Screen: /settings\nSettings tab: models\nError shown: token=screen-secret",
		"client_settings": "Language: en",
	}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("preview: %d %s", r.status, r.body)
	}
	var preview struct{ Report bugreport.Report }
	r.json(t, &preview)
	p := preview.Report
	for name, pair := range map[string][2]string{
		"screen":       {p.Screen, "Settings tab: models"},
		"cpu":          {p.Environment, "CPU:"},
		"ram":          {p.Environment, "RAM:"},
		"vram":         {p.Environment, "GPU/VRAM:"},
		"build":        {p.Environment, "Build:"},
		"machine":      {p.Machines, "Paired computer: connected"},
		"settings":     {p.Settings, "Language: en"},
		"model log":    {p.Log, "automatic diagnostic test error"},
		"frontend log": {p.Log, "frontend diagnostic test"},
		"desktop log":  {p.Log, "earlier desktop problem"},
		"category":     {p.Category, "crash"},
	} {
		if !strings.Contains(pair[0], pair[1]) {
			t.Errorf("%s missing %q: %q", name, pair[1], pair[0])
		}
	}
	if strings.Contains(string(r.body), "screen-secret") || strings.Contains(string(r.body), "198.51.100.23") {
		t.Errorf("preview leaked private data: %s", r.body)
	}

	r = e.do("POST", "/api/support/preview", map[string]any{
		"type": "bug", "what_happened": "The app crashed", "details": map[string]any{},
		"followups": []bugreport.Followup{{Kind: "steps", Question: "What did you do?", Answer: "Opened settings; password=answer-secret"}},
	}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("excluded preview: %d %s", r.status, r.body)
	}
	preview.Report = bugreport.Report{}
	r.json(t, &preview)
	p = preview.Report
	if p.Screen != "" || p.Environment != "" || p.Machines != "" || p.Settings != "" {
		t.Errorf("excluded details were restored: %+v", p)
	}
	if len(p.Followups) != 1 || strings.Contains(p.Followups[0].Answer, "answer-secret") {
		t.Errorf("follow-up answers: %+v", p.Followups)
	}
}
