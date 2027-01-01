package workers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeEngine is a llama.cpp-shaped server: it reports its line count and records every chat body.
type fakeEngine struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
}

func newFakeEngine(t *testing.T, lines int) *fakeEngine {
	t.Helper()
	f := &fakeEngine{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/props":
			if lines == 0 {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"total_slots":%d,"default_generation_settings":{"n_ctx":65536}}`, lines)
		case "/v1/models":
			fmt.Fprint(w, `{"data":[{"id":"test-model"}]}`)
		case "/v1/chat/completions":
			raw, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			f.mu.Lock()
			f.bodies = append(f.bodies, m)
			f.mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"ok"}}]}`)
			fmt.Fprintln(w, "data: [DONE]")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeEngine) slots() []any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []any
	for _, b := range f.bodies {
		out = append(out, b["id_slot"])
	}
	return out
}

func (f *fakeEngine) ep() EngineEndpoint {
	return EngineEndpoint{ID: "llama.cpp", Endpoint: f.URL, Prefix: "/v1"}
}

func drain(t *testing.T, ch <-chan Event) (text string, terminal Event) {
	t.Helper()
	var b strings.Builder
	timeout := time.After(15 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return b.String(), terminal
			}
			if ev.Type == EvChunk {
				b.WriteString(ev.Text)
			}
			if ev.Terminal() {
				terminal = ev
			}
		case <-timeout:
			t.Fatal("stream did not finish")
		}
	}
}

func TestLines_ShareByDefaultAndReserveWhenAsked(t *testing.T) {
	eng := newFakeEngine(t, 3)
	l := NewLines()
	ctx := context.Background()

	// nobody asked for an own line: the server decides
	if s, rel := l.Pick(ctx, eng.ep(), JobRequest{}); s != -1 {
		t.Fatalf("default pick = %d, want -1", s)
	} else {
		rel()
	}
	// one own-line bot on a 3-line server: it gets line 0, everyone else shares lines 1 and 2
	own, relOwn := l.Pick(ctx, eng.ep(), JobRequest{OwnLine: true, LineRank: 0, LineBots: 1})
	if own != 0 {
		t.Fatalf("own-line pick = %d, want 0", own)
	}
	a, relA := l.Pick(ctx, eng.ep(), JobRequest{LineBots: 1})
	b, relB := l.Pick(ctx, eng.ep(), JobRequest{LineBots: 1})
	if a == 0 || b == 0 || a == b {
		t.Fatalf("shared bots got lines %d and %d; want two different lines other than 0", a, b)
	}
	relOwn()
	relA()
	relB()
}

func TestLines_NeverReserveEveryLine(t *testing.T) {
	eng := newFakeEngine(t, 2)
	l := NewLines()
	ctx := context.Background()
	// two own-line bots, two lines: only one can be reserved, the other falls back to the shared line
	s0, _ := l.Pick(ctx, eng.ep(), JobRequest{OwnLine: true, LineRank: 0, LineBots: 2})
	s1, _ := l.Pick(ctx, eng.ep(), JobRequest{OwnLine: true, LineRank: 1, LineBots: 2})
	if s0 != 0 || s1 != 1 {
		t.Fatalf("lines = %d,%d; want 0 reserved and 1 shared", s0, s1)
	}
	st := l.Status(ctx, eng.ep(), []string{"b", "a"})
	if st.TotalLines != 2 || len(st.OwnLineBots) != 2 || st.OwnLineBots[0].BotID != "a" || st.OwnLineBots[0].State != "own" || st.OwnLineBots[1].State != "waiting" {
		t.Fatalf("status = %+v", st)
	}
}

func TestLines_OneLineOrUnknownServerMeansSharing(t *testing.T) {
	ctx := context.Background()
	for _, lines := range []int{1, 0} {
		eng := newFakeEngine(t, lines)
		l := NewLines()
		if s, _ := l.Pick(ctx, eng.ep(), JobRequest{OwnLine: true, LineRank: 0, LineBots: 1}); s != -1 {
			t.Fatalf("%d-line server: pick = %d, want -1", lines, s)
		}
		st := l.Status(ctx, eng.ep(), []string{"a"})
		if st.OwnLineBots[0].State != "waiting" || st.Note == "" {
			t.Fatalf("%d-line status = %+v", lines, st)
		}
	}
}

func TestLLM_OwnLineBotSendsItsLineToTheServer(t *testing.T) {
	eng := newFakeEngine(t, 2)
	a := NewLLM(func() EngineEndpoint { return eng.ep() })
	ch, err := a.Dispatch(context.Background(), JobRequest{JobID: "j1", AgentName: "Nova", Prompt: "hi", OwnLine: true, LineRank: 0, LineBots: 1})
	if err != nil {
		t.Fatal(err)
	}
	if text, term := drain(t, ch); text != "ok" || term.Type != EvDone {
		t.Fatalf("text %q terminal %+v", text, term)
	}
	ch2, _ := a.Dispatch(context.Background(), JobRequest{JobID: "j2", AgentName: "Atlas", Prompt: "hi"})
	drain(t, ch2)
	ch3, _ := a.Dispatch(context.Background(), JobRequest{JobID: "j3", AgentName: "Sage", Prompt: "hi", LineBots: 1})
	drain(t, ch3)
	got := eng.slots()
	if len(got) != 3 || got[0] != float64(0) || got[1] != nil || got[2] != float64(1) {
		t.Fatalf("id_slot sent = %v; want [0 <none> 1]", got)
	}
}

func TestRouter_SendsEachBotToItsAgent(t *testing.T) {
	eng := newFakeEngine(t, 1)
	direct := NewLLM(func() EngineEndpoint { return eng.ep() })
	r := NewRouter(direct)
	r.Add(AgentOpenClaw, OpenClawStub{})

	ch, err := r.Dispatch(context.Background(), JobRequest{JobID: "d", Prompt: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if text, term := drain(t, ch); text != "ok" || term.Type != EvDone {
		t.Fatalf("direct: %q %+v", text, term)
	}
	ch, _ = r.Dispatch(context.Background(), JobRequest{JobID: "c", Prompt: "hi", AgentSoftware: AgentOpenClaw})
	text, term := drain(t, ch)
	if term.Type != EvFailed || !strings.Contains(text, "OpenClaw") {
		t.Fatalf("openclaw must be refused with a clear message, got %q %+v", text, term)
	}
	ch, _ = r.Dispatch(context.Background(), JobRequest{JobID: "m", Prompt: "hi", AgentSoftware: AgentHermes})
	if text, term = drain(t, ch); term.Type != EvFailed || !strings.Contains(text, "isn't available") {
		t.Fatalf("an agent that isn't registered must say so, got %q %+v", text, term)
	}
	if len(eng.slots()) != 1 {
		t.Fatalf("only the direct bot may reach the model, saw %d chats", len(eng.slots()))
	}
	if id, ok := NormalizeAgent(" Hermes "); !ok || id != AgentHermes {
		t.Fatal("normalize hermes")
	}
	if id, ok := NormalizeAgent("direct"); !ok || id != "" {
		t.Fatal("direct is stored as empty")
	}
	if _, ok := NormalizeAgent("skynet"); ok {
		t.Fatal("unknown agents must be refused")
	}
}

func TestHermesHTTP_TalksToAHermesApiServerAndKeepsASessionPerChat(t *testing.T) {
	var gotAuth, gotSession, gotPath string
	var gotMsgs []chatCompletionMsg
	hermes := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/v1/models" {
			if gotAuth != "Bearer sekret-key-0123456789" {
				http.Error(w, "no", 401)
				return
			}
			fmt.Fprint(w, `{"data":[{"id":"hermes-agent"}]}`)
			return
		}
		gotPath = r.URL.Path
		gotSession = r.Header.Get("X-Hermes-Session-Id")
		var req chatCompletionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotMsgs = req.Messages
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"hello "}}]}`)
		fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"from hermes"}}]}`)
		fmt.Fprintln(w, "data: [DONE]")
	}))
	defer hermes.Close()

	path := filepath.Join(t.TempDir(), "links.json")
	h := NewHermesHTTP(path)
	st := h.Status(context.Background())
	if st.Connected || !st.Configurable {
		t.Fatalf("with nothing listening at the default address Hermes must read as not connected: %+v", st)
	}
	if err := h.SetAddress("http://example.com:8642", ""); err == nil {
		t.Fatal("an address outside this computer and home network must be refused")
	}
	if err := h.SetAddress(hermes.URL, "wrong-key"); err != nil {
		t.Fatal(err)
	}
	if st := h.Status(context.Background()); st.Connected || !strings.Contains(st.Detail, "rejected the key") {
		t.Fatalf("a wrong key must be reported: %+v", st)
	}
	if err := h.SetAddress(hermes.URL, "sekret-key-0123456789"); err != nil {
		t.Fatal(err)
	}
	if st := h.Status(context.Background()); !st.Connected {
		t.Fatalf("status = %+v", st)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "sekret-key-0123456789") {
		t.Fatal("the key must be saved so it survives a restart")
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("link file mode %v, want 0600", fi.Mode().Perm())
	}
	// a fresh adapter reads the saved address back
	h2 := NewHermesHTTP(path)
	if a, _ := h2.address(); a != hermes.URL {
		t.Fatalf("restored address %q", a)
	}

	ch, err := h2.Dispatch(context.Background(), JobRequest{JobID: "j", AgentID: "bot-1", ChannelID: "ch-1", Prompt: "what's up", Directives: "Be brief."})
	if err != nil {
		t.Fatal(err)
	}
	text, term := drain(t, ch)
	if text != "hello from hermes" || term.Type != EvDone {
		t.Fatalf("text %q terminal %+v", text, term)
	}
	if gotPath != "/v1/chat/completions" || gotAuth != "Bearer sekret-key-0123456789" {
		t.Fatalf("path %q auth %q", gotPath, gotAuth)
	}
	if !strings.HasPrefix(gotSession, "handyswarm-") || gotSession != hermesSessionID("bot-1", "ch-1") || gotSession == hermesSessionID("bot-1", "ch-2") || gotSession == hermesSessionID("bot-2", "ch-1") {
		t.Fatalf("session id %q must be stable per bot and chat", gotSession)
	}
	if len(gotMsgs) != 2 || gotMsgs[0].Role != "system" || !strings.Contains(gotMsgs[0].Content, "Be brief.") || gotMsgs[1].Content != "what's up" {
		t.Fatalf("messages = %+v", gotMsgs)
	}
}

func TestHermesHTTP_UnreachableHermesGivesAPlainReply(t *testing.T) {
	h := NewHermesHTTP("")
	if err := h.SetAddress("http://127.0.0.1:1", ""); err != nil {
		t.Fatal(err)
	}
	ch, _ := h.Dispatch(context.Background(), JobRequest{JobID: "j", Prompt: "hi"})
	text, term := drain(t, ch)
	if term.Type != EvFailed || !strings.Contains(text, "couldn't reach Hermes") {
		t.Fatalf("text %q terminal %+v", text, term)
	}
}

func TestLineProxy_AddsTheLineToChatRequestsOnly(t *testing.T) {
	eng := newFakeEngine(t, 2)
	p, err := startLineProxy(eng.ep(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	resp, err := http.Post("http://"+p.addr+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	resp, err = http.Post("http://"+p.addr+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","id_slot":0}`))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	got := eng.slots()
	if len(got) != 2 || got[0] != float64(1) || got[1] != float64(0) {
		t.Fatalf("id_slot seen by the server = %v; want [1 0] (added when missing, never overridden)", got)
	}
	if _, err := startLineProxy(EngineEndpoint{Endpoint: "http://example.com:8010"}, 0); err == nil {
		t.Fatal("the forwarder must refuse a model server outside this computer and home network")
	}
}

func TestOpenCodeConfig_AllowsOnlyTheWorkFolder(t *testing.T) {
	raw, err := openCodeConfig("127.0.0.1:5555", "/v1", "qwen4", 0)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Model     string `json:"model"`
		Providers map[string]struct {
			Settings struct {
				BaseURL string `json:"baseURL"`
			} `json:"settings"`
		} `json:"providers"`
		Permissions []map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "handyswarm/qwen4" || cfg.Providers["handyswarm"].Settings.BaseURL != "http://127.0.0.1:5555/v1" {
		t.Fatalf("config = %s", raw)
	}
	if first := cfg.Permissions[0]; first["action"] != "*" || first["effect"] != "deny" {
		t.Fatalf("the first rule must deny everything: %v", cfg.Permissions)
	}
	for _, r := range cfg.Permissions[1:] {
		if r["effect"] != "allow" || (r["action"] != "read" && r["action"] != "list" && r["action"] != "glob" && r["action"] != "grep" && r["action"] != "edit") {
			t.Fatalf("unexpected rule %v", r)
		}
	}
}

func TestReadOpenCodeStream(t *testing.T) {
	in := strings.Join([]string{
		`{"type":"step_start","part":{"type":"step-start"}}`,
		`{"type":"tool_use","part":{"id":"t1","type":"tool","tool":"write","state":{"status":"error","error":"Permission denied: external_directory"}}}`,
		`{"type":"text","part":{"id":"p1","type":"text","text":"First."}}`,
		`{"type":"text","part":{"id":"p2","type":"text","text":"Second."}}`,
		`{"type":"step_finish","part":{"tokens":{"input":10,"output":4}}}`,
		"not json",
	}, "\n")
	var evs []Event
	res := readOpenCodeStream(strings.NewReader(in), func(e Event) bool { evs = append(evs, e); return true })
	if !res.wrote || res.tokensIn != 10 || res.tokensOut != 4 || res.errMsg != "" {
		t.Fatalf("result = %+v", res)
	}
	text := res.text // text parts are kept until the run ends and shown as one reply
	var tools int
	for _, e := range evs {
		if e.Type == EvChunk {
			t.Fatalf("text parts must not be streamed before the reply is cleaned: %q", e.Text)
		}
		if e.Type == EvToolEnd && e.Tool.Status == "error" && e.Tool.Name == "write" {
			tools++
		}
	}
	if text != "First.\n\nSecond." || tools != 1 {
		t.Fatalf("text %q tools %d", text, tools)
	}
	res = readOpenCodeStream(strings.NewReader(`{"type":"error","error":{"message":"model exploded"}}`), func(Event) bool { return true })
	if res.errMsg != "model exploded" {
		t.Fatalf("error = %q", res.errMsg)
	}
}

// A stand-in for the opencode program: it records how it was started and prints OpenCode-shaped JSON lines.
func TestOpenCodeExec_RunsThePrivateFolderAndStreamsTheReply(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the stand-in program")
	}
	eng := newFakeEngine(t, 2)
	dir := t.TempDir()
	script := filepath.Join(dir, "opencode")
	record := filepath.Join(dir, "record.txt")
	body := "#!/bin/sh\n" +
		"{ echo \"ARGS: $*\"; echo \"CFG: $OPENCODE_CONFIG\"; echo \"CWD: $(pwd)\"; echo \"DATA: $XDG_DATA_HOME\"; } > " + record + "\n" +
		"BASE=$(sed -n 's/.*\"baseURL\": \"\\([^\"]*\\)\".*/\\1/p' \"$OPENCODE_CONFIG\")\n" +
		"curl -s -m 10 -H 'content-type: application/json' -d '{\"model\":\"test-model\",\"messages\":[],\"stream\":true}' \"$BASE/chat/completions\" > /dev/null\n" +
		"echo '{\"type\":\"text\",\"part\":{\"id\":\"p\",\"type\":\"text\",\"text\":\"hello from the stand-in\"}}'\n" +
		"echo '{\"type\":\"step_finish\",\"part\":{\"tokens\":{\"input\":3,\"output\":5}}}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HANDYSWARM_OPENCODE_BIN", script)
	direct := NewLLM(func() EngineEndpoint { return eng.ep() })
	root := filepath.Join(dir, "agents")
	o := NewOpenCodeExec(root, "", direct)
	if st := o.Status(context.Background()); !st.Connected {
		t.Fatalf("status = %+v", st)
	}
	ch, err := o.Dispatch(context.Background(), JobRequest{JobID: "j", AgentID: "bot-7", AgentName: "Forge", RequesterName: "Sir", ChannelID: "ch-9",
		Prompt: "-- fix the bug", PinnedModel: "auto", OwnLine: true, LineRank: 0, LineBots: 1, Directives: "Write tests first."})
	if err != nil {
		t.Fatal(err)
	}
	text, term := drain(t, ch)
	if text != "hello from the stand-in" || term.Type != EvDone || term.TokensOut != 5 {
		t.Fatalf("text %q terminal %+v", text, term)
	}
	rec, _ := os.ReadFile(record)
	r := string(rec)
	for _, want := range []string{"run --standalone --format json -m handyswarm/test-model --session " + openCodeSessionID("bot-7", "ch-9") + " -- -- fix the bug",
		"CFG: " + filepath.Join(root, "bot-7", "opencode.json"), "CWD: " + filepath.Join(root, "bot-7", "work"), "DATA: " + filepath.Join(root, "bot-7", "data")} {
		if !strings.Contains(r, want) {
			t.Fatalf("record missing %q:\n%s", want, r)
		}
	}
	if got := eng.slots(); len(got) != 1 || got[0] != float64(0) {
		t.Fatalf("the stand-in's model request must carry the bot's own line: %v", got)
	}
	md, _ := os.ReadFile(filepath.Join(root, "bot-7", "work", "AGENTS.md"))
	if !strings.Contains(string(md), "Write tests first.") || !strings.Contains(string(md), "cannot run shell commands") {
		t.Fatalf("AGENTS.md = %s", md)
	}
	if openCodeSessionID("bot-7", "ch-9") != openCodeSessionID("bot-7", "ch-9") || !strings.HasPrefix(openCodeSessionID("a", "b"), "ses_") || len(openCodeSessionID("a", "b")) != 30 {
		t.Fatal("session ids must be stable and start with ses_")
	}
}

func TestOpenCodeExec_MissingProgramSaysSo(t *testing.T) {
	t.Setenv("HANDYSWARM_OPENCODE_BIN", filepath.Join(t.TempDir(), "nope"))
	eng := newFakeEngine(t, 1)
	o := NewOpenCodeExec(t.TempDir(), "", NewLLM(func() EngineEndpoint { return eng.ep() }))
	if st := o.Status(context.Background()); st.Connected {
		t.Fatalf("status = %+v", st)
	}
	ch, _ := o.Dispatch(context.Background(), JobRequest{JobID: "j", Prompt: "hi"})
	text, term := drain(t, ch)
	if term.Type != EvFailed || !strings.Contains(text, "OpenCode") {
		t.Fatalf("text %q terminal %+v", text, term)
	}
}

func TestPresentOpenCodeReply_WrittenOutToolCallBecomesTheAnswer(t *testing.T) {
	story := "Once upon a time, in a world filled with lush gardens, there was a robot gardener named Rain. Rain was designed to care for plants, but it never truly felt the love for them. The robot had no emotions, and its programming prevented it from understanding why it was there, or even why it existed. \n\nOne day, a young farmer named Alex approached Rain, asking if it could help them care for their garden. Rain, sensing something different, began to feel an inexplicable love for the raindrops that fell onto their leaves. It realized that rain was not just a task, but a living entity that deserved to be cared for.\n\nFrom that day forward, Rain became more than just a robot. It began to appreciate the beauty of rain, the sound it made as it fell, and the way it felt against its fur. Rain also learned to navigate the garden, understanding its needs better than any human could. It became a true guardian of the garden, not just a caretaker.\n\nThe robot gardener Rain learned to love rain, and with its newfound appreciation, it began to care for the plants and flowers in the garden. It even started to grow and evolve, becoming a more complex and intelligent being. The raindrops continued to fall, and Rain was happy to see them."
	raw := "/story\n{\n  \"name\": \"write\",\n  \"arguments\": {\n    \"path\": \"/tmp/story/robot_gardener.txt\",\n    \"content\": \"Once upon a time, in a world filled with lush gardens, there was a robot gardener named Rain. Rain was designed to care for plants, but it never truly felt the love for them. The robot had no emotions, and its programming prevented it from understanding why it was there, or even why it existed. \n\nOne day, a young farmer named Alex approached Rain, asking if it could help them care for their garden. Rain, sensing something different, began to feel an inexplicable love for the raindrops that fell onto their leaves. It realized that rain was not just a task, but a living entity that deserved to be cared for.\n\nFrom that day forward, Rain became more than just a robot. It began to appreciate the beauty of rain, the sound it made as it fell, and the way it felt against its fur. Rain also learned to navigate the garden, understanding its needs better than any human could. It became a true guardian of the garden, not just a caretaker.\n\nThe robot gardener Rain learned to love rain, and with its newfound appreciation, it began to care for the plants and flowers in the garden. It even started to grow and evolve, becoming a more complex and intelligent being. The raindrops continued to fall, and Rain was happy to see them.\"\n\n}\n/story"
	if got := presentOpenCodeReply(raw, nil); got != story {
		t.Fatalf("got %q", got)
	}
	tagged := "<tool_call>\n{\"name\": \"write\", \"arguments\": {\"path\": \"a.txt\", \"content\": \"Hello there.\"}}\n</tool_call>"
	if got := presentOpenCodeReply(tagged, nil); got != "Hello there." {
		t.Fatalf("tagged: got %q", got)
	}
	plain := "STORY\n\nA robot gardener loved the rain. Here is a {brace} and a \"quote\"."
	if got := presentOpenCodeReply(plain, nil); got != plain {
		t.Fatalf("plain reply changed: %q", got)
	}
}

func TestPresentOpenCodeReply_SavedFileIsShown(t *testing.T) {
	story := "Once upon a time, a robot gardener learned to love rain."
	if got := presentOpenCodeReply("I saved the story to story.txt.", []string{story}); got != "I saved the story to story.txt.\n\n"+story {
		t.Fatalf("got %q", got)
	}
	if got := presentOpenCodeReply("", []string{story}); got != story {
		t.Fatalf("empty reply: got %q", got)
	}
	if got := presentOpenCodeReply(story+" Enjoy!", []string{story}); got != story+" Enjoy!" {
		t.Fatalf("already shown: got %q", got)
	}
	if got := presentOpenCodeReply("Here is the fix: use a map.", []string{"package main"}); got != "Here is the fix: use a map." {
		t.Fatalf("short unrelated file added: %q", got)
	}
}

func TestChangedTextFiles_OnlyNewOrChangedFiles(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("rules"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "old.txt"), []byte("old"), 0o600)
	before := workSnapshot(dir)
	_ = os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("new rules"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "story.txt"), []byte("The story."), 0o600)
	got := changedTextFiles(dir, before)
	if len(got) != 1 || got[0] != "The story." {
		t.Fatalf("got %q", got)
	}
}
