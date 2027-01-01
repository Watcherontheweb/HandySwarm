package workers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"skeinworks/shim/internal/node/engines"
)

// lineProxy is a tiny loopback forwarder between an agent program and the model
// server. It exists so that HandySwarm, not the agent, decides which model-server
// line a request uses: it adds the line number to chat requests. It listens on an
// ephemeral loopback port for the length of one run.
type lineProxy struct {
	ln   net.Listener
	srv  *http.Server
	addr string
}

func startLineProxy(ep EngineEndpoint, slot int) (*lineProxy, error) {
	root := rootOf(ep.Endpoint, ep.Prefix)
	if err := engines.ValidateLoopbackEndpoint(root); err != nil {
		return nil, err
	}
	target, err := url.Parse(root)
	if err != nil {
		return nil, err
	}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     &http.Transport{Proxy: nil},
		Director: func(r *http.Request) {
			r.URL.Scheme = target.Scheme
			r.URL.Host = target.Host
			r.Host = target.Host
			r.Header.Del("Authorization")
			if k := strings.TrimSpace(ep.APIKey); k != "" {
				r.Header.Set("Authorization", "Bearer "+k)
			}
			if slot >= 0 && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions") && r.Body != nil {
				raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
				_ = r.Body.Close()
				if err == nil {
					raw = withSlot(raw, slot)
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				r.ContentLength = int64(len(raw))
				r.Header.Set("Content-Length", fmt.Sprint(len(raw)))
			}
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &lineProxy{ln: ln, addr: ln.Addr().String(), srv: &http.Server{Handler: rp, ReadHeaderTimeout: 10 * time.Second}}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

func (p *lineProxy) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.srv.Shutdown(ctx)
	_ = p.ln.Close()
}

// withSlot adds id_slot to a JSON chat request unless it already has one.
func withSlot(raw []byte, slot int) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return raw
	}
	if _, has := m["id_slot"]; has {
		return raw
	}
	m["id_slot"] = json.RawMessage(fmt.Sprint(slot))
	out, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return out
}

// OpenCodeExec answers a bot's chats by running the OpenCode program once per
// message. Each bot gets its own private folder (settings, saved conversations
// and a work folder), so nothing here touches the user's own OpenCode setup.
// OpenCode is pointed at the local model server through a loopback forwarder
// and is allowed to read and edit files in the bot's work folder only: no shell,
// no web, nothing outside that folder.
type OpenCodeExec struct {
	root    string
	bin     string
	lines   *Lines
	direct  *LLM
	timeout time.Duration

	mu      sync.Mutex
	running map[string]context.CancelFunc
}

// NewOpenCodeExec keeps each bot's folder under root. bin may be empty to search for opencode.
func NewOpenCodeExec(root, bin string, direct *LLM) *OpenCodeExec {
	return &OpenCodeExec{root: root, bin: bin, direct: direct, lines: direct.Lines(), timeout: 20 * time.Minute, running: map[string]context.CancelFunc{}}
}

// openCodeLabel is what the chat shows beside an OpenCode bot's reply: the program that answered.
const openCodeLabel = "opencode"

func (o *OpenCodeExec) Name() string { return "opencode" }

// findOpenCode locates the opencode program: the HANDYSWARM_OPENCODE_BIN override, PATH, then ~/.local/bin.
func findOpenCode(explicit string) (string, error) {
	if explicit == "" {
		explicit = os.Getenv("HANDYSWARM_OPENCODE_BIN")
	}
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", errors.New("the OpenCode program was not found at the configured location")
		}
		return explicit, nil
	}
	if p, err := exec.LookPath("opencode"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{"opencode", "opencode.exe", "opencode.cmd"} {
			p := filepath.Join(home, ".local", "bin", name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
		}
	}
	return "", errors.New("OpenCode isn't installed on this computer")
}

func (o *OpenCodeExec) Status(ctx context.Context) AgentStatus {
	bin, err := findOpenCode(o.bin)
	if err != nil {
		return AgentStatus{Detail: err.Error() + ". Install it from the Agent Dock, then choose it for a bot."}
	}
	ep := o.direct.Endpoint()
	if strings.TrimSpace(ep.Endpoint) == "" {
		return AgentStatus{Detail: "OpenCode is installed, but no local model server is connected for it to use."}
	}
	return AgentStatus{Connected: true, Detail: "OpenCode is installed (" + filepath.Base(bin) + "). Each bot gets its own private OpenCode folder and can only read and edit files inside it."}
}

func (o *OpenCodeExec) Health(ctx context.Context) Health {
	st := o.Status(ctx)
	o.mu.Lock()
	n := len(o.running)
	o.mu.Unlock()
	return Health{Adapter: o.Name(), OK: st.Connected, Workers: 1, Queue: n, Detail: st.Detail}
}

func (o *OpenCodeExec) Cancel(_ context.Context, jobID string) error {
	o.mu.Lock()
	c := o.running[jobID]
	o.mu.Unlock()
	if c == nil {
		return fmt.Errorf("job %s is not running", jobID)
	}
	c()
	return nil
}

// openCodeSessionID is OpenCode's own id for one bot-and-chat conversation. OpenCode requires the "ses" prefix.
func openCodeSessionID(botID, channelID string) string {
	sum := sha256.Sum256([]byte(botID + "|" + channelID))
	return "ses_" + hex.EncodeToString(sum[:13])
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "bot"
	}
	return b.String()
}

// openCodeConfig is the private settings file written for each run.
func openCodeConfig(proxyAddr, prefix, modelID string, ctxTokens int) ([]byte, error) {
	if ctxTokens <= 0 {
		ctxTokens = 32768
	}
	out := SplitterOutputReservation(ctxTokens)
	if out > ctxTokens/4 {
		out = ctxTokens / 4
	}
	cfg := map[string]any{
		"model": "handyswarm/" + modelID,
		"providers": map[string]any{
			"handyswarm": map[string]any{
				"name":    "HandySwarm local model",
				"package": "@opencode/ai/providers/openai-compatible",
				"settings": map[string]any{
					"baseURL": "http://" + proxyAddr + prefix,
					"apiKey":  "local",
				},
				"models": map[string]any{
					modelID: map[string]any{
						"name":         modelID,
						"modelID":      modelID,
						"capabilities": map[string]any{"tools": true, "input": []string{"text"}, "output": []string{"text"}},
						"limit":        map[string]any{"context": ctxTokens, "output": out},
					},
				},
			},
		},
		// Deny everything, then allow reading and editing inside the work folder. OpenCode itself
		// refuses anything outside the folder ("external_directory") because it is not allowed.
		"permissions": []map[string]string{
			{"action": "*", "resource": "*", "effect": "deny"},
			{"action": "read", "resource": "*", "effect": "allow"},
			{"action": "list", "resource": "*", "effect": "allow"},
			{"action": "glob", "resource": "*", "effect": "allow"},
			{"action": "grep", "resource": "*", "effect": "allow"},
			{"action": "edit", "resource": "*", "effect": "allow"},
		},
		"autoupdate": false,
		"share":      "disabled",
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func (o *OpenCodeExec) Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error) {
	jobCtx, cancel := context.WithTimeout(ctx, o.timeout)
	o.mu.Lock()
	if _, dup := o.running[req.JobID]; dup {
		o.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("job %s is already running", req.JobID)
	}
	o.running[req.JobID] = cancel
	o.mu.Unlock()
	out := make(chan Event, 16)
	go func() {
		defer close(out)
		defer func() {
			o.mu.Lock()
			delete(o.running, req.JobID)
			o.mu.Unlock()
			cancel()
		}()
		send := func(e Event) bool {
			select {
			case out <- e:
				return true
			case <-ctx.Done():
				return false
			}
		}
		fail := func(msg string) {
			send(Event{Type: EvChunk, Text: msg, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Error: msg})
		}
		bin, err := findOpenCode(o.bin)
		if err != nil {
			send(Event{Type: EvStarted, Worker: "opencode", Phase: "error"})
			fail(err.Error() + ", so this bot can't answer yet. Install it from the Agent Dock or switch the bot to another option.")
			return
		}
		ep := o.direct.Endpoint()
		if strings.TrimSpace(ep.Endpoint) == "" {
			send(Event{Type: EvStarted, Worker: "opencode", Phase: "error"})
			fail("No local model server is connected, so OpenCode has no model to use. Open Setup or Model Library to connect one.")
			return
		}
		modelID := strings.TrimSpace(req.PinnedModel)
		if isDynamicModel(modelID) {
			models, err := engines.ListModelsPrefixWithKey(jobCtx, ep.Endpoint, ep.Prefix, ep.APIKey, 4*time.Second)
			if err != nil || len(models) == 0 {
				send(Event{Type: EvStarted, Worker: "opencode", Phase: "error"})
				fail(fmt.Sprintf("I couldn't reach your local model engine at %s right now. Make sure your local inference server is running and try again.", ep.Endpoint))
				return
			}
			modelID = models[0]
		}
		if !send(Event{Type: EvStarted, Worker: "opencode", Model: openCodeLabel, Phase: "thinking", Progress: 0.1}) {
			return
		}

		slot, release := o.lines.Pick(jobCtx, ep, req)
		defer release()
		proxy, err := startLineProxy(ep, slot)
		if err != nil {
			fail("I couldn't set up the private connection from OpenCode to the model server.")
			return
		}
		defer proxy.Close()

		// Same context budget the job splitter and the direct chat bots use.
		nctx := ChatContextBudget(jobCtx, ep).Window
		botDir := filepath.Join(o.root, safeName(req.AgentID))
		work := filepath.Join(botDir, "work")
		dirs := []string{work, filepath.Join(botDir, "cfg"), filepath.Join(botDir, "data"), filepath.Join(botDir, "state"), filepath.Join(botDir, "cache")}
		for _, d := range dirs {
			if err := os.MkdirAll(d, 0o700); err != nil {
				fail("I couldn't create this bot's private OpenCode folder.")
				return
			}
		}
		prefix := strings.TrimSpace(ep.Prefix)
		if prefix == "" {
			prefix = engines.DefaultAPIPathPrefix
		}
		cfg, err := openCodeConfig(proxy.addr, prefix, modelID, nctx)
		if err != nil {
			fail("Could not write the private OpenCode settings.")
			return
		}
		cfgPath := filepath.Join(botDir, "opencode.json")
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			fail("Could not write the private OpenCode settings.")
			return
		}
		// Owner directives reach OpenCode through the work folder's AGENTS.md, which it reads on every run.
		agentsMD := "# " + strings.TrimSpace(req.AgentName) + "\n\nYou are " + strings.TrimSpace(req.AgentName) + ", a coding helper working for " + strings.TrimSpace(req.RequesterName) + ". You may read and edit files in this folder only. You cannot run shell commands or reach the web.\n\n" +
			"Answer the person in this chat. Write your full answer, such as a story or an explanation, as your reply text. " +
			"Do not save the answer to a file unless they ask you to save it, and never write a tool call out as text. " +
			"If you do save something to a file, also put the full text in your reply.\n"
		if oc := ownerContext(req); oc != "" {
			agentsMD += "\n" + oc + "\n"
		}
		_ = os.WriteFile(filepath.Join(work, "AGENTS.md"), []byte(agentsMD), 0o600)

		cmd := exec.CommandContext(jobCtx, bin, "run", "--standalone", "--format", "json", "-m", "handyswarm/"+modelID,
			"--session", openCodeSessionID(req.AgentID, req.ChannelID), "--", req.Prompt)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"OPENCODE_CONFIG="+cfgPath,
			"XDG_CONFIG_HOME="+filepath.Join(botDir, "cfg"),
			"XDG_DATA_HOME="+filepath.Join(botDir, "data"),
			"XDG_STATE_HOME="+filepath.Join(botDir, "state"),
			"XDG_CACHE_HOME="+filepath.Join(botDir, "cache"),
			"OPENCODE_DISABLE_AUTOUPDATE=1",
		)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			fail("Could not start OpenCode.")
			return
		}
		var stderr bytes.Buffer
		cmd.Stderr = &limitedWriter{w: &stderr, max: 4096}
		if err := cmd.Start(); err != nil {
			fail("Could not start OpenCode: " + Shorten(err.Error(), 120))
			return
		}
		before := workSnapshot(work)
		res := readOpenCodeStream(stdout, func(e Event) bool { return send(e) })
		waitErr := cmd.Wait()
		reply := presentOpenCodeReply(res.text, changedTextFiles(work, before))
		switch {
		case jobCtx.Err() != nil && ctx.Err() == nil:
			send(Event{Type: EvCanceled, Phase: "canceled"})
		case res.errMsg != "":
			send(Event{Type: EvChunk, Text: "OpenCode reported a problem: " + res.errMsg, Model: openCodeLabel, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Model: openCodeLabel, Error: res.errMsg})
		case waitErr != nil && reply == "":
			msg := "OpenCode stopped before it answered."
			if s := strings.TrimSpace(stderr.String()); s != "" {
				msg += " " + Shorten(s, 160)
			}
			send(Event{Type: EvChunk, Text: msg, Model: openCodeLabel, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Model: openCodeLabel, Error: msg})
		case reply == "":
			msg := "OpenCode finished without writing a reply. Try sending your message again."
			send(Event{Type: EvChunk, Text: msg, Model: openCodeLabel, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Model: openCodeLabel, Error: msg})
		default:
			if !send(Event{Type: EvChunk, Text: reply, Model: openCodeLabel, Phase: "writing", Progress: 0.9}) {
				return
			}
			send(Event{Type: EvDone, Phase: "done", Model: openCodeLabel, Progress: 1, TokensIn: res.tokensIn, TokensOut: res.tokensOut})
		}
	}()
	return out, nil
}

type limitedWriter struct {
	w   *bytes.Buffer
	max int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if room := l.max - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

type openCodeResult struct {
	text                string
	wrote               bool
	errMsg              string
	tokensIn, tokensOut int
}

// readOpenCodeStream turns OpenCode's JSON lines into chat events. Text parts become
// reply text (kept in res.text); tool calls are shown as tool events; an error line fails the job.
func readOpenCodeStream(r io.Reader, emit func(Event) bool) openCodeResult {
	var res openCodeResult
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var ev struct {
			Type  string `json:"type"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
			Part struct {
				ID    string `json:"id"`
				Type  string `json:"type"`
				Text  string `json:"text"`
				Tool  string `json:"tool"`
				State struct {
					Status string `json:"status"`
					Error  string `json:"error"`
					Output string `json:"output"`
				} `json:"state"`
				Tokens struct {
					Input  int `json:"input"`
					Output int `json:"output"`
				} `json:"tokens"`
			} `json:"part"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "error":
			if ev.Error != nil && ev.Error.Message != "" {
				res.errMsg = Shorten(ev.Error.Message, 240)
			} else {
				res.errMsg = "unknown error"
			}
		case "text":
			// Text is kept until the run ends, so a tool call written out as text can be
			// turned into the answer before anything is shown in the chat.
			if t := ev.Part.Text; strings.TrimSpace(t) != "" {
				if res.wrote {
					t = "\n\n" + t
				}
				res.wrote = true
				res.text += t
			}
		case "tool_use":
			name := ev.Part.Tool
			status := "ok"
			if ev.Part.State.Status == "error" {
				status = "error"
			}
			result := Shorten(ev.Part.State.Error+ev.Part.State.Output, 200)
			if !emit(Event{Type: EvToolStart, Tool: &ToolEvt{ID: ev.Part.ID, Name: name}}) ||
				!emit(Event{Type: EvToolEnd, Tool: &ToolEvt{ID: ev.Part.ID, Name: name, Status: status, Result: result}}) {
				return res
			}
		case "step_finish":
			res.tokensIn += ev.Part.Tokens.Input
			res.tokensOut += ev.Part.Tokens.Output
		}
	}
	return res
}

// ---- Turning OpenCode's output into the chat reply ----

// workSnapshot records the files in a bot's work folder (path -> size and modified time).
func workSnapshot(work string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(work, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			rel, _ := filepath.Rel(work, p)
			out[rel] = fmt.Sprintf("%d/%d", info.Size(), info.ModTime().UnixNano())
		}
		return nil
	})
	return out
}

func instructionFile(rel string) bool {
	switch strings.ToLower(filepath.Base(rel)) {
	case "agents.md", "claude.md":
		return true
	}
	return strings.HasPrefix(rel, ".")
}

// changedTextFiles returns the text files that are new or changed since before, oldest first skipped:
// in the order they were last written.
func changedTextFiles(work string, before map[string]string) []string {
	type f struct {
		rel string
		mod int64
	}
	var fs []f
	after := workSnapshot(work)
	for rel, sig := range after {
		if instructionFile(rel) || before[rel] == sig {
			continue
		}
		var mod int64
		if i := strings.LastIndex(sig, "/"); i >= 0 {
			fmt.Sscan(sig[i+1:], &mod)
		}
		fs = append(fs, f{rel, mod})
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].mod < fs[j].mod })
	var out []string
	for _, x := range fs {
		b, err := os.ReadFile(filepath.Join(work, x.rel))
		if err != nil || len(b) > 256<<10 || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			continue
		}
		if s := strings.TrimSpace(string(b)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

var (
	toolTagRe   = regexp.MustCompile(`(?is)<\s*(tool_call|tool_calls|function_call)\s*>(.*?)<\s*/\s*(tool_call|tool_calls|function_call)\s*>`)
	strayTagRe  = regexp.MustCompile(`(?i)</?\s*(tool_call|tool_calls|function_call|story|answer|response)\s*>`)
	slashWordRe = regexp.MustCompile(`(?i)^/([a-z]+)$`)
)

// toolCallContent reads a JSON object that is a tool call written out as text, such as
// {"name":"write","arguments":{"path":"story.txt","content":"..."}}. It returns the text the
// call would have written (may be empty) and whether the object is such a call.
func toolCallContent(obj string) (string, bool) {
	var m map[string]any
	if json.Unmarshal([]byte(obj), &m) != nil || m == nil {
		// Small models often write the call out with real line breaks inside the
		// text and a missing closing brace, which is not valid JSON. Read it loosely.
		return looseToolCallContent(obj)
	}
	name, _ := m["name"].(string)
	if name == "" {
		name, _ = m["tool"].(string)
	}
	if f, ok := m["function"].(map[string]any); ok && name == "" {
		name, _ = f["name"].(string)
		if _, has := m["arguments"]; !has {
			m["arguments"] = f["arguments"]
		}
	}
	if name == "" {
		return "", false
	}
	var args map[string]any
	switch a := m["arguments"].(type) {
	case map[string]any:
		args = a
	case string:
		_ = json.Unmarshal([]byte(a), &args)
	default:
		if p, ok := m["parameters"].(map[string]any); ok {
			args = p
		}
	}
	if args == nil {
		if _, has := m["arguments"]; !has {
			return "", false
		}
	}
	for _, k := range []string{"content", "contents", "text", "new_string", "body"} {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s), true
		}
	}
	return "", true
}

var (
	looseNameRe    = regexp.MustCompile(`"(?:name|tool)"\s*:\s*"([A-Za-z_]+)"`)
	looseContentRe = regexp.MustCompile(`"(?:content|contents|text|new_string|body)"\s*:\s*"`)
	looseTailRe    = regexp.MustCompile(`(?s)^"[\s}<>/a-zA-Z]*$`)
)

// looseToolCallContent reads a written-out tool call that is not valid JSON: it finds the
// tool name and the text field, and takes the text up to the last quote before the closing braces.
func looseToolCallContent(obj string) (string, bool) {
	if !strings.Contains(obj, `"arguments"`) && !strings.Contains(obj, `"parameters"`) {
		return "", false
	}
	nm := looseNameRe.FindStringSubmatch(obj)
	if nm == nil {
		return "", false
	}
	loc := looseContentRe.FindStringIndex(obj)
	if loc == nil {
		return "", true
	}
	rest := obj[loc[1]:]
	end := -1
	for i := len(rest) - 1; i >= 0; i-- {
		if rest[i] == '"' && looseTailRe.MatchString(rest[i:]) {
			end = i
			break
		}
	}
	if end < 0 {
		return "", true
	}
	body := rest[:end]
	var decoded string
	if json.Unmarshal([]byte(`"`+strings.ReplaceAll(body, "\n", `\n`)+`"`), &decoded) == nil {
		body = decoded
	}
	return strings.TrimSpace(body), true
}

// jsonObjects finds top-level {...} spans in s, respecting strings.
func jsonObjects(s string) [][2]int {
	var out [][2]int
	depth, start := 0, 0
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			if depth > 0 {
				inStr = true
			}
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 {
					out = append(out, [2]int{start, i + 1})
				}
			}
		}
	}
	if depth > 0 {
		out = append(out, [2]int{start, len(s)})
	}
	return out
}

// unwrapToolCalls replaces tool calls that the model wrote out as plain text with the text
// those calls would have written. It reports whether any such call was found.
func unwrapToolCalls(s string) (string, bool) {
	found := false
	s = toolTagRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := toolTagRe.FindStringSubmatch(m)[2]
		if c, ok := toolCallContent(strings.TrimSpace(inner)); ok {
			found = true
			return "\n" + c + "\n"
		}
		return m
	})
	spans := jsonObjects(s)
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if c, ok := toolCallContent(s[sp[0]:sp[1]]); ok {
			found = true
			b.WriteString(s[last:sp[0]])
			b.WriteString("\n" + c + "\n")
			last = sp[1]
		}
	}
	b.WriteString(s[last:])
	return b.String(), found
}

// dropWrapperLines removes leftover markers around a reply that was a written-out tool call,
// such as a "/story" line the small model put at the start and end, or empty code fences.
func dropWrapperLines(s string) string {
	s = strayTagRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "```json", "")
	s = strings.ReplaceAll(s, "```", "")
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for len(lines) > 0 {
		t := strings.TrimSpace(lines[0])
		if t == "" || slashWordRe.MatchString(t) {
			lines = lines[1:]
			continue
		}
		break
	}
	for len(lines) > 0 {
		t := strings.TrimSpace(lines[len(lines)-1])
		if t == "" || slashWordRe.MatchString(t) {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// presentOpenCodeReply decides what the chat shows for one OpenCode answer.
//   - A tool call the model wrote out as text is replaced by the text it meant to write.
//   - If OpenCode saved its answer to a file in the bot's folder and the reply does not
//     already contain it, the file's text is shown (added under the reply).
func presentOpenCodeReply(reply string, savedFiles []string) string {
	out, wrapped := unwrapToolCalls(reply)
	if wrapped {
		out = dropWrapperLines(out)
	}
	out = strings.TrimSpace(out)
	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for _, f := range savedFiles {
		if out == "" {
			out = f
			continue
		}
		if strings.Contains(norm(out), norm(f)) {
			continue
		}
		if wrapped || len(strings.Fields(f)) > len(strings.Fields(out)) {
			out = out + "\n\n" + f
		}
	}
	return out
}
