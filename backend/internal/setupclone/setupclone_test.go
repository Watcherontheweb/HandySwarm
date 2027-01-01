package setupclone

import (
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func w(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pngCard(card map[string]any) []byte {
	js, _ := json.Marshal(card)
	payload := "chara\x00" + base64.StdEncoding.EncodeToString(js)
	var b []byte
	b = append(b, 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a)
	chunk := func(typ, data string) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(data)))
		b = append(b, n[:]...)
		b = append(b, typ...)
		b = append(b, data...)
		b = append(b, 0, 0, 0, 0)
	}
	chunk("IHDR", strings.Repeat("\x00", 13))
	chunk("tEXt", payload)
	chunk("IEND", "")
	return b
}

// fixture builds a Linux home folder laid out like the real apps.
func fixture(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{h}, p...)...) }

	// Ollama manifests: manifests/registry.ollama.ai/library/<model>/<tag>
	w(t, j(".ollama", "models", "manifests", "registry.ollama.ai", "library", "llama3.2", "latest"), "{}")
	w(t, j(".ollama", "models", "manifests", "registry.ollama.ai", "library", "qwen2.5-coder", "7b"), "{}")

	// LM Studio
	w(t, j(".lmstudio", "models", "lmstudio-community", "Bonsai-7B-GGUF", "Bonsai-7B-Q4_K_M.gguf"), "gguf")
	w(t, j(".lmstudio", "config-presets", "Writer.json"), `{"name":"Writer","operation":{"fields":[{"key":"llm.prediction.systemPrompt","value":"You are a poetic writer."},{"key":"llm.prediction.temperature","value":0.9}]}}`)
	w(t, j(".lmstudio", "conversations", "1.conversation.json"), `{"name":"Trip ideas","systemPrompt":"","messages":[{"versions":[{"type":"singleStep","role":"user","content":[{"type":"text","text":"Where should we go?"}]}],"currentlySelected":0},{"versions":[{"type":"singleStep","role":"assistant","content":[{"type":"text","text":"How about the coast?"}]}],"currentlySelected":0}]}`)
	w(t, j(".lmstudio", "mcp.json"), `{"mcpServers":{"files":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}`)

	// Jan
	w(t, j(".local", "share", "Jan", "data", "llamacpp", "models", "org", "repo", "model.gguf"), "gguf")
	w(t, j(".local", "share", "Jan", "data", "assistants", "helper", "assistant.json"), `{"id":"helper","name":"Helper","instructions":"You are a calm helper."}`)
	w(t, j(".local", "share", "Jan", "data", "threads", "t1", "thread.json"), `{"id":"t1","title":"Hello Jan"}`)
	w(t, j(".local", "share", "Jan", "data", "threads", "t1", "messages.jsonl"), `{"role":"user","content":[{"type":"text","text":"Hi"}]}
{"role":"assistant","content":[{"type":"text","text":"Hello!"}]}
`)

	// GPT4All
	w(t, j(".local", "share", "nomic.ai", "GPT4All", "mistral.gguf"), "gguf")
	w(t, j(".local", "share", "nomic.ai", "GPT4All", "chat1.chat"), `name: GPT chat
---
{"role":"user","content":"Hey"}
{"role":"assistant","content":"Hi there"}
`)

	// KoboldCpp
	w(t, j("koboldcpp", "model.gguf"), "gguf")

	// text-generation-webui
	w(t, j("text-generation-webui", "user_data", "models", "llama.gguf"), "gguf")
	w(t, j("text-generation-webui", "user_data", "characters", "Alice.yaml"), "name: Alice\ncontext: Alice is a curious robot.\ngreeting: Hello human!\n")

	// llama.cpp and loose gguf
	w(t, j("llama.cpp", "models", "phi.gguf"), "gguf")
	w(t, j("models", "loose.gguf"), "gguf")

	// vLLM and LocalAI
	w(t, j(".cache", "vllm", "torch_compile_cache", "x"), "x")
	w(t, j("localai", "models", "m.yaml"), "name: m\n")

	// SillyTavern
	st := j("SillyTavern", "data", "default-user")
	card := pngCard(map[string]any{"name": "Bob", "description": "Bob is a pirate.", "first_mes": "Ahoy!"})
	if err := os.MkdirAll(filepath.Join(st, "characters"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st, "characters", "Bob.png"), card, 0o644); err != nil {
		t.Fatal(err)
	}
	w(t, filepath.Join(st, "settings.json"), `{"power_user":{"personas":{"me.png":"Alex"},"persona_descriptions":{"me.png":{"description":"A friendly builder."}}}}`)
	w(t, filepath.Join(st, "sysprompt", "Roleplay.json"), `{"name":"Roleplay","content":"Write engaging roleplay."}`)
	w(t, filepath.Join(st, "chats", "Bob", "chat1.jsonl"), `{"user_name":"Alex"}
{"name":"Alex","is_user":true,"mes":"Hi Bob"}
{"name":"Bob","is_user":false,"mes":"Ahoy"}
`)

	// Open WebUI
	mkdb(t, j(".local", "share", "open-webui", "webui.db"), []string{
		"CREATE TABLE model (id TEXT, name TEXT, params TEXT, meta TEXT)",
		`INSERT INTO model VALUES ('m1','Tutor','{"system":"You are a patient tutor.","temperature":0.3}','{}')`,
		"CREATE TABLE chat (id TEXT, title TEXT, chat TEXT, updated_at INTEGER)",
		`INSERT INTO chat VALUES ('c1','Math','{"messages":[{"role":"user","content":"2+2?"},{"role":"assistant","content":"4"}]}',1)`,
	})

	// AnythingLLM
	mkdb(t, j(".config", "anythingllm-desktop", "storage", "anythingllm.db"), []string{
		"CREATE TABLE workspaces (id INTEGER, name TEXT, openAiPrompt TEXT, openAiTemp REAL)",
		"INSERT INTO workspaces VALUES (1, 'Research', 'Answer from the research notes.', 0.5)",
		"CREATE TABLE workspace_chats (id INTEGER, workspaceId INTEGER, prompt TEXT, response TEXT)",
		`INSERT INTO workspace_chats VALUES (1, 1, 'Summary?', '{"text":"Here is a summary."}')`,
	})

	// LibreChat
	w(t, j("LibreChat", "librechat.yaml"), "endpoints:\n  custom:\n    - name: Local\n")
	w(t, j("LibreChat", ".env"), "OPENAI_API_KEY=sk-libre-secret\n")

	// Msty
	w(t, j(".config", "Msty", "data"), "x")

	// Continue
	w(t, j(".continue", "config.yaml"), "name: cfg\nmodels:\n  - name: Local Coder\n    provider: ollama\n    model: qwen2.5-coder\n")
	w(t, j(".continue", "rules", "style.md"), "Use tabs.")

	// Cline
	w(t, j(".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "globalState.json"), `{"actModeApiModelId":"claude-sonnet","customInstructions":"Write tests first."}`)
	w(t, j(".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), `{"mcpServers":{"git":{"command":"uvx","args":["mcp-server-git"]}}}`)

	// Aider
	w(t, j(".aider.conf.yml"), "model: ollama/llama3.2\n")
	w(t, j(".aider.chat.history.md"), "# aider chat started\n#### fix the bug\nSure, here is the fix.\n")

	// OpenCode
	w(t, j(".config", "opencode", "opencode.json"), `{"$schema":"x","model":"local-card/nano","providers":{"local-card":{"name":"Local card","settings":{"baseURL":"http://127.0.0.1:8011/v1","apiKey":"local"}}},"mcp":{"memory":{"type":"local","command":"npx","args":["memory"]}}}`)
	w(t, j(".config", "opencode", "AGENTS.md"), "Be careful with git.")

	// Hermes
	w(t, j(".hermes", "AGENTS.md"), "Follow the owner's instructions.")
	w(t, j(".hermes", "SOUL.md"), "You are a helpful, plain-spoken assistant.")
	w(t, j(".hermes", "config.yaml"), `model:
  default: nemochonk
mcp_servers:
  time:
    command: uvx
    args: ["mcp-server-time"]
`)
	w(t, j(".hermes", ".env"), "ANTHROPIC_API_KEY=sk-hermes-secret\n")

	// OpenClaw
	w(t, j(".openclaw", "workspace", "SOUL.md"), "You are OpenClaw.")
	w(t, j(".openclaw", "workspace", "AGENTS.md"), "Be concise.")
	w(t, j(".openclaw", "openclaw.json"), `{"agents":{"defaults":{"model":{"primary":"local/x"}}}}`)

	// MCP configs
	w(t, j(".config", "Claude", "claude_desktop_config.json"), `{"mcpServers":{"brave":{"command":"npx","args":["-y","brave-search"],"env":{"BRAVE_API_KEY":"secret"}}}}`)
	w(t, j(".cursor", "mcp.json"), `{"mcpServers":{"fetch":{"url":"http://127.0.0.1:9000/mcp"}}}`)
	return h
}

func mkdb(t *testing.T, p string, stmts []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(s, err)
		}
	}
}

func find(res *Result, app, kind, titlePart string) *Item {
	for _, it := range res.Items() {
		if it.App == app && it.Kind == kind && strings.Contains(it.Title, titlePart) {
			return it
		}
	}
	return nil
}

func TestScanFixtureLinux(t *testing.T) {
	h := fixture(t)
	res := Scan(Roots{GOOS: "linux", Home: h, Getenv: func(k string) string {
		if k == "GROQ_API_KEY" {
			return "gsk-env-secret"
		}
		return ""
	}})
	want := []struct{ app, kind, title string }{
		{"Ollama", KindServer, "Ollama"},
		{"LM Studio", KindServer, "LM Studio"},
		{"LM Studio", KindPersona, "Preset: Writer"},
		{"LM Studio", KindPreset, "Preset settings: Writer"},
		{"LM Studio", KindHistory, "chats"},
		{"LM Studio", KindMCP, "files"},
		{"Jan", KindServer, "Jan"},
		{"Jan", KindPersona, "Helper"},
		{"Jan", KindHistory, "Jan chats"},
		{"GPT4All", KindServer, "GPT4All"},
		{"GPT4All", KindHistory, "GPT4All chats"},
		{"KoboldCpp", KindServer, "KoboldCpp"},
		{"text-generation-webui", KindServer, "text-generation-webui"},
		{"text-generation-webui", KindPersona, "Alice"},
		{"llama.cpp", KindModel, "llama.cpp"},
		{"Model files", KindModel, "models"},
		{"vLLM", KindServer, "vLLM"},
		{"LocalAI", KindServer, "LocalAI"},
		{"SillyTavern", KindPersona, "Character: Bob"},
		{"SillyTavern", KindPersona, "Persona: Alex"},
		{"SillyTavern", KindPersona, "System prompt: Roleplay"},
		{"SillyTavern", KindHistory, "SillyTavern chats"},
		{"Open WebUI", KindPersona, "Tutor"},
		{"Open WebUI", KindHistory, "Open WebUI chats"},
		{"AnythingLLM", KindPersona, "Research"},
		{"AnythingLLM", KindHistory, "Research"},
		{"LibreChat", KindServer, "LibreChat"},
		{"LibreChat", KindKey, "OPENAI_API_KEY"},
		{"Msty", KindServer, "Msty"},
		{"Continue", KindCoding, "qwen2.5-coder"},
		{"Continue", KindPrompt, "style.md"},
		{"Cline", KindCoding, "claude-sonnet"},
		{"Cline", KindPrompt, "custom instructions"},
		{"Cline", KindMCP, "git"},
		{"Aider", KindCoding, "llama3.2"},
		{"Aider", KindHistory, "Aider"},
		{"OpenCode", KindCoding, "nano"},
		{"OpenCode", KindServer, "Local card"},
		{"OpenCode", KindPrompt, "AGENTS.md"},
		{"OpenCode", KindMCP, "memory"},
		{"Hermes", KindAgent, "Hermes"},
		{"Hermes", KindKey, "ANTHROPIC_API_KEY"},
		{"Hermes", KindMCP, "time"},
		{"OpenClaw", KindAgent, "OpenClaw"},
		{"Claude Desktop", KindMCP, "brave"},
		{"Cursor", KindMCP, "fetch"},
		{"Environment variables", KindKey, "GROQ_API_KEY"},
	}
	for _, wnt := range want {
		if find(res, wnt.app, wnt.kind, wnt.title) == nil {
			t.Errorf("missing %s / %s / %s", wnt.app, wnt.kind, wnt.title)
		}
	}
	if t.Failed() {
		for _, it := range res.Items() {
			t.Logf("found %s | %s | %s", it.App, it.Kind, it.Title)
		}
	}

	// Defaults.
	for _, it := range res.Items() {
		switch it.Kind {
		case KindHistory, KindKey, KindMCP:
			if it.Checked {
				t.Errorf("%s %s should be unchecked by default", it.App, it.Kind)
			}
		case KindPersona:
			if !it.Checked {
				t.Errorf("%s persona should be checked", it.App)
			}
		}
	}
	if o := find(res, "Ollama", KindServer, "Ollama"); o != nil && len(o.Models) != 2 {
		t.Errorf("ollama models = %v", o.Models)
	}
	if h := find(res, "Hermes", KindAgent, "Hermes"); h != nil && (!strings.Contains(h.Soul, "plain-spoken") || !strings.Contains(h.Text, "owner")) {
		t.Errorf("hermes persona not read: %q %q", h.Soul, h.Text)
	}
	if k := find(res, "Hermes", KindKey, "ANTHROPIC"); k != nil && k.Secret() != "sk-hermes-secret" {
		t.Errorf("key not kept for import")
	}
	// Secrets never appear in the JSON sent to the screen.
	b, _ := json.Marshal(res)
	for _, secret := range []string{"sk-hermes-secret", "sk-libre-secret", "gsk-env-secret"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret value leaked into scan JSON")
		}
	}
	if len(res.FilesRead) == 0 {
		t.Error("files read not reported")
	}
	// Read-only: fixture unchanged is implied by no writes; check no new files in Hermes dir.
	es, _ := os.ReadDir(filepath.Join(h, ".hermes"))
	if len(es) != 4 {
		t.Errorf("hermes dir changed: %d entries", len(es))
	}
}

func TestScanEmptyHome(t *testing.T) {
	res := Scan(Roots{GOOS: "linux", Home: t.TempDir(), Getenv: func(string) string { return "" }})
	if len(res.Items()) != 0 {
		t.Errorf("empty home found %d items", len(res.Items()))
	}
}

func TestWindowsAndMacPaths(t *testing.T) {
	h := t.TempDir()
	w(t, filepath.Join(h, "AppData", "Roaming", "Jan", "data", "assistants", "a", "assistant.json"), `{"name":"Win","instructions":"Windows assistant"}`)
	w(t, filepath.Join(h, "AppData", "Roaming", "Claude", "claude_desktop_config.json"), `{"mcpServers":{"win":{"command":"x"}}}`)
	res := Scan(Roots{GOOS: "windows", Home: h, AppData: filepath.Join(h, "AppData", "Roaming"), LocalAppData: filepath.Join(h, "AppData", "Local"), Getenv: func(string) string { return "" }})
	if find(res, "Jan", KindPersona, "Win") == nil || find(res, "Claude Desktop", KindMCP, "win") == nil {
		t.Errorf("windows paths not detected: %d", len(res.Items()))
	}
	m := t.TempDir()
	w(t, filepath.Join(m, "Library", "Application Support", "Jan", "data", "assistants", "a", "assistant.json"), `{"name":"Mac","instructions":"Mac assistant"}`)
	w(t, filepath.Join(m, "Library", "Application Support", "Claude", "claude_desktop_config.json"), `{"mcpServers":{"mac":{"command":"x"}}}`)
	res = Scan(Roots{GOOS: "darwin", Home: m, Getenv: func(string) string { return "" }})
	if find(res, "Jan", KindPersona, "Mac") == nil || find(res, "Claude Desktop", KindMCP, "mac") == nil {
		t.Errorf("mac paths not detected: %d", len(res.Items()))
	}
}
