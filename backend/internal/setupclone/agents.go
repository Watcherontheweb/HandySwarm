package setupclone

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- Hermes ----------

func (s *scanner) hermesDirs() []string {
	var out []string
	if h := s.roots.getenv("HERMES_HOME"); h != "" && s.roots.getenv("HANDYSWARM_SETUP_HOME") == "" {
		out = append(out, h)
	}
	out = append(out, s.home(".hermes"))
	if s.roots.GOOS == "windows" {
		out = append(out, filepath.Join(s.roots.LocalAppData, "hermes"))
	}
	return existingDirs(out)
}

func (s *scanner) detectHermes() {
	dirs := s.hermesDirs()
	if len(dirs) == 0 {
		return
	}
	root := dirs[0]
	s.noteDir(root)
	type prof struct{ name, dir string }
	profs := []prof{{"Hermes", root}}
	for _, e := range listDir(filepath.Join(root, "profiles")) {
		if e.IsDir() {
			profs = append(profs, prof{"Hermes profile: " + e.Name(), filepath.Join(root, "profiles", e.Name())})
		}
	}
	cmd := "hermes"
	if p, err := exec.LookPath("hermes"); err == nil {
		cmd = p
	}
	for _, pr := range profs {
		var files []string
		agents, soul := "", ""
		if b, ok := s.readFile(filepath.Join(pr.dir, "AGENTS.md")); ok {
			agents = strings.TrimSpace(string(b))
			files = append(files, filepath.Join(pr.dir, "AGENTS.md"))
		}
		if b, ok := s.readFile(filepath.Join(pr.dir, "SOUL.md")); ok {
			soul = strings.TrimSpace(string(b))
			files = append(files, filepath.Join(pr.dir, "SOUL.md"))
		}
		model := ""
		cfgPath := filepath.Join(pr.dir, "config.yaml")
		if b, ok := s.readFile(cfgPath); ok {
			files = append(files, cfgPath)
			model = yamlScalar(string(b), "default")
			if model == "" {
				model = yamlScalar(string(b), "model")
			}
		}
		if agents == "" && soul == "" && pr.dir != root {
			continue
		}
		if agents == "" && soul == "" && !exists(cfgPath) {
			continue
		}
		it := s.add(&Item{App: "Hermes", Kind: KindAgent, Title: pr.name, Text: agents, Soul: soul, Model: model, AgentKind: "hermes", Command: cmd, Files: files})
		var bits []string
		if soul != "" {
			bits = append(bits, "personality file SOUL.md")
		}
		if agents != "" {
			bits = append(bits, "instructions file AGENTS.md")
		}
		it.Detail = "Hermes agent"
		if len(bits) > 0 {
			it.Detail += " with its " + strings.Join(bits, " and its ")
		}
		if model != "" {
			it.Detail += ". Model: " + model
		}
		it.Detail += "."
		it.ImportDoes = "Adds this Hermes agent through Bring your own agent and creates a bot in Bot Control with its personality and instructions."

		if b, ok := s.readFile(filepath.Join(pr.dir, ".env")); ok {
			for k, v := range envFileKeys(b) {
				if v != "" && isProviderKeyName(k) {
					s.addKey("Hermes", k, v, filepath.Join(pr.dir, ".env"))
				}
			}
		}
		// MCP servers in Hermes config.yaml (mcp_servers:)
		if b, ok := s.readFile(cfgPath); ok {
			for name, e := range yamlMCPServers(string(b)) {
				s.addMCP("Hermes", name, e, cfgPath)
			}
		}
	}
}

// yamlMCPServers reads a simple "mcp_servers:" block:
//
//	mcp_servers:
//	  name:
//	    command: npx
//	    args: ["-y", "pkg"]
//	    url: http://host
func yamlMCPServers(text string) map[string]mcpEntry {
	out := map[string]mcpEntry{}
	lines := strings.Split(text, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "mcp_servers:" && !strings.HasPrefix(l, " ") {
			start = i
			break
		}
	}
	if start < 0 {
		return out
	}
	cur := ""
	for _, l := range lines[start+1:] {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		ind := len(l) - len(strings.TrimLeft(l, " "))
		if ind == 0 {
			break
		}
		t := strings.TrimSpace(l)
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if ind <= 2 && v == "" {
			cur = k
			out[cur] = mcpEntry{}
			continue
		}
		if cur == "" {
			continue
		}
		e := out[cur]
		switch k {
		case "command":
			e.Command = strings.Trim(v, "\"'")
		case "url":
			e.URL = strings.Trim(v, "\"'")
		case "args":
			v = strings.Trim(v, "[]")
			for _, a := range strings.Split(v, ",") {
				if a = strings.Trim(strings.TrimSpace(a), "\"'"); a != "" {
					e.Args = append(e.Args, a)
				}
			}
		}
		out[cur] = e
	}
	return out
}

// ---------- OpenClaw ----------

func (s *scanner) detectOpenClaw() {
	dirs := existingDirs([]string{s.home(".openclaw"), s.home(".clawdbot"), s.home(".moltbot")})
	if len(dirs) == 0 {
		return
	}
	root := dirs[0]
	s.noteDir(root)
	ws := filepath.Join(root, "workspace")
	var files []string
	var parts []string
	soul := ""
	for _, n := range []string{"AGENTS.md", "IDENTITY.md", "USER.md", "TOOLS.md"} {
		p := filepath.Join(ws, n)
		if b, ok := s.readFile(p); ok && strings.TrimSpace(string(b)) != "" {
			parts = append(parts, "# "+n+"\n"+strings.TrimSpace(string(b)))
			files = append(files, p)
		}
	}
	if b, ok := s.readFile(filepath.Join(ws, "SOUL.md")); ok {
		soul = strings.TrimSpace(string(b))
		files = append(files, filepath.Join(ws, "SOUL.md"))
	}
	model := ""
	cfgPath := filepath.Join(root, "openclaw.json")
	var cfg map[string]any
	if s.readJSON(cfgPath, &cfg) {
		files = append(files, cfgPath)
		if agents, ok := cfg["agents"].(map[string]any); ok {
			if d, ok := agents["defaults"].(map[string]any); ok {
				switch m := d["model"].(type) {
				case string:
					model = m
				case map[string]any:
					model = str(m, "primary")
				}
			}
		}
	}
	cmd := "openclaw"
	if p, err := exec.LookPath("openclaw"); err == nil {
		cmd = p
	}
	it := s.add(&Item{App: "OpenClaw", Kind: KindAgent, Title: "OpenClaw", Text: strings.Join(parts, "\n\n"), Soul: soul, Model: model, AgentKind: "openclaw", Command: cmd, Files: files})
	it.Detail = "OpenClaw agent"
	if soul != "" {
		it.Detail += " with a personality file SOUL.md"
	}
	if model != "" {
		it.Detail += ". Model: " + model
	}
	it.Detail += "."
	it.ImportDoes = "Adds this OpenClaw agent through Bring your own agent and creates a bot in Bot Control with its personality and instructions."
}

// ---------- MCP files ----------

type mcpEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Env     map[string]string `json:"env"`
	Enabled *bool             `json:"enabled"`
}

func (s *scanner) mcpFile(app, p string) {
	if !exists(p) {
		return
	}
	b, ok := s.readFile(p)
	if !ok {
		return
	}
	var doc struct {
		MCPServers map[string]mcpEntry `json:"mcpServers"`
		Servers    map[string]mcpEntry `json:"servers"`
		MCP        map[string]mcpEntry `json:"mcp"`
	}
	if json.Unmarshal(stripJSONC(b), &doc) != nil {
		return
	}
	all := map[string]mcpEntry{}
	for k, v := range doc.MCPServers {
		all[k] = v
	}
	for k, v := range doc.Servers {
		all[k] = v
	}
	for k, v := range doc.MCP {
		all[k] = v
	}
	var names []string
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s.addMCP(app, n, all[n], p)
	}
}

func (s *scanner) mcpDir(app, dir string) {
	for _, f := range walkFiles(dir, 2) {
		if hasExt(f, ".json", ".yaml", ".yml") && strings.Contains(strings.ToLower(baseName(f)), "mcp") || hasExt(f, ".json") {
			if hasExt(f, ".json") {
				s.mcpFile(app, f)
			}
		}
	}
}

func (s *scanner) addMCP(app, name string, e mcpEntry, file string) {
	if e.Command == "" && e.URL == "" {
		return
	}
	for _, it := range s.res.items {
		if it.Kind == KindMCP && it.MCP != nil && it.MCP.Name == name && it.MCP.Command == e.Command && it.MCP.URL == e.URL {
			return
		}
	}
	m := &MCPServer{Name: name, Command: e.Command, Args: e.Args, URL: e.URL, Env: e.Env, From: app, Enabled: false}
	it := s.add(&Item{App: app, Kind: KindMCP, Title: "Tool server: " + name, MCP: m, Files: []string{file}})
	if e.Command != "" {
		it.Detail = "Runs " + strings.TrimSpace(e.Command+" "+strings.Join(e.Args, " "))
	} else {
		it.Detail = "Connects to " + e.URL
	}
	it.Checked = false
}

func (s *scanner) detectMCPFiles() {
	claude := ""
	switch s.roots.GOOS {
	case "windows":
		claude = filepath.Join(s.roots.AppData, "Claude", "claude_desktop_config.json")
	case "darwin":
		claude = s.home("Library", "Application Support", "Claude", "claude_desktop_config.json")
	default:
		claude = filepath.Join(s.roots.configDir(), "Claude", "claude_desktop_config.json")
	}
	s.mcpFile("Claude Desktop", claude)
	s.mcpFile("Cursor", s.home(".cursor", "mcp.json"))
	s.mcpFile("Windsurf", s.home(".codeium", "windsurf", "mcp_config.json"))
	s.mcpFile("VS Code", filepath.Join(s.roots.vscodeUser(), "mcp.json"))
	s.mcpFile("Claude Code", s.home(".claude.json"))
	s.mcpFile("Gemini CLI", s.home(".gemini", "settings.json"))
}

// ---------- API keys ----------

var providerKeyNames = []string{
	"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
	"MISTRAL_API_KEY", "TOGETHER_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY", "FIREWORKS_API_KEY", "COHERE_API_KEY",
	"PERPLEXITY_API_KEY", "HF_TOKEN", "HUGGING_FACE_HUB_TOKEN",
}

func isProviderKeyName(k string) bool {
	k = strings.ToUpper(strings.TrimSpace(k))
	for _, n := range providerKeyNames {
		if k == n {
			return true
		}
	}
	return false
}

func (s *scanner) addKey(app, name, value, file string) {
	name = strings.ToUpper(name)
	for _, it := range s.res.items {
		if it.Kind == KindKey && it.keyName == name && it.secret == value {
			return
		}
	}
	it := s.add(&Item{App: app, Kind: KindKey, Title: "API key: " + name, Files: []string{file}})
	it.secret = value
	it.keyName = name
	it.Detail = "A " + name + " was found. The key itself is not shown."
	it.Checked = false
}

func (s *scanner) detectEnvKeys() {
	for _, n := range providerKeyNames {
		if v := s.roots.getenv(n); v != "" {
			s.addKey("Environment variables", n, v, "environment variable "+n)
		}
	}
}
