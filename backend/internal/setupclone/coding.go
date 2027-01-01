package setupclone

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- Continue ----------

func (s *scanner) detectContinue() {
	dir := s.home(".continue")
	if !isDir(dir) {
		return
	}
	s.noteDir(dir)
	found := false
	if p := filepath.Join(dir, "config.yaml"); exists(p) {
		if b, ok := s.readFile(p); ok {
			found = true
			text := string(b)
			// models: list entries with "- name:" and "model:" and "roles:"
			var names []string
			var chatModel string
			cur := ""
			inModels := false
			for _, line := range strings.Split(text, "\n") {
				t := strings.TrimSpace(line)
				if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "-") && strings.HasSuffix(t, ":") {
					inModels = t == "models:"
					continue
				}
				if !inModels {
					continue
				}
				if strings.HasPrefix(t, "- name:") {
					cur = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "- name:")), "\"'")
					names = append(names, cur)
					continue
				}
				if strings.HasPrefix(t, "model:") && cur != "" && chatModel == "" {
					chatModel = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "model:")), "\"'")
				}
			}
			model := chatModel
			if model == "" && len(names) > 0 {
				model = names[0]
			}
			if model != "" {
				it := s.add(&Item{App: "Continue", Kind: KindCoding, Title: "Continue model: " + model, Model: model, Models: names, Files: []string{p}})
				it.Detail = "Continue is set to use " + model + "."
			}
		}
	}
	if p := filepath.Join(dir, "config.json"); exists(p) {
		var cfg struct {
			Models []struct {
				Title    string `json:"title"`
				Model    string `json:"model"`
				Provider string `json:"provider"`
			} `json:"models"`
			SystemMessage string `json:"systemMessage"`
		}
		if s.readJSON(p, &cfg) {
			found = true
			if len(cfg.Models) > 0 {
				m := cfg.Models[0]
				name := m.Model
				if name == "" {
					name = m.Title
				}
				var all []string
				for _, x := range cfg.Models {
					all = append(all, x.Title)
				}
				it := s.add(&Item{App: "Continue", Kind: KindCoding, Title: "Continue model: " + name, Model: name, Models: all, Files: []string{p}})
				it.Detail = "Continue is set to use " + name + "."
			}
			if strings.TrimSpace(cfg.SystemMessage) != "" {
				it := s.add(&Item{App: "Continue", Kind: KindPrompt, Title: "Continue system message", Text: cfg.SystemMessage, Files: []string{p}})
				it.Detail = clip(cfg.SystemMessage, 200)
			}
		}
	}
	// Rules
	for _, f := range walkFiles(filepath.Join(dir, "rules"), 2) {
		if !hasExt(f, ".md", ".txt") {
			continue
		}
		if b, ok := s.readFile(f); ok && strings.TrimSpace(string(b)) != "" {
			it := s.add(&Item{App: "Continue", Kind: KindPrompt, Title: "Continue rule: " + baseName(f), Text: string(b), Files: []string{f}})
			it.Detail = clip(string(b), 200)
		}
	}
	s.mcpDir("Continue", filepath.Join(dir, "mcpServers"))
	_ = found
}

// ---------- Cline ----------

func (s *scanner) detectCline() {
	gs := filepath.Join(s.roots.vscodeUser(), "globalStorage", "saoudrizwan.claude-dev")
	data := s.home(".cline", "data")
	if d := s.roots.getenv("CLINE_DIR"); d != "" {
		data = filepath.Join(d, "data")
	}
	rules := s.home("Documents", "Cline", "Rules")
	if !isDir(gs) && !isDir(data) && !isDir(rules) {
		return
	}
	for _, p := range []string{filepath.Join(gs, "globalState.json"), filepath.Join(data, "globalState.json")} {
		var st map[string]any
		if !s.readJSON(p, &st) {
			continue
		}
		model := str(st, "actModeApiModelId", "planModeApiModelId", "ollamaModelId", "lmStudioModelId", "openRouterModelId", "openAiModelId", "apiModelId")
		if model != "" {
			it := s.add(&Item{App: "Cline", Kind: KindCoding, Title: "Cline model: " + model, Model: model, Files: []string{p}})
			it.Detail = "Cline is set to use " + model + "."
		}
		if ci := str(st, "customInstructions", "clineCustomInstructions"); ci != "" {
			it := s.add(&Item{App: "Cline", Kind: KindPrompt, Title: "Cline custom instructions", Text: ci, Files: []string{p}})
			it.Detail = clip(ci, 200)
		}
		break
	}
	for _, p := range []string{filepath.Join(gs, "settings", "cline_mcp_settings.json"), filepath.Join(data, "settings", "cline_mcp_settings.json")} {
		s.mcpFile("Cline", p)
	}
	for _, f := range walkFiles(rules, 1) {
		if b, ok := s.readFile(f); ok && strings.TrimSpace(string(b)) != "" {
			it := s.add(&Item{App: "Cline", Kind: KindPrompt, Title: "Cline rule: " + baseName(f), Text: string(b), Files: []string{f}})
			it.Detail = clip(string(b), 200)
		}
	}
}

// ---------- Aider ----------

func (s *scanner) detectAider() {
	var files []string
	for _, n := range []string{".aider.conf.yml", ".aider.conf.yaml", ".aider.model.settings.yml"} {
		if p := s.home(n); exists(p) {
			files = append(files, p)
		}
	}
	if len(files) == 0 {
		return
	}
	for _, p := range files {
		b, ok := s.readFile(p)
		if !ok {
			continue
		}
		text := string(b)
		if m := yamlScalar(text, "model"); m != "" {
			it := s.add(&Item{App: "Aider", Kind: KindCoding, Title: "Aider model: " + m, Model: m, Files: []string{p}})
			it.Detail = "Aider is set to use " + m + "."
		}
		for k, v := range envFileKeys([]byte(strings.ReplaceAll(text, ": ", "="))) {
			_ = k
			_ = v
		}
	}
	if p := s.home(".aider.chat.history.md"); exists(p) {
		if b, ok := s.readFile(p); ok {
			ch := parseAiderHistory(string(b))
			if len(ch.Messages) > 0 {
				h := s.add(&Item{App: "Aider", Kind: KindHistory, Title: "Aider chat history", Chats: []Chat{ch}, Files: []string{p}})
				h.Detail = plural(len(ch.Messages), "message", "messages") + "."
			}
		}
	}
}

func parseAiderHistory(text string) Chat {
	ch := Chat{App: "Aider", Title: "Aider chat history"}
	role := ""
	var cur []string
	flush := func() {
		if role != "" && strings.TrimSpace(strings.Join(cur, "\n")) != "" {
			ch.Messages = append(ch.Messages, ChatMessage{Role: role, Text: strings.TrimSpace(strings.Join(cur, "\n"))})
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "#### "):
			if role != "user" {
				flush()
				role = "user"
			}
			cur = append(cur, strings.TrimPrefix(line, "#### "))
		case strings.HasPrefix(line, "# "):
			// session header
		case strings.HasPrefix(line, "> "):
			// tool output
		default:
			if role != "assistant" {
				flush()
				role = "assistant"
			}
			cur = append(cur, line)
		}
	}
	flush()
	return ch
}

// ---------- OpenCode ----------

func (s *scanner) detectOpenCode() {
	dir := filepath.Join(s.roots.configDir(), "opencode")
	var cfgPath string
	for _, n := range []string{"opencode.json", "opencode.jsonc", "config.json"} {
		if p := filepath.Join(dir, n); exists(p) {
			cfgPath = p
			break
		}
	}
	if cfgPath == "" {
		return
	}
	b, ok := s.readFile(cfgPath)
	if !ok {
		return
	}
	var cfg struct {
		Model        string   `json:"model"`
		SmallModel   string   `json:"small_model"`
		Instructions []string `json:"instructions"`
		Providers    map[string]struct {
			Name     string `json:"name"`
			Settings struct {
				BaseURL string `json:"baseURL"`
				APIKey  string `json:"apiKey"`
			} `json:"settings"`
			Options struct {
				BaseURL string `json:"baseURL"`
				APIKey  string `json:"apiKey"`
			} `json:"options"`
			Models map[string]any `json:"models"`
		} `json:"providers"`
		Provider map[string]struct {
			Name    string `json:"name"`
			Options struct {
				BaseURL string `json:"baseURL"`
				APIKey  string `json:"apiKey"`
			} `json:"options"`
			Models map[string]any `json:"models"`
		} `json:"provider"`
		MCP map[string]mcpEntry `json:"mcp"`
	}
	if json.Unmarshal(stripJSONC(b), &cfg) != nil {
		return
	}
	if cfg.Model != "" {
		model := cfg.Model
		if _, m, ok := strings.Cut(cfg.Model, "/"); ok {
			model = m
		}
		it := s.add(&Item{App: "OpenCode", Kind: KindCoding, Title: "OpenCode model: " + cfg.Model, Model: model, Files: []string{cfgPath}})
		it.Detail = "OpenCode is set to use " + cfg.Model + "."
	}
	type prov struct{ name, base, key string }
	provs := map[string]prov{}
	for id, p := range cfg.Providers {
		base := p.Settings.BaseURL
		if base == "" {
			base = p.Options.BaseURL
		}
		key := p.Settings.APIKey
		if key == "" {
			key = p.Options.APIKey
		}
		provs[id] = prov{p.Name, base, key}
	}
	for id, p := range cfg.Provider {
		provs[id] = prov{p.Name, p.Options.BaseURL, p.Options.APIKey}
	}
	var ids []string
	for id := range provs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := provs[id]
		if isLocalURL(p.base) {
			name := p.name
			if name == "" {
				name = id
			}
			it := s.add(&Item{App: "OpenCode", Kind: KindServer, Title: "Model server: " + name, Endpoint: trimV1(p.base), Files: []string{cfgPath}})
			it.Detail = "OpenCode uses the model server at " + p.base + "."
		} else if p.key != "" && !strings.HasPrefix(p.key, "{env:") {
			s.addKey("OpenCode", strings.ToUpper(id)+"_API_KEY", p.key, cfgPath)
		}
	}
	for _, ins := range cfg.Instructions {
		p := ins
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		if b, ok := s.readFile(p); ok && strings.TrimSpace(string(b)) != "" {
			it := s.add(&Item{App: "OpenCode", Kind: KindPrompt, Title: "OpenCode instructions: " + baseName(p), Text: string(b), Files: []string{p}})
			it.Detail = clip(string(b), 200)
		}
	}
	if b, ok := s.readFile(filepath.Join(dir, "AGENTS.md")); ok && strings.TrimSpace(string(b)) != "" {
		it := s.add(&Item{App: "OpenCode", Kind: KindPrompt, Title: "OpenCode global AGENTS.md", Text: string(b), Files: []string{filepath.Join(dir, "AGENTS.md")}})
		it.Detail = clip(string(b), 200)
	}
	for name, e := range cfg.MCP {
		s.addMCP("OpenCode", name, e, cfgPath)
	}
}

func stripJSONC(b []byte) []byte {
	var out []byte
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '/' {
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out = append(out, '\n')
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '*' {
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		out = append(out, c)
	}
	return out
}

func isLocalURL(u string) bool {
	u = strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(u, "http://127.") || strings.HasPrefix(u, "http://localhost") || strings.HasPrefix(u, "http://" + "0.0.0.0") || strings.HasPrefix(u, "http://[::1]")
}

func trimV1(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	return strings.TrimSuffix(u, "/v1")
}

var _ = os.DevNull
