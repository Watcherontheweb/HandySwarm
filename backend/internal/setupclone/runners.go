package setupclone

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func (s *scanner) home(parts ...string) string {
	return filepath.Join(append([]string{s.roots.Home}, parts...)...)
}

func baseName(p string) string { return filepath.Base(p) }

// ---------- Ollama ----------

func (s *scanner) detectOllama() {
	dir := s.roots.getenv("OLLAMA_MODELS")
	if dir == "" {
		dir = s.home(".ollama", "models")
	}
	man := filepath.Join(dir, "manifests")
	if !isDir(man) {
		return
	}
	s.noteDir(man)
	var models []string
	for _, f := range walkFiles(man, 5) {
		rel, _ := filepath.Rel(man, f)
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 2 {
			continue
		}
		name := strings.Join(parts[2:len(parts)-1], "/")
		if len(parts) == 2 || name == "" {
			name = parts[len(parts)-2]
		}
		if parts[0] == "registry.ollama.ai" && len(parts) > 2 && parts[1] == "library" {
			name = strings.Join(parts[2:len(parts)-1], "/")
		}
		models = append(models, name+":"+parts[len(parts)-1])
	}
	sort.Strings(models)
	it := s.add(&Item{App: "Ollama", Kind: KindServer, Title: "Ollama", Models: models, Endpoint: "http://127.0.0.1:11434", EngineID: "ollama", Files: []string{man}})
	it.Detail = "Ollama is installed with " + plural(len(models), "model", "models") + "."
	if len(models) > 0 {
		it.Detail += " Models: " + clip(strings.Join(models, ", "), 300)
	}
}

// ---------- LM Studio ----------

type lmsPreset struct {
	Name       string `json:"name"`
	Identifier string `json:"identifier"`
	Fields     []struct {
		Key   string          `json:"key"`
		Value json.RawMessage `json:"value"`
	} `json:"-"`
	LegacyFields []struct {
		Key   string          `json:"key"`
		Value json.RawMessage `json:"value"`
	} `json:"fields"`
	Operation struct {
		Fields []struct {
			Key   string          `json:"key"`
			Value json.RawMessage `json:"value"`
		} `json:"fields"`
	} `json:"operation"`
}

func (s *scanner) detectLMStudio() {
	root := s.home(".lmstudio")
	old := s.home(".cache", "lm-studio")
	if !isDir(root) && !isDir(old) {
		return
	}
	modelsDir := filepath.Join(root, "models")
	if !isDir(modelsDir) {
		modelsDir = filepath.Join(old, "models")
	}
	var models []string
	var files []string
	for _, f := range walkFiles(modelsDir, 4) {
		if hasExt(f, ".gguf", ".safetensors") && !strings.HasPrefix(strings.ToLower(baseName(f)), "mmproj") {
			rel, _ := filepath.Rel(modelsDir, f)
			models = append(models, filepath.ToSlash(rel))
		}
	}
	if isDir(root) {
		files = append(files, root)
	}
	if isDir(modelsDir) {
		s.noteDir(modelsDir)
		files = append(files, modelsDir)
	}
	it := s.add(&Item{App: "LM Studio", Kind: KindServer, Title: "LM Studio", Models: models, Endpoint: "http://127.0.0.1:1234", EngineID: "lmstudio", Files: files})
	it.Detail = "LM Studio is installed with " + plural(len(models), "downloaded model", "downloaded models") + "."

	// System prompt and sampling defaults.
	var settings map[string]any
	sp := filepath.Join(root, "settings.json")
	if s.readJSON(sp, &settings) {
		if chat, ok := settings["chat"].(map[string]any); ok {
			if sys := str(chat, "systemPrompt", "defaultSystemPrompt"); sys != "" {
				p := s.add(&Item{App: "LM Studio", Kind: KindPersona, Title: "LM Studio default system prompt", Text: sys, Files: []string{sp}})
				p.Detail = clip(sys, 200)
			}
		}
	}

	presets := filepath.Join(root, "config-presets")
	for _, f := range walkFiles(presets, 1) {
		if !hasExt(f, ".json") {
			continue
		}
		var pr lmsPreset
		if !s.readJSON(f, &pr) {
			continue
		}
		name := pr.Name
		if name == "" {
			name = strings.TrimSuffix(baseName(f), ".json")
		}
		fields := append(append([]struct {
			Key   string          `json:"key"`
			Value json.RawMessage `json:"value"`
		}{}, pr.Operation.Fields...), pr.LegacyFields...)
		var sys string
		var temp *float64
		var extras []string
		sampling := map[string]any{}
		for _, fl := range fields {
			var decoded any
			if json.Unmarshal(fl.Value, &decoded) == nil {
				sampling[fl.Key] = decoded
			}
			k := strings.ToLower(fl.Key)
			switch {
			case strings.Contains(k, "systemprompt") || strings.Contains(k, "system_prompt"):
				var v string
				if json.Unmarshal(fl.Value, &v) == nil {
					sys = v
				}
			case strings.Contains(k, "temperature"):
				var v float64
				if json.Unmarshal(fl.Value, &v) == nil {
					temp = &v
				} else {
					var o struct {
						Value float64 `json:"value"`
					}
					if json.Unmarshal(fl.Value, &o) == nil {
						temp = &o.Value
					}
				}
			default:
				extras = append(extras, fl.Key)
			}
		}
		if sys != "" {
			p := s.add(&Item{App: "LM Studio", Kind: KindPersona, Title: "Preset: " + name, Text: sys, Temperature: temp, Sampling: readSampling(sampling), Files: []string{f}})
			p.Detail = clip(sys, 200)
		}
		if extra := readSampling(sampling); temp != nil || extra != nil {
			p := s.add(&Item{App: "LM Studio", Kind: KindPreset, Title: "Preset settings: " + name, Temperature: temp, Sampling: extra, Files: []string{f}})
			if temp != nil {
				p.Detail = fmt.Sprintf("Temperature %g", *temp)
			} else {
				p.Detail = "Saved generation settings"
			}
			p.Model = name
		}
	}

	// Conversations.
	var chats []Chat
	convDir := filepath.Join(root, "conversations")
	var convFiles []string
	for _, f := range walkFiles(convDir, 1) {
		if !strings.HasSuffix(f, ".conversation.json") {
			continue
		}
		var c struct {
			Name         string `json:"name"`
			SystemPrompt string `json:"systemPrompt"`
			Messages     []struct {
				Versions []struct {
					Role    string `json:"role"`
					Content []struct {
						Type string `json:"type"`
						Text string `json:"text"`
					} `json:"content"`
				} `json:"versions"`
				CurrentlySelected int `json:"currentlySelected"`
			} `json:"messages"`
		}
		if !s.readJSON(f, &c) {
			continue
		}
		convFiles = append(convFiles, f)
		ch := Chat{App: "LM Studio", Title: c.Name}
		if strings.TrimSpace(c.SystemPrompt) != "" {
			ch.Messages = append(ch.Messages, ChatMessage{Role: "system", Text: c.SystemPrompt})
		}
		for _, m := range c.Messages {
			if len(m.Versions) == 0 {
				continue
			}
			v := m.Versions[0]
			if m.CurrentlySelected >= 0 && m.CurrentlySelected < len(m.Versions) {
				v = m.Versions[m.CurrentlySelected]
			}
			var parts []string
			for _, p := range v.Content {
				if p.Text != "" {
					parts = append(parts, p.Text)
				}
			}
			ch.Messages = append(ch.Messages, ChatMessage{Role: v.Role, Text: strings.Join(parts, "\n")})
		}
		if ch.Title == "" {
			ch.Title = "LM Studio chat"
		}
		chats = append(chats, ch)
	}
	if len(chats) > 0 {
		h := s.add(&Item{App: "LM Studio", Kind: KindHistory, Title: "LM Studio chats", Chats: chats, Files: convFiles})
		h.Detail = plural(len(chats), "saved chat", "saved chats") + "."
	}
	s.mcpFile("LM Studio", filepath.Join(root, "mcp.json"))
}

// ---------- Jan ----------

func (s *scanner) janDataDirs() []string {
	var out []string
	switch s.roots.GOOS {
	case "windows":
		out = append(out, filepath.Join(s.roots.AppData, "Jan", "data"))
	case "darwin":
		out = append(out, s.home("Library", "Application Support", "Jan", "data"))
	default:
		out = append(out, filepath.Join(s.roots.dataDir(), "Jan", "data"))
	}
	out = append(out, s.home("jan"), s.home(".jan"))
	return out
}

func (s *scanner) detectJan() {
	for _, dir := range s.janDataDirs() {
		if !isDir(dir) {
			continue
		}
		s.noteDir(dir)
		var models []string
		for _, f := range walkFiles(filepath.Join(dir, "llamacpp", "models"), 4) {
			if hasExt(f, ".gguf") && !strings.HasPrefix(strings.ToLower(baseName(f)), "mmproj") {
				models = append(models, strings.TrimSuffix(baseName(filepath.Dir(f)), "")+"/"+baseName(f))
			}
		}
		// Older Jan versions kept models under models/<id>/model.gguf with model.json.
		for _, f := range walkFiles(filepath.Join(dir, "models"), 3) {
			if hasExt(f, ".gguf") {
				models = append(models, baseName(filepath.Dir(f)))
			}
		}
		it := s.add(&Item{App: "Jan", Kind: KindServer, Title: "Jan", Models: models, Endpoint: "http://127.0.0.1:1337", EngineID: "jan", Files: []string{dir}})
		it.Detail = "Jan is installed with " + plural(len(models), "downloaded model", "downloaded models") + "."

		for _, f := range walkFiles(filepath.Join(dir, "assistants"), 2) {
			if baseName(f) != "assistant.json" {
				continue
			}
			var a map[string]any
			if !s.readJSON(f, &a) {
				continue
			}
			name := str(a, "name", "id")
			ins := str(a, "instructions")
			if name == "" || ins == "" {
				continue
			}
			p := s.add(&Item{App: "Jan", Kind: KindPersona, Title: "Assistant: " + name, Text: ins, Files: []string{f}})
			p.Detail = clip(ins, 200)
		}

		var chats []Chat
		var chatFiles []string
		for _, e := range listDir(filepath.Join(dir, "threads")) {
			if !e.IsDir() {
				continue
			}
			td := filepath.Join(dir, "threads", e.Name())
			var th map[string]any
			title := ""
			if s.readJSON(filepath.Join(td, "thread.json"), &th) {
				title = str(th, "title")
				chatFiles = append(chatFiles, filepath.Join(td, "thread.json"))
			}
			b, ok := s.readFile(filepath.Join(td, "messages.jsonl"))
			if !ok {
				continue
			}
			chatFiles = append(chatFiles, filepath.Join(td, "messages.jsonl"))
			ch := Chat{App: "Jan", Title: title}
			for _, line := range strings.Split(string(b), "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(line), &m) != nil {
					continue
				}
				text := contentText(m["content"])
				if text != "" {
					ch.Messages = append(ch.Messages, ChatMessage{Role: str(m, "role"), Text: text})
				}
			}
			if ch.Title == "" {
				ch.Title = "Jan chat"
			}
			if len(ch.Messages) > 0 {
				chats = append(chats, ch)
			}
		}
		if len(chats) > 0 {
			h := s.add(&Item{App: "Jan", Kind: KindHistory, Title: "Jan chats", Chats: chats, Files: chatFiles})
			h.Detail = plural(len(chats), "saved chat", "saved chats") + "."
		}
		return
	}
}

// contentText flattens an OpenAI-style content field (string or parts).
func contentText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, p := range c {
			if m, ok := p.(map[string]any); ok {
				if t := str(m, "text"); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		return contentText(c["parts"])
	}
	return ""
}

// ---------- GPT4All ----------

func (s *scanner) detectGPT4All() {
	dir := filepath.Join(s.roots.dataDir(), "nomic.ai", "GPT4All")
	if s.roots.GOOS == "darwin" {
		dir = s.home("Library", "Application Support", "nomic.ai", "GPT4All")
	}
	if !isDir(dir) {
		return
	}
	s.noteDir(dir)
	var models, chats []string
	var chatList []Chat
	var chatFiles []string
	for _, e := range listDir(dir) {
		n := e.Name()
		switch {
		case hasExt(n, ".gguf"):
			models = append(models, n)
		case hasExt(n, ".chat"):
			chats = append(chats, n)
			p := filepath.Join(dir, n)
			b, ok := s.readFile(p)
			if !ok {
				continue
			}
			chatFiles = append(chatFiles, p)
			if ch, ok := parseGPT4AllChat(b, strings.TrimSuffix(n, ".chat")); ok {
				chatList = append(chatList, ch)
			}
		}
	}
	it := s.add(&Item{App: "GPT4All", Kind: KindServer, Title: "GPT4All", Models: models, Endpoint: "http://127.0.0.1:4891", Files: []string{dir}})
	it.Detail = "GPT4All is installed with " + plural(len(models), "downloaded model", "downloaded models") + ". Its local server runs on port 4891 when turned on."
	if len(chatList) > 0 {
		h := s.add(&Item{App: "GPT4All", Kind: KindHistory, Title: "GPT4All chats", Chats: chatList, Files: chatFiles})
		h.Detail = plural(len(chatList), "saved chat", "saved chats") + "."
	}
}

// parseGPT4AllChat reads GPT4All's .chat files: a header, a line of dashes,
// then JSON messages.
func parseGPT4AllChat(b []byte, fallback string) (Chat, bool) {
	text := string(b)
	ch := Chat{App: "GPT4All", Title: fallback}
	body := text
	if i := strings.Index(text, "\n---"); i >= 0 {
		head := text[:i]
		if n := yamlScalar(head, "name"); n != "" {
			ch.Title = n
		}
		if j := strings.Index(text[i+1:], "\n"); j >= 0 {
			body = text[i+1+j+1:]
		}
	}
	dec := json.NewDecoder(strings.NewReader(body))
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		role := str(m, "role")
		if role == "" {
			if sender := str(m, "sender"); sender != "" {
				role = "assistant"
			} else {
				role = "user"
			}
		}
		if t := contentText(m["content"]); t != "" {
			ch.Messages = append(ch.Messages, ChatMessage{Role: role, Text: t})
		}
	}
	return ch, len(ch.Messages) > 0
}

var _ = os.DevNull
