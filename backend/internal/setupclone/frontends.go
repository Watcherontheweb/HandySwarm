package setupclone

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- SillyTavern ----------

func (s *scanner) detectSillyTavern() {
	var roots []string
	for _, d := range []string{s.home("SillyTavern"), s.home(".sillytavern"), s.home("Documents", "SillyTavern")} {
		if isDir(filepath.Join(d, "data")) {
			roots = append(roots, filepath.Join(d, "data"))
		} else if isDir(filepath.Join(d, "default-user")) {
			roots = append(roots, d)
		}
	}
	if len(roots) == 0 {
		return
	}
	data := roots[0]
	users := []string{}
	for _, e := range listDir(data) {
		if e.IsDir() && isDir(filepath.Join(data, e.Name(), "characters")) || e.IsDir() && exists(filepath.Join(data, e.Name(), "settings.json")) {
			users = append(users, filepath.Join(data, e.Name()))
		}
	}
	if len(users) == 0 {
		users = []string{data}
	}
	s.noteDir(data)
	found := s.add(&Item{App: "SillyTavern", Kind: KindServer, Title: "SillyTavern", Files: []string{data}})
	found.Detail = "SillyTavern data was found."
	found.ImportDoes = "Nothing to connect: SillyTavern is a chat app, not a model server. Its characters, personas and presets are listed below."
	found.Checked = false

	var chats []Chat
	var chatFiles []string
	for _, u := range users {
		// Characters: PNG cards with embedded JSON, or JSON files.
		for _, f := range walkFiles(filepath.Join(u, "characters"), 1) {
			var card map[string]any
			switch {
			case hasExt(f, ".png"):
				b, ok := s.readFile(f)
				if !ok {
					continue
				}
				txt := pngText(b)
				if c, ok := txt["chara"]; ok {
					card = decodeMaybeBase64JSON(c)
				}
			case hasExt(f, ".json"):
				s.readJSON(f, &card)
			}
			if card == nil {
				continue
			}
			if d, ok := card["data"].(map[string]any); ok {
				card = d
			}
			name := str(card, "name")
			if name == "" {
				name = strings.TrimSuffix(baseName(f), filepath.Ext(f))
			}
			var parts []string
			if d := str(card, "description"); d != "" {
				parts = append(parts, d)
			}
			if p := str(card, "personality"); p != "" {
				parts = append(parts, "Personality: "+p)
			}
			if sc := str(card, "scenario"); sc != "" {
				parts = append(parts, "Scenario: "+sc)
			}
			if fm := str(card, "first_mes"); fm != "" {
				parts = append(parts, "Greeting: "+fm)
			}
			if sp := str(card, "system_prompt"); sp != "" {
				parts = append(parts, "System prompt: "+sp)
			}
			if len(parts) == 0 {
				continue
			}
			text := strings.Join(parts, "\n\n")
			p := s.add(&Item{App: "SillyTavern", Kind: KindPersona, Title: "Character: " + name, Text: text, Files: []string{f}})
			p.Detail = clip(text, 200)
		}

		// Settings: personas and the active system prompt.
		sp := filepath.Join(u, "settings.json")
		var st map[string]any
		if s.readJSON(sp, &st) {
			if pu, ok := st["power_user"].(map[string]any); ok {
				if personas, ok := pu["personas"].(map[string]any); ok {
					descs, _ := pu["persona_descriptions"].(map[string]any)
					var names []string
					for avatar := range personas {
						names = append(names, avatar)
					}
					sort.Strings(names)
					for _, avatar := range names {
						pname, _ := personas[avatar].(string)
						desc := ""
						if d, ok := descs[avatar].(map[string]any); ok {
							desc = str(d, "description")
						}
						if pname == "" {
							continue
						}
						text := desc
						if text == "" {
							text = "The user's persona is " + pname + "."
						}
						p := s.add(&Item{App: "SillyTavern", Kind: KindPersona, Title: "Persona: " + pname, Text: text, Files: []string{sp}})
						p.Detail = "Your own persona in SillyTavern. " + clip(desc, 160)
						p.ImportDoes = "Creates a bot in Bot Control that knows this persona description."
					}
				}
				if sys := str(pu, "sysprompt"); sys != "" {
					// older layout stored the text inline
				}
			}
			if sys := str(st, "system_prompt"); sys != "" {
				p := s.add(&Item{App: "SillyTavern", Kind: KindPersona, Title: "SillyTavern system prompt", Text: sys, Files: []string{sp}})
				p.Detail = clip(sys, 200)
			}
		}
		// System prompt presets.
		for _, dir := range []string{filepath.Join(u, "sysprompt"), filepath.Join(u, "TextGen Settings"), filepath.Join(u, "OpenAI Settings")} {
			for _, f := range walkFiles(dir, 1) {
				if !hasExt(f, ".json") {
					continue
				}
				var m map[string]any
				if !s.readJSON(f, &m) {
					continue
				}
				name := str(m, "name")
				if name == "" {
					name = strings.TrimSuffix(baseName(f), ".json")
				}
				if content := str(m, "content"); content != "" && baseName(dir) == "sysprompt" {
					p := s.add(&Item{App: "SillyTavern", Kind: KindPersona, Title: "System prompt: " + name, Text: content, Files: []string{f}})
					p.Detail = clip(content, 200)
				}
				t := num(m, "temp", "temperature", "temp_openai")
				extra := readSampling(m)
				if t != nil || extra != nil {
					p := s.add(&Item{App: "SillyTavern", Kind: KindPreset, Title: "Preset settings: " + name, Temperature: t, Sampling: extra, Files: []string{f}})
					if t != nil {
						p.Detail = "Temperature " + strings.TrimRight(strings.TrimRight(jsonFloat(*t), "0"), ".")
					} else {
						p.Detail = "Saved generation settings"
					}
					p.Model = name
				}
			}
		}
		// Chats: chats/<character>/<chat>.jsonl
		for _, f := range walkFiles(filepath.Join(u, "chats"), 2) {
			if !hasExt(f, ".jsonl") {
				continue
			}
			b, ok := s.readFile(f)
			if !ok {
				continue
			}
			chatFiles = append(chatFiles, f)
			ch := Chat{App: "SillyTavern", Title: baseName(filepath.Dir(f)) + ": " + strings.TrimSuffix(baseName(f), ".jsonl")}
			for _, line := range strings.Split(string(b), "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(line), &m) != nil {
					continue
				}
				text := str(m, "mes")
				if text == "" {
					continue
				}
				role := "assistant"
				if iu, ok := m["is_user"].(bool); ok && iu {
					role = "user"
				}
				ch.Messages = append(ch.Messages, ChatMessage{Role: role, Text: text})
			}
			if len(ch.Messages) > 0 {
				chats = append(chats, ch)
			}
		}
	}
	if len(chats) > 0 {
		h := s.add(&Item{App: "SillyTavern", Kind: KindHistory, Title: "SillyTavern chats", Chats: chats, Files: chatFiles})
		h.Detail = plural(len(chats), "saved chat", "saved chats") + "."
	}
}

func jsonFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// ---------- AnythingLLM ----------

func (s *scanner) detectAnythingLLM() {
	var dbs []string
	for _, d := range []string{filepath.Join(s.roots.configDir(), "anythingllm-desktop", "storage"), s.home("Library", "Application Support", "anythingllm-desktop", "storage"), s.home("anythingllm", "server", "storage")} {
		if p := filepath.Join(d, "anythingllm.db"); exists(p) {
			dbs = append(dbs, p)
		}
	}
	if len(dbs) == 0 {
		return
	}
	db := s.openSQLiteRO(dbs[0])
	if db == nil {
		return
	}
	defer db.Close()
	files := []string{dbs[0]}
	it := s.add(&Item{App: "AnythingLLM", Kind: KindServer, Title: "AnythingLLM", Endpoint: "http://127.0.0.1:3001", Files: files})
	it.Detail = "AnythingLLM data was found."
	it.ImportDoes = "Nothing to connect directly: AnythingLLM's workspaces are listed below as bots."
	it.Checked = false

	cols := tableColumns(db, "workspaces")
	if len(cols) == 0 {
		return
	}
	q := "SELECT id, name, COALESCE(openAiPrompt, '')"
	if !cols["openAiPrompt"] {
		q = "SELECT id, name, ''"
	}
	tempCol := "NULL"
	if cols["openAiTemp"] {
		tempCol = "openAiTemp"
	}
	rows, err := db.Query(q + ", " + tempCol + " FROM workspaces")
	if err != nil {
		return
	}
	type ws struct {
		id          int64
		name, sys   string
		temperature *float64
	}
	var list []ws
	for rows.Next() {
		var w ws
		var t *float64
		if rows.Scan(&w.id, &w.name, &w.sys, &t) == nil {
			w.temperature = t
			list = append(list, w)
		}
	}
	rows.Close()
	chatCols := tableColumns(db, "workspace_chats")
	for _, w := range list {
		text := w.sys
		if text == "" {
			text = "Answer questions using the documents and notes from the AnythingLLM workspace " + w.name + "."
		}
		p := s.add(&Item{App: "AnythingLLM", Kind: KindPersona, Title: "Workspace: " + w.name, Text: text, Temperature: w.temperature, Files: files})
		p.Detail = "AnythingLLM workspace. " + clip(w.sys, 180)
		p.ImportDoes = "Creates a bot in Bot Control with this workspace's system prompt."
		if len(chatCols) == 0 {
			continue
		}
		cr, err := db.Query("SELECT COALESCE(prompt, ''), COALESCE(response, '') FROM workspace_chats WHERE workspaceId = ? ORDER BY id LIMIT 2000", w.id)
		if err != nil {
			continue
		}
		ch := Chat{App: "AnythingLLM", Title: w.name}
		for cr.Next() {
			var prompt, resp string
			if cr.Scan(&prompt, &resp) != nil {
				continue
			}
			if prompt != "" {
				ch.Messages = append(ch.Messages, ChatMessage{Role: "user", Text: prompt})
			}
			var rj map[string]any
			if json.Unmarshal([]byte(resp), &rj) == nil {
				resp = str(rj, "text")
			}
			if resp != "" {
				ch.Messages = append(ch.Messages, ChatMessage{Role: "assistant", Text: resp})
			}
		}
		cr.Close()
		if len(ch.Messages) > 0 {
			h := s.add(&Item{App: "AnythingLLM", Kind: KindHistory, Title: "Chats in " + w.name, Chats: []Chat{ch}, Files: files})
			h.Detail = plural(len(ch.Messages), "message", "messages") + "."
		}
	}
}

// ---------- LibreChat ----------

func (s *scanner) detectLibreChat() {
	dirs := existingDirs([]string{s.home("LibreChat"), s.home("librechat"), s.home("Documents", "LibreChat")})
	if len(dirs) == 0 {
		return
	}
	dir := dirs[0]
	var files []string
	for _, n := range []string{"librechat.yaml", "librechat.yml", ".env"} {
		if exists(filepath.Join(dir, n)) {
			files = append(files, filepath.Join(dir, n))
		}
	}
	if len(files) == 0 {
		return
	}
	it := s.add(&Item{App: "LibreChat", Kind: KindServer, Title: "LibreChat", Files: files})
	it.Checked = false
	it.ImportDoes = "Nothing to connect directly. LibreChat's endpoints and keys are listed below when found."
	it.Detail = "LibreChat was found. Its chats are kept in a MongoDB database, which HandySwarm does not copy."
	for _, f := range files {
		b, ok := s.readFile(f)
		if !ok {
			continue
		}
		if baseName(f) == ".env" {
			for k, v := range envFileKeys(b) {
				if v != "" && isProviderKeyName(k) {
					s.addKey("LibreChat", k, v, f)
				}
			}
			continue
		}
		text := string(b)
		// custom endpoints with a base URL on this computer
		for _, line := range strings.Split(text, "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "- name:") {
				name := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "- name:")), "\"'")
				if name != "" {
					it.Detail += " Endpoint: " + name + "."
				}
			}
		}
	}
}

// ---------- Msty ----------

func (s *scanner) detectMsty() {
	var dirs []string
	switch s.roots.GOOS {
	case "windows":
		dirs = []string{filepath.Join(s.roots.AppData, "Msty"), filepath.Join(s.roots.AppData, "ai.msty.app")}
	case "darwin":
		dirs = []string{s.home("Library", "Application Support", "Msty"), s.home("Library", "Application Support", "ai.msty.app")}
	default:
		dirs = []string{filepath.Join(s.roots.configDir(), "Msty"), filepath.Join(s.roots.configDir(), "ai.msty.app"), filepath.Join(s.roots.dataDir(), "Msty")}
	}
	dirs = existingDirs(dirs)
	if len(dirs) == 0 {
		return
	}
	s.noteDir(dirs[0])
	it := s.add(&Item{App: "Msty", Kind: KindServer, Title: "Msty", Files: dirs})
	it.Checked = false
	it.ImportDoes = "Nothing to connect directly: Msty keeps its data in its own app database."
	it.Detail = "Msty was found. Models Msty downloaded are usually also found as model files or through its local server."
}
