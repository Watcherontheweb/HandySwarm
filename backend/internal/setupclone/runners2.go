package setupclone

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

// candidateDirs returns folders that exist among the candidates.
func existingDirs(cands []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range cands {
		if c != "" && !seen[c] && isDir(c) {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func ggufNames(dir string, depth int) ([]string, []string) {
	var names, files []string
	for _, f := range walkFiles(dir, depth) {
		if hasExt(f, ".gguf") && !strings.HasPrefix(strings.ToLower(baseName(f)), "mmproj") {
			names = append(names, baseName(f))
			files = append(files, f)
		}
	}
	return names, files
}

// ---------- KoboldCpp ----------

func (s *scanner) detectKoboldCpp() {
	dirs := existingDirs([]string{s.home("koboldcpp"), s.home("KoboldCpp"), s.home("Documents", "koboldcpp")})
	var settings []string
	for _, n := range []string{"koboldcpp_settings.json", "kcpp_settings.kcpps", "config.kcpps"} {
		for _, d := range append([]string{s.roots.Home}, dirs...) {
			if p := filepath.Join(d, n); exists(p) {
				settings = append(settings, p)
			}
		}
	}
	if len(dirs) == 0 && len(settings) == 0 {
		return
	}
	var models, files []string
	for _, d := range dirs {
		s.noteDir(d)
		m, f := ggufNames(d, 2)
		models = append(models, m...)
		files = append(files, f...)
	}
	model := ""
	for _, p := range settings {
		var cfg map[string]any
		if s.readJSON(p, &cfg) {
			if m := str(cfg, "model_param", "model"); m != "" {
				model = baseName(m)
			}
			files = append(files, p)
		}
	}
	it := s.add(&Item{App: "KoboldCpp", Kind: KindServer, Title: "KoboldCpp", Models: models, Endpoint: "http://127.0.0.1:5001", EngineID: "koboldcpp", Files: files})
	it.Detail = "KoboldCpp was found with " + plural(len(models), "model file", "model files") + "."
	if model != "" {
		it.Detail += " Last model used: " + model + "."
	}
}

// ---------- text-generation-webui ----------

func (s *scanner) detectTextGenWebUI() {
	dirs := existingDirs([]string{s.home("text-generation-webui"), s.home("oobabooga_windows", "text-generation-webui"), s.home("Documents", "text-generation-webui")})
	if len(dirs) == 0 {
		return
	}
	dir := dirs[0]
	s.noteDir(dir)
	models, files := ggufNames(filepath.Join(dir, "user_data", "models"), 3)
	if len(models) == 0 {
		models, files = ggufNames(filepath.Join(dir, "models"), 3)
	}
	files = append(files, dir)
	it := s.add(&Item{App: "text-generation-webui", Kind: KindServer, Title: "text-generation-webui", Models: models, Endpoint: "http://127.0.0.1:5000", Files: files})
	it.Detail = "text-generation-webui was found with " + plural(len(models), "model", "models") + ". Its OpenAI-style API runs on port 5000 when turned on."

	settings := filepath.Join(dir, "user_data", "settings.yaml")
	if b, ok := s.readFile(settings); ok {
		if mode := yamlScalar(string(b), "mode"); mode != "" {
			it.Detail += " Chat mode: " + mode + "."
		}
	}
	charDirs := []string{filepath.Join(dir, "user_data", "characters"), filepath.Join(dir, "characters")}
	for _, cd := range charDirs {
		for _, f := range walkFiles(cd, 1) {
			var name, ctx, greeting string
			switch {
			case hasExt(f, ".yaml", ".yml"):
				b, ok := s.readFile(f)
				if !ok {
					continue
				}
				name = yamlScalar(string(b), "name")
				ctx = yamlBlock(string(b), "context")
				greeting = yamlBlock(string(b), "greeting")
			case hasExt(f, ".json"):
				var m map[string]any
				if !s.readJSON(f, &m) {
					continue
				}
				name = str(m, "name")
				ctx = str(m, "context", "description")
				greeting = str(m, "greeting", "first_mes")
			default:
				continue
			}
			if name == "" {
				name = strings.TrimSuffix(baseName(f), filepath.Ext(f))
			}
			text := ctx
			if greeting != "" {
				text = strings.TrimSpace(text + "\n\nGreeting: " + greeting)
			}
			if text == "" {
				continue
			}
			p := s.add(&Item{App: "text-generation-webui", Kind: KindPersona, Title: "Character: " + name, Text: text, Files: []string{f}})
			p.Detail = clip(text, 200)
		}
	}
}

// ---------- llama.cpp ----------

func (s *scanner) detectLlamaCpp() {
	dirs := existingDirs([]string{s.home("llama.cpp", "models"), s.home(".cache", "llama.cpp"), s.home("Library", "Caches", "llama.cpp")})
	if len(dirs) == 0 {
		return
	}
	var models, files []string
	for _, d := range dirs {
		s.noteDir(d)
		m, f := ggufNames(d, 3)
		models = append(models, m...)
		files = append(files, f...)
	}
	if len(models) == 0 {
		return
	}
	it := s.add(&Item{App: "llama.cpp", Kind: KindModel, Title: "llama.cpp model files", Models: models, Files: files})
	it.Detail = plural(len(models), "GGUF model file", "GGUF model files") + " in llama.cpp's model folder."
}

// ---------- vLLM ----------

func (s *scanner) detectVLLM() {
	dirs := existingDirs([]string{s.home(".cache", "vllm"), filepath.Join(s.roots.configDir(), "vllm")})
	if len(dirs) == 0 {
		return
	}
	for _, d := range dirs {
		s.noteDir(d)
	}
	it := s.add(&Item{App: "vLLM", Kind: KindServer, Title: "vLLM", Endpoint: "http://127.0.0.1:8000", EngineID: "vllm", Files: dirs})
	it.Detail = "vLLM has been used on this computer. Its server usually runs on port 8000."
}

// ---------- LocalAI ----------

func (s *scanner) detectLocalAI() {
	dirs := existingDirs([]string{s.home("localai", "models"), s.home("LocalAI", "models"), s.home(".local-ai", "models")})
	if len(dirs) == 0 {
		return
	}
	var models, files []string
	for _, d := range dirs {
		s.noteDir(d)
		for _, f := range walkFiles(d, 2) {
			if hasExt(f, ".gguf", ".yaml", ".yml") {
				models = append(models, baseName(f))
				files = append(files, f)
			}
		}
	}
	it := s.add(&Item{App: "LocalAI", Kind: KindServer, Title: "LocalAI", Models: models, Endpoint: "http://127.0.0.1:8080", Files: files})
	it.Detail = "LocalAI was found with " + plural(len(models), "model file", "model files") + "."
}

// ---------- loose GGUF folders ----------

func (s *scanner) detectLooseGGUF() {
	cands := []string{s.home("models"), s.home("Models"), s.home("Downloads"), s.home("Documents", "models")}
	for _, d := range existingDirs(cands) {
		var models, files []string
		depth := 2
		if baseName(d) == "Downloads" {
			depth = 1
		}
		for _, f := range walkFiles(d, depth) {
			if hasExt(f, ".gguf") && !strings.HasPrefix(strings.ToLower(baseName(f)), "mmproj") {
				models = append(models, baseName(f))
				files = append(files, f)
			}
		}
		if len(models) == 0 {
			continue
		}
		s.noteDir(d)
		it := s.add(&Item{App: "Model files", Kind: KindModel, Title: "GGUF files in " + baseName(d), Models: models, Files: []string{d}})
		it.Detail = plural(len(models), "GGUF model file", "GGUF model files") + ": " + clip(strings.Join(models, ", "), 300)
	}
}

// ---------- Open WebUI ----------

func (s *scanner) detectOpenWebUI() {
	var dbs []string
	for _, d := range []string{filepath.Join(s.roots.dataDir(), "open-webui"), s.home(".open-webui"), s.home("open-webui", "backend", "data"), filepath.Join(s.roots.configDir(), "open-webui")} {
		if p := filepath.Join(d, "webui.db"); exists(p) {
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
	it := s.add(&Item{App: "Open WebUI", Kind: KindServer, Title: "Open WebUI", Endpoint: "http://127.0.0.1:8080", Files: files})
	it.Detail = "Open WebUI data was found."

	if cols := tableColumns(db, "model"); len(cols) > 0 {
		rows, err := db.Query("SELECT name, COALESCE(params, '{}'), COALESCE(meta, '{}') FROM model")
		if err == nil {
			for rows.Next() {
				var name, params, meta string
				if rows.Scan(&name, &params, &meta) != nil {
					continue
				}
				var p, m map[string]any
				_ = json.Unmarshal([]byte(params), &p)
				_ = json.Unmarshal([]byte(meta), &m)
				sys := str(p, "system")
				if sys == "" {
					continue
				}
				pi := s.add(&Item{App: "Open WebUI", Kind: KindPersona, Title: "Model preset: " + name, Text: sys, Temperature: num(p, "temperature"), Sampling: readSampling(p), Files: files})
				pi.Detail = clip(sys, 200)
			}
			rows.Close()
		}
	}
	var chats []Chat
	if cols := tableColumns(db, "chat"); len(cols) > 0 {
		rows, err := db.Query("SELECT COALESCE(title, ''), COALESCE(chat, '{}') FROM chat ORDER BY updated_at DESC LIMIT 500")
		if err == nil {
			for rows.Next() {
				var title, body string
				if rows.Scan(&title, &body) != nil {
					continue
				}
				var c struct {
					Messages []map[string]any `json:"messages"`
					History  struct {
						Messages map[string]map[string]any `json:"messages"`
					} `json:"history"`
				}
				if json.Unmarshal([]byte(body), &c) != nil {
					continue
				}
				ch := Chat{App: "Open WebUI", Title: title}
				for _, m := range c.Messages {
					if t := contentText(m["content"]); t != "" {
						ch.Messages = append(ch.Messages, ChatMessage{Role: str(m, "role"), Text: t})
					}
				}
				if len(ch.Messages) > 0 {
					chats = append(chats, ch)
				}
			}
			rows.Close()
		}
	}
	if len(chats) > 0 {
		h := s.add(&Item{App: "Open WebUI", Kind: KindHistory, Title: "Open WebUI chats", Chats: chats, Files: files})
		h.Detail = plural(len(chats), "saved chat", "saved chats") + "."
	}
}
