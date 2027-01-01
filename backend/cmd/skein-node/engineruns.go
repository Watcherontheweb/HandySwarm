package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	flagValue = regexp.MustCompile("(?i)(?:^|\\s)(--?[a-z][a-z0-9-]*)(?:\\s+|=)(\"[^\"]+\"|'[^']+'|[^\\s]+)")
	modelFlag = regexp.MustCompile("(?i)(?:^|\\s)(?:-m|--model)\\s+(\"[^\"]+\"|'[^']+'|[^\\s]+)")
)

func unquoteArg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseLaunchScript(path, text string) foundRunFile {
	rf := foundRunFile{Path: path, Kind: "launch-script", Settings: map[string]string{}}
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "llama-server") || strings.Contains(low, "llama.cpp"):
		rf.Engine = "llama.cpp"
	case strings.Contains(low, "ollama"):
		rf.Engine = "ollama"
	case strings.Contains(low, "vllm"):
		rf.Engine = "vllm"
	case strings.Contains(low, "lms ") || strings.Contains(low, "lmstudio"):
		rf.Engine = "lmstudio"
	}
	if m := modelFlag.FindStringSubmatch(text); len(m) == 2 {
		rf.Model = unquoteArg(m[1])
	}
	for _, m := range flagValue.FindAllStringSubmatch(text, 40) {
		key := strings.TrimLeft(strings.ToLower(m[1]), "-")
		rf.Settings[key] = unquoteArg(m[2])
	}
	return rf
}

func parseModelfile(path, text string) foundRunFile {
	rf := foundRunFile{Path: path, Kind: "ollama-modelfile", Engine: "ollama", Settings: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			rf.Model = strings.Join(fields[1:], " ")
		case "PARAMETER":
			if len(fields) >= 3 {
				rf.Settings[strings.ToLower(fields[1])] = strings.Join(fields[2:], " ")
			}
		}
	}
	return rf
}

func scanRunFiles() []foundRunFile {
	home, err := os.UserHomeDir()
	if err != nil {
		return []foundRunFile{}
	}
	roots := []string{
		home,
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"),
		filepath.Join(home, "Downloads"),
		filepath.Join(home, ".handyswarm"),
		filepath.Join(home, ".ollama"),
		filepath.Join(home, ".lmstudio"),
	}
	out := []foundRunFile{}
	seen := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > 3 || len(out) > 200 {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if e.IsDir() {
				name := e.Name()
				if name == "node_modules" || name == ".git" || name == ".cache" {
					continue
				}
				walk(p, depth+1)
				continue
			}
			if seen[p] {
				continue
			}
			low := strings.ToLower(e.Name())
			ext := strings.ToLower(filepath.Ext(low))
			isScript := ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".sh"
			isModelfile := low == "modelfile" || strings.HasPrefix(low, "modelfile.")
			isPreset := strings.Contains(low, "preset") && ext == ".json" && strings.Contains(strings.ToLower(p), "lmstudio")
			if !isScript && !isModelfile && !isPreset {
				continue
			}
			st, err := e.Info()
			if err != nil || st.Size() > 256*1024 {
				continue
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			text := string(raw)
			seen[p] = true
			if isModelfile {
				out = append(out, parseModelfile(p, text))
				continue
			}
			if isScript {
				l := strings.ToLower(text)
				if !strings.Contains(l, "llama-server") && !strings.Contains(l, "ollama") && !strings.Contains(l, "vllm") && !strings.Contains(l, "lms ") {
					continue
				}
				out = append(out, parseLaunchScript(p, text))
				continue
			}
			rf := foundRunFile{Path: p, Kind: "lmstudio-preset", Engine: "lmstudio", Settings: map[string]string{}}
			for _, key := range []string{"contextLength", "n_ctx", "temperature", "gpu", "n_gpu_layers"} {
				re := regexp.MustCompile("\"" + key + "\"\\s*:\\s*(\"?[^\",}]+\"?)")
				if m := re.FindStringSubmatch(text); len(m) == 2 {
					rf.Settings[key] = strings.Trim(m[1], "\"")
				}
			}
			out = append(out, rf)
		}
	}
	for _, root := range roots {
		walk(root, 0)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

type browseItem struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
}

func browseEnginePath(p string) (map[string]any, error) {
	if p == "" {
		p, _ = os.UserHomeDir()
	}
	if !filepath.IsAbs(p) {
		return nil, errString("Enter a full path.")
	}
	p = filepath.Clean(p)
	st, err := os.Stat(p)
	if err != nil {
		return nil, errString("Could not open that path.")
	}
	if !st.IsDir() {
		return map[string]any{"file": p, "name": filepath.Base(p)}, nil
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, errString("Could not open that folder.")
	}
	items := []browseItem{}
	for _, e := range entries {
		items = append(items, browseItem{Name: e.Name(), Path: filepath.Join(p, e.Name()), Dir: e.IsDir()})
	}
	parent := filepath.Dir(p)
	if parent == p {
		parent = ""
	}
	return map[string]any{"path": p, "parent": parent, "items": items}, nil
}

type errString string

func (e errString) Error() string { return string(e) }

func classifyEngineFile(p string) string {
	base := strings.ToLower(filepath.Base(p))
	base = strings.TrimSuffix(base, ".exe")
	switch {
	case strings.Contains(base, "llama-server"):
		return "llama.cpp"
	case strings.Contains(base, "ollama"):
		return "ollama"
	case base == "lms" || strings.Contains(base, "lmstudio"):
		return "lmstudio"
	case strings.Contains(base, "vllm"):
		return "vllm"
	}
	return ""
}

func resolveEngineChoicePath(p string) (string, string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return "", "", errString("That engine path was not found.")
	}
	if st.IsDir() {
		for _, base := range []string{"llama-server", "ollama", "lms", "vllm"} {
			cand := filepath.Join(p, engineExeName(base))
			if modelExecutable(cand) {
				return classifyEngineFile(cand), cand, nil
			}
		}
		return "", "", errString("That folder does not contain llama-server, ollama, lms or vllm.")
	}
	if !modelExecutable(p) {
		return "", "", errString("That file is not a program HandySwarm can use as an engine.")
	}
	eng := classifyEngineFile(p)
	if eng == "" {
		return "", "", errString("That program is not a recognized engine. Choose llama-server, ollama, lms or vllm.")
	}
	return eng, p, nil
}
