package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type findFolderRoot struct {
	Path  string
	Label string
}

func imageIsDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func imageIsFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func imageHasFile(dir string, names ...string) bool {
	for _, n := range names {
		if imageIsFile(filepath.Join(dir, n)) {
			return true
		}
	}
	return false
}

func imageHasDir(dir string, names ...string) bool {
	for _, n := range names {
		if imageIsDir(filepath.Join(dir, n)) {
			return true
		}
	}
	return false
}

func identifyImageEngine(dir string) (detectedEngine, bool) {
	if dir == "" || !imageIsDir(dir) {
		return detectedEngine{}, false
	}
	base := strings.ToLower(filepath.Base(dir))
	if imageHasFile(dir, "main.py") && imageHasDir(dir, "comfy", "comfy_extras") {
		return detectedEngine{Engine: "comfyui", Name: "ComfyUI (image engine)", Path: dir, Source: "image-engine"}, true
	}
	if strings.Contains(base, "fooocus") && imageHasFile(dir, "entry_with_update.py", "launch.py") && (imageHasFile(dir, "fooocus_version.py") || imageHasDir(dir, "modules")) {
		return detectedEngine{Engine: "fooocus", Name: "Fooocus (image engine)", Path: dir, Source: "image-engine"}, true
	}
	if strings.Contains(base, "forge") && imageHasFile(dir, "launch.py", "webui.py") && imageHasDir(dir, "modules") && imageHasFile(dir, "webui.sh", "webui-user.bat", "webui.bat") {
		return detectedEngine{Engine: "forge", Name: "Forge (image engine)", Path: dir, Source: "image-engine"}, true
	}
	if imageHasFile(dir, "launch.py", "webui.py") && imageHasDir(dir, "modules") && imageHasFile(dir, "webui.sh", "webui-user.bat", "webui.bat") {
		return detectedEngine{Engine: "a1111", Name: "Automatic1111 (image engine)", Path: dir, Source: "image-engine"}, true
	}
	return detectedEngine{}, false
}

var imageDiscoveryMu sync.Mutex
var imageDiscoveryCachedAt time.Time
var imageDiscoveryCached []detectedEngine

func imageEngineInstalls() []detectedEngine {
	out := imageEngineInstallsCached()
	seen := map[string]bool{}
	for _, e := range out {
		key := e.Path
		if r, err := filepath.EvalSymlinks(key); err == nil {
			key = r
		}
		seen[findKey(key)] = true
	}
	imageScannedEngines.Lock()
	scanned := make([]detectedEngine, 0, len(imageScannedEngines.items))
	for _, e := range imageScannedEngines.items {
		scanned = append(scanned, e)
	}
	imageScannedEngines.Unlock()
	sort.Slice(scanned, func(i, j int) bool { return scanned[i].Path < scanned[j].Path })
	for _, e := range scanned {
		key := e.Path
		if r, err := filepath.EvalSymlinks(key); err == nil {
			key = r
		}
		if !seen[findKey(key)] {
			if current, ok := identifyImageEngine(e.Path); ok {
				seen[findKey(key)] = true
				out = append(out, current)
			}
		}
	}
	return out
}

func imageEngineInstallsCached() []detectedEngine {
	imageDiscoveryMu.Lock()
	if imageDiscoveryCached != nil && time.Since(imageDiscoveryCachedAt) < 30*time.Second {
		out := make([]detectedEngine, len(imageDiscoveryCached))
		copy(out, imageDiscoveryCached)
		imageDiscoveryMu.Unlock()
		return out
	}
	imageDiscoveryMu.Unlock()

	out := imageDiscoverEngines()

	imageDiscoveryMu.Lock()
	imageDiscoveryCachedAt = time.Now()
	imageDiscoveryCached = make([]detectedEngine, len(out))
	copy(imageDiscoveryCached, out)
	imageDiscoveryMu.Unlock()
	return out
}

func imageDiscoverEngines() []detectedEngine {
	seen := map[string]bool{}
	var out []detectedEngine
	add := func(dir string) {
		if dir == "" {
			return
		}
		key := filepath.Clean(dir)
		if seen[key] {
			return
		}
		seen[key] = true
		if e, ok := identifyImageEngine(key); ok {
			out = append(out, e)
		}
	}

	home, _ := os.UserHomeDir()

	var priority []string
	var parents []string

	if v := os.Getenv("COMFYUI_PATH"); v != "" && filepath.IsAbs(v) {
		priority = append(priority, v)
	}

	if runtime.GOOS == "windows" {
		priority = append(priority,
			`C:\AI-Sandbox\imagegen\ComfyUI_windows_portable\ComfyUI`,
			`C:\AI-Sandbox\imagegen`,
			`C:\AI-Sandbox`,
		)
		if home != "" {
			priority = append(priority, filepath.Join(home, "Documents", "ComfyUI"))
		}
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			priority = append(priority, filepath.Join(v, "Comfy-Desktop", "ComfyUI-Installs"))
		}
		parents = append(parents, `C:\AI-Sandbox\imagegen`, `C:\AI-Sandbox`)
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			parents = append(parents, filepath.Join(v, "Comfy-Desktop", "ComfyUI-Installs"), filepath.Join(v, "Programs"))
		}
		for c := 'A'; c <= 'Z'; c++ {
			root := string(c) + `:\`
			if imageIsDir(root) {
				parents = append(parents, root)
			}
		}
	}

	if home != "" {
		parents = append(parents,
			home,
			filepath.Join(home, "Documents"),
			filepath.Join(home, "Desktop"),
			filepath.Join(home, "Downloads"),
			filepath.Join(home, "AI"),
			filepath.Join(home, "ai"),
			filepath.Join(home, "StabilityMatrix", "Data", "Packages"),
			filepath.Join(home, "StabilityMatrix"),
		)
		if runtime.GOOS == "darwin" {
			parents = append(parents, filepath.Join(home, "ComfyUI-Installs"))
		}
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		parents = append(parents, "/opt")
	}

	// First check priority locations directly.
	for _, p := range priority {
		add(p)
	}
	// Then check parents directly.
	for _, p := range parents {
		add(p)
	}

	// Breadth-first: one level of children, plus child/ComfyUI.
	for _, p := range parents {
		if !imageIsDir(p) {
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			if runtime.GOOS == "windows" && imageIsWindowsSystemFolder(name) {
				continue
			}
			child := filepath.Join(p, name)
			if !imageIsDir(child) {
				continue
			}
			add(child)
			add(filepath.Join(child, "ComfyUI"))
		}
	}
	return out
}

func imageIsWindowsSystemFolder(name string) bool {
	switch strings.ToLower(name) {
	case "windows", "program files", "program files (x86)", "programdata", "perflogs", "recovery", "system volume information", "$recycle.bin", "intel", "msocache", "boot", "config.msi":
		return true
	}
	return false
}

func imageModelRoots() []findFolderRoot {
	seen := map[string]bool{}
	var out []findFolderRoot
	add := func(p, label string) {
		if p == "" || !imageIsDir(p) || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, findFolderRoot{Path: p, Label: label})
	}
	for _, e := range imageEngineInstalls() {
		switch e.Engine {
		case "comfyui":
			add(filepath.Join(e.Path, "models"), "ComfyUI models")
			for _, extra := range imageParseExtraModelPaths(e.Path) {
				add(extra, "ComfyUI extra models")
			}
		case "fooocus":
			add(filepath.Join(e.Path, "models"), "Fooocus models")
		case "a1111", "forge":
			add(filepath.Join(e.Path, "models"), e.Name+" models")
			add(filepath.Join(e.Path, "embeddings"), e.Name+" embeddings")
		}
	}
	home, _ := os.UserHomeDir()
	if v := os.Getenv("HF_HOME"); v != "" {
		add(filepath.Join(v, "hub"), "Hugging Face hub")
	}
	if v := os.Getenv("HF_HUB_CACHE"); v != "" {
		add(v, "Hugging Face hub")
	}
	if v := os.Getenv("XDG_CACHE_HOME"); v != "" {
		add(filepath.Join(v, "huggingface", "hub"), "Hugging Face hub")
	}
	if home != "" {
		add(filepath.Join(home, ".cache", "huggingface", "hub"), "Hugging Face hub")
	}
	return out
}

func imageParseExtraModelPaths(root string) []string {
	config := filepath.Join(root, "extra_model_paths.yaml")
	info, err := os.Stat(config)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256*1024 {
		return nil
	}
	data, err := os.ReadFile(config)
	if err != nil {
		return nil
	}
	basePath := root
	var results []string
	seen := map[string]bool{}
	unquote := func(v string) string {
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			return v[1 : len(v)-1]
		}
		return v
	}
	addPath := func(p string) {
		p = unquote(p)
		if p == "" {
			return
		}
		var resolved string
		if filepath.IsAbs(p) {
			resolved = filepath.Clean(p)
		} else {
			resolved = filepath.Join(basePath, filepath.FromSlash(p))
		}
		if seen[resolved] || !imageIsDir(resolved) {
			return
		}
		seen[resolved] = true
		results = append(results, resolved)
	}

	lines := strings.Split(string(data), "\n")
	inBlock := false
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		trimmed := strings.TrimSpace(raw)
		if inBlock {
			if indent > 0 && !strings.Contains(trimmed, ":") {
				addPath(trimmed)
				continue
			}
			inBlock = false
		}
		idx := strings.Index(trimmed, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:idx])
		val := unquote(strings.TrimSpace(trimmed[idx+1:]))
		if indent == 0 {
			basePath = root
		}
		if key == "custom_nodes" || key == "is_default" {
			continue
		}
		if key == "base_path" {
			if val != "" && !strings.HasPrefix(val, "|") && !strings.HasPrefix(val, ">") {
				if filepath.IsAbs(val) {
					basePath = filepath.Clean(val)
				} else {
					basePath = filepath.Join(root, filepath.FromSlash(val))
				}
			}
			continue
		}
		if val == "|" || val == ">" || val == "|-" || val == ">-" || val == "|+" || val == ">+" {
			inBlock = true
			continue
		}
		if val != "" {
			addPath(val)
		}
	}
	return results
}
