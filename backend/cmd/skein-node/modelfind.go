package main

// Read-only discovery of model files on this computer. Nothing is registered
// until an adult administrator selects files and adds them.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

const modelFindPrefix = "/v1/models/find"
const modelFindLimit = 5000

type findFolder struct {
	Path    string `json:"path"`
	Label   string `json:"label"`
	Default bool   `json:"default"`
	Enabled bool   `json:"enabled"`
}

type findSettings struct {
	Folders   []findFolder `json:"folders"`
	Scanned   bool         `json:"scanned"`
	MinSizeMB *float64     `json:"min_size_mb,omitempty"`
}

type findResult struct {
	imageModelClass
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Resolved    string `json:"resolved_path"`
	Size        int64  `json:"size_bytes"`
	Type        string `json:"type"`
	InLibrary   bool   `json:"in_library"`
	DuplicateOf string `json:"duplicate_of,omitempty"`
	Modified    int64  `json:"modified_ns"`
}

type modelFinder struct {
	mu       sync.Mutex
	f        *modelFlow
	settings findSettings
	status   string
	current  string
	dirs     int
	found    []findResult
	cancel   context.CancelFunc
	roots    int
	rootDone int
	errors   []string
	added    int
	scanID   string
}

var modelFinders sync.Map

func finderFor(f *modelFlow) *modelFinder {
	if v, ok := modelFinders.Load(f); ok {
		return v.(*modelFinder)
	}
	m := &modelFinder{f: f, status: "idle", found: []findResult{}, errors: []string{}}
	if raw, err := os.ReadFile(m.settingsPath()); err == nil {
		if json.Unmarshal(raw, &m.settings) != nil {
			m.settings = findSettings{}
		}
	}
	defaults := defaultFindFolders()
	if len(m.settings.Folders) == 0 {
		m.settings.Folders = defaults
	} else {
		// Newly attached drives appear as default locations.
		for _, d := range defaults {
			found := false
			for _, s := range m.settings.Folders {
				if sameFindPath(s.Path, d.Path) {
					found = true
				}
			}
			if !found {
				m.settings.Folders = append(m.settings.Folders, d)
			}
		}
	}
	v, _ := modelFinders.LoadOrStore(f, m)
	return v.(*modelFinder)
}

func (m *modelFinder) settingsPath() string {
	return filepath.Join(m.f.m.dir, "model-find.json")
}

func findKey(p string) string {
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}
func sameFindPath(a, b string) bool { return findKey(a) == findKey(b) }

func findInside(child, parent string) bool {
	c, p := findKey(child), findKey(parent)
	if c == p {
		return true
	}
	rel, err := filepath.Rel(p, c)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func defaultFindFolders() []findFolder {
	out := []findFolder{}
	add := func(label, p string) {
		p = strings.TrimSpace(p)
		if p == "" || !filepath.IsAbs(p) {
			return
		}
		p = filepath.Clean(p)
		for _, x := range out {
			if sameFindPath(x.Path, p) {
				return
			}
		}
		out = append(out, findFolder{Path: p, Label: label, Default: true, Enabled: true})
	}
	for _, root := range imageModelRoots() {
		add(root.Label, root.Path)
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		h := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
		add("Downloads", h("Downloads"))
		add("Documents", h("Documents"))
		add("LM Studio", h(".lmstudio", "models"))
		add("LM Studio", h(".cache", "lm-studio", "models"))
		add("Ollama", h(".ollama", "models"))
		add("Ollama", os.Getenv("OLLAMA_MODELS"))
		add("Hugging Face", h(".cache", "huggingface"))
		add("Hugging Face", os.Getenv("HF_HUB_CACHE"))
		add("Hugging Face", os.Getenv("HF_HOME"))
		if x := os.Getenv("XDG_CACHE_HOME"); x != "" {
			add("Hugging Face", filepath.Join(x, "huggingface"))
		}
		add("Home folder", home)
	}
	if runtime.GOOS == "windows" {
		add("AI-Sandbox", "C:\\AI-Sandbox")
		for c := 'A'; c <= 'Z'; c++ {
			root := string(c) + ":\\"
			if st, err := os.Stat(root); err == nil && st.IsDir() {
				add("Drive", root)
			}
		}
	} else {
		add("Media drives", "/media")
		add("Mounted drives", "/mnt")
		if runtime.GOOS == "darwin" {
			add("Mounted drives", "/Volumes")
		}
	}
	return out
}

var findSystemDirs = map[string]bool{
	"$recycle.bin": true, "system volume information": true, "$windows.~bt": true,
	"$windows.~ws": true, "windowsapps": true, "node_modules": true, ".git": true,
	".trash": true, ".trashes": true, ".ssh": true, ".gnupg": true, "__pycache__": true,
	".venv": true, "venv": true, "site-packages": true, ".npm": true, ".cargo": true,
	".rustup": true, "lost+found": true,
}

var findRootSystemDirs = map[string]bool{
	"proc": true, "sys": true, "dev": true, "run": true, "usr": true, "bin": true,
	"sbin": true, "lib": true, "lib32": true, "lib64": true, "libx32": true,
	"boot": true, "etc": true, "var": true, "snap": true, "windows": true,
	"program files": true, "program files (x86)": true, "programdata": true,
	"recovery": true, "perflogs": true, "system": true,
}

func skipFindDir(parent, name string) bool {
	n := strings.ToLower(name)
	if findSystemDirs[n] {
		return true
	}
	if filepath.Dir(parent) == parent && findRootSystemDirs[n] {
		return true
	}
	if runtime.GOOS == "windows" && n == "appdata" {
		return true
	}
	if strings.HasPrefix(n, ".") {
		// Explicit model-cache folders are separate scan roots.
		return true
	}
	p := strings.ToLower(filepath.Base(parent))
	if p == ".local" && n == "share" {
		return false
	}
	return filepath.Base(parent) == "Trash"
}

var findBinName = regexp.MustCompile("(?i)(pytorch_model|diffusion_pytorch_model|adapter_model|ggml|ggjt|^model|llama|qwen|mistral|mixtral|gemma|phi[-_.0-9]|deepseek|whisper|stable.?diffusion|sdxl|sd[-_.]?v?[0-9]|gpt|bert|tinyllama|codellama|yi[-_]|falcon|starcoder|nomic|embed)")

func findModelType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".gguf":
		return "GGUF"
	case ".safetensors":
		return "Safetensors"
	case ".bin":
		if findBinName.MatchString(name) {
			return "BIN"
		}
	}
	return ""
}

func findID(p string) string {
	h := sha256.Sum256([]byte(findKey(p)))
	return hex.EncodeToString(h[:12])
}

type findWalker struct {
	m        *modelFinder
	ctx      context.Context
	visited  map[string]bool
	seen     map[string]bool
	excluded []string
}

func (w *findWalker) add(name, path, kind string) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return
	}
	if kind == "" {
		return
	}
	w.m.mu.Lock()
	minSize := w.m.minSizeLocked()
	customMin := w.m.settings.MinSizeMB != nil
	w.m.mu.Unlock()
	var image imageModelClass
	if kind != "Ollama" {
		image = classifyImageModel(path)
	}
	// Image components such as LoRAs and preview VAEs are often small.
	// Keep the user's explicitly chosen minimum when one is saved.
	if float64(st.Size()) < minSize*1024*1024 && !(image.Image && !customMin) {
		return
	}
	// A second name for the same file (Hugging Face snapshot links) is one file.
	if w.seen[findKey(resolved)] {
		return
	}
	w.seen[findKey(resolved)] = true
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if len(w.m.found) >= modelFindLimit {
		return
	}
	base := name
	if kind != "Ollama" {
		base = strings.TrimSuffix(name, filepath.Ext(name))
	}
	w.m.found = append(w.m.found, findResult{
		ID: findID(resolved), Name: base, Path: path, Resolved: resolved,
		Size: st.Size(), Type: kind, Modified: st.ModTime().UnixNano(), imageModelClass: image,
	})
}

func (w *findWalker) ollama(dir string) {
	man := filepath.Join(dir, "manifests")
	count := 0
	_ = filepath.WalkDir(man, func(p string, d fs.DirEntry, err error) error {
		if w.ctx.Err() != nil {
			return fs.SkipAll
		}
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		count++
		if count > 2000 {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > 1<<20 {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var manifest struct {
			Layers []struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
			} `json:"layers"`
		}
		_ = json.Unmarshal(raw, &manifest)
		rel, _ := filepath.Rel(man, p)
		parts := strings.Split(filepath.ToSlash(rel), "/")
		name := strings.Join(parts, "/")
		if len(parts) >= 2 {
			tag := parts[len(parts)-1]
			mid := parts[:len(parts)-1]
			if len(mid) >= 2 && mid[0] == "registry.ollama.ai" {
				if mid[1] == "library" {
					mid = mid[2:]
				} else {
					mid = mid[1:]
				}
			}
			name = strings.Join(mid, "/") + ":" + tag
		}
		for _, l := range manifest.Layers {
			if l.MediaType != "application/vnd.ollama.image.model" || !ollamaDigest.MatchString(l.Digest) {
				continue
			}
			blob := filepath.Join(dir, "blobs", strings.Replace(l.Digest, ":", "-", 1))
			w.add(name, blob, "Ollama")
		}
		return nil
	})
}

var ollamaDigest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

func isFindDir(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.IsDir()
}

func (w *findWalker) walk(root string) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil || !isFindDir(resolvedRoot) {
		return
	}
	stack := []string{root}
	for len(stack) > 0 {
		if w.ctx.Err() != nil {
			return
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		key := dir
		if dir == root {
			key = resolvedRoot
		} else {
			key = filepath.Join(resolvedRoot, mustFindRel(root, dir))
		}
		if w.visited[findKey(key)] {
			continue
		}
		w.visited[findKey(key)] = true

		w.m.mu.Lock()
		w.m.current = dir
		w.m.dirs++
		full := len(w.m.found) >= modelFindLimit
		w.m.mu.Unlock()
		if full {
			return
		}

		recordImageEngineFromScan(dir)
		isOllama := isFindDir(filepath.Join(dir, "manifests")) && isFindDir(filepath.Join(dir, "blobs"))
		if isOllama {
			w.ollama(dir)
		}
		f, err := os.Open(dir)
		if err != nil {
			continue
		}
		entries, _ := f.ReadDir(-1)
		_ = f.Close()
		for i, e := range entries {
			if i%128 == 0 && w.ctx.Err() != nil {
				return
			}
			name := e.Name()
			p := filepath.Join(dir, name)
			if e.IsDir() {
				if skipFindDir(dir, name) {
					continue
				}
				excluded := false
				for _, x := range w.excluded {
					if sameFindPath(p, x) {
						excluded = true
					}
				}
				if excluded {
					continue
				}
				if isOllama && (name == "blobs" || name == "manifests") {
					continue
				}
				stack = append(stack, p)
				continue
			}
			kind := findModelType(name)
			if kind == "" {
				ext := strings.ToLower(filepath.Ext(name))
				if ext == ".ckpt" || ext == ".pth" || ext == ".bin" {
					filePath := p
					switch ext {
					case ".ckpt", ".pth":
						if classifyImageModel(filePath).Image {
							kind = imageModelFormat(filePath)
						}
					case ".bin":
						if imageExplicitFolder(filePath) && classifyImageModel(filePath).Image {
							kind = "BIN"
						}
					}
				}
			}
			if kind == "" {
				// Downloaded library files are stored under an ID folder.
				if strings.EqualFold(name, "model.gguf") {
					kind = "GGUF"
				}
			}
			if kind == "" {
				continue
			}
			if e.Type()&fs.ModeSymlink != 0 || e.Type().IsRegular() {
				// add resolves file links once and ignores linked directories.
				w.add(name, p, kind)
			}
		}
	}
}

func mustFindRel(root, dir string) string {
	r, err := filepath.Rel(root, dir)
	if err != nil {
		return ""
	}
	return r
}

func findFingerprint(p string, size int64) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	fmt.Fprintf(h, "%d:", size)
	const n = 64 * 1024
	buf := make([]byte, n)
	offsets := []int64{0}
	if size > n {
		offsets = append(offsets, size/2, size-n)
	}
	for _, off := range offsets {
		k, err := f.ReadAt(buf, off)
		if k > 0 {
			h.Write(buf[:k])
		}
		if err != nil && err != io.EOF {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

type findLibraryFile struct {
	path string
	size int64
}

func (m *modelFinder) library() []findLibraryFile {
	f := m.f
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []findLibraryFile{}
	for _, j := range f.jobs {
		if j.Status == "verified" || j.Status == "local_registered" {
			p := f.final(j)
			if r, err := filepath.EvalSymlinks(p); err == nil {
				p = r
			}
			out = append(out, findLibraryFile{path: p, size: j.Size})
		}
	}
	return out
}

func (m *modelFinder) annotate(ctx context.Context, list []findResult) []findResult {
	out := append([]findResult{}, list...)
	lib := m.library()
	cache := map[string]string{}
	fp := func(p string, size int64) string {
		k := findKey(p)
		if v, ok := cache[k]; ok {
			return v
		}
		v := findFingerprint(p, size)
		cache[k] = v
		return v
	}
	bySize := map[int64][]int{}
	for i := range out {
		out[i].InLibrary = false
		out[i].DuplicateOf = ""
		bySize[out[i].Size] = append(bySize[out[i].Size], i)
	}
	for size, ids := range bySize {
		if ctx.Err() != nil {
			break
		}
		libs := []findLibraryFile{}
		for _, l := range lib {
			if l.size == size {
				libs = append(libs, l)
			}
		}
		for n, i := range ids {
			for _, l := range libs {
				if sameFindPath(out[i].Resolved, l.path) {
					out[i].InLibrary = true
					break
				}
				a := fp(out[i].Resolved, size)
				if a != "" && a == fp(l.path, size) {
					out[i].InLibrary = true
					out[i].DuplicateOf = l.path
					break
				}
			}
			if out[i].InLibrary {
				continue
			}
			for _, j := range ids[:n] {
				a := fp(out[i].Resolved, size)
				if a != "" && a == fp(out[j].Resolved, size) {
					out[i].DuplicateOf = out[j].Path
					break
				}
			}
		}
	}
	return out
}

// Must hold m.mu.
func (m *modelFinder) saveLocked() error {
	return modelSaveJSON(m.settingsPath(), m.settings)
}

func (m *modelFinder) busyLocked() bool {
	return m.status == "scanning" || m.status == "adding"
}

func (m *modelFinder) startScan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busyLocked() {
		return errors.New("Wait for the current scan or import to finish.")
	}
	enabledAny := false
	for _, f := range m.settings.Folders {
		if f.Enabled {
			enabledAny = true
		}
	}
	for _, root := range imageModelRoots() {
		if !enabledAny {
			break
		}
		if !filepath.IsAbs(root.Path) {
			continue
		}
		exists := false
		for _, f := range m.settings.Folders {
			if sameFindPath(f.Path, root.Path) {
				exists = true
				break
			}
		}
		if !exists {
			m.settings.Folders = append(m.settings.Folders, findFolder{Path: filepath.Clean(root.Path), Label: root.Label, Default: true, Enabled: true})
		}
	}
	roots := []string{}
	excluded := []string{}
	for _, f := range m.settings.Folders {
		if f.Enabled {
			roots = append(roots, f.Path)
		} else if f.Default {
			excluded = append(excluded, f.Path)
		}
	}
	if len(roots) == 0 {
		return errors.New("Turn on or add at least one folder to search.")
	}
	m.settings.Scanned = true
	if err := m.saveLocked(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.status = "scanning"
	m.current = ""
	m.dirs = 0
	m.roots = len(roots)
	m.rootDone = 0
	m.found = []findResult{}
	m.errors = []string{}
	m.added = 0
	m.scanID = modelRandomID()
	go func() {
		defer cancel()
		// Specific default folders come first. Disabled folders must be
		// excluded wherever they are encountered, unless the user explicitly
		// enabled a custom folder inside one.
		visited := map[string]bool{}
		seen := map[string]bool{}
		for _, root := range roots {
			if ctx.Err() != nil {
				break
			}
			localExcluded := []string{}
			for _, x := range excluded {
				if !findInside(root, x) {
					localExcluded = append(localExcluded, x)
				}
			}
			w := &findWalker{m: m, ctx: ctx, visited: visited, seen: seen, excluded: localExcluded}
			w.walk(root)
			m.mu.Lock()
			m.rootDone++
			m.mu.Unlock()
		}
		m.mu.Lock()
		list := append([]findResult{}, m.found...)
		m.mu.Unlock()
		list = m.annotate(ctx, list)
		m.mu.Lock()
		m.found = list
		m.current = ""
		m.status = "done"
		if ctx.Err() != nil {
			m.status = "cancelled"
		}
		m.cancel = nil
		m.mu.Unlock()
	}()
	return nil
}
