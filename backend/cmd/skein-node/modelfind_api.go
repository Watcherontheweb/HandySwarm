package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/modelverify"
)

const localImportNotice = "Added from this computer. The file stays where it is. Check the model's license before using it."

func modelRunnableLicense(d modelDownload) bool {
	return knownModelLicense(d.License) || (d.LocalPath != "" && d.Format == "GGUF")
}

func (m *modelWiring) serveModelFind(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != modelFindPrefix && !strings.HasPrefix(r.URL.Path, modelFindPrefix+"/") {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		modelFlowError(w, 405, "Method not allowed.")
		return true
	}
	f := m.flow()
	principal, raw, ok := f.authorize(w, r)
	if !ok {
		return true
	}
	fm := finderFor(f)
	action := strings.TrimPrefix(r.URL.Path, modelFindPrefix)
	fail := func(err error) bool {
		modelFlowError(w, 400, err.Error())
		return true
	}
	if r.Method == http.MethodGet {
		switch action {
		case "":
			fm.mu.Lock()
			list := append([]findResult{}, fm.found...)
			status := fm.status
			folders := append([]findFolder{}, fm.settings.Folders...)
			out := map[string]any{
				"status": status, "current": fm.current, "folders_scanned": fm.dirs,
				"roots": fm.roots, "roots_done": fm.rootDone,
				"scanned": fm.settings.Scanned, "scan_id": fm.scanID,
				"errors": append([]string{}, fm.errors...), "added": fm.added,
				"min_size_mb": fm.minSizeLocked(),
			}
			fm.mu.Unlock()
			if status != "scanning" && status != "adding" {
				// Keep polling responses cheap: duplicate flags were computed at the end.
				lib := fm.library()
				for i := range list {
					for _, l := range lib {
						if sameFindPath(list[i].Resolved, l.path) {
							list[i].InLibrary = true
						}
					}
				}
			}
			out["folders"] = folders
			out["results"] = list
			out["library"] = fm.owned()
			writeBenchJSON(w, 200, out)
		case "/browse":
			p := strings.TrimSpace(r.URL.Query().Get("path"))
			if p == "" {
				p, _ = os.UserHomeDir()
			}
			if !filepath.IsAbs(p) {
				return fail(fmt.Errorf("Enter a full folder path."))
			}
			p = filepath.Clean(p)
			entries, err := os.ReadDir(p)
			if err != nil {
				return fail(fmt.Errorf("Could not open that folder."))
			}
			type child struct {
				Name string `json:"name"`
				Path string `json:"path"`
			}
			children := []child{}
			for _, e := range entries {
				cp := filepath.Join(p, e.Name())
				if e.IsDir() {
					children = append(children, child{Name: e.Name(), Path: cp})
				} else if e.Type()&os.ModeSymlink != 0 {
					if st, err := os.Stat(cp); err == nil && st.IsDir() {
						children = append(children, child{Name: e.Name(), Path: cp})
					}
				}
			}
			parent := filepath.Dir(p)
			if parent == p {
				parent = ""
			}
			roots := []string{}
			if runtime.GOOS == "windows" {
				for c := 'A'; c <= 'Z'; c++ {
					root := string(c) + ":\\"
					if st, err := os.Stat(root); err == nil && st.IsDir() {
						roots = append(roots, root)
					}
				}
			} else {
				roots = append(roots, "/")
			}
			home, _ := os.UserHomeDir()
			writeBenchJSON(w, 200, map[string]any{"path": p, "parent": parent, "folders": children, "roots": roots, "home": home})
		default:
			modelFlowError(w, 404, "Not found.")
		}
		return true
	}

	var req struct {
		Path      string   `json:"path"`
		Enabled   bool     `json:"enabled"`
		IDs       []string `json:"ids"`
		MinSizeMB *float64 `json:"min_size_mb"`
	}
	if !decodeModelFlow(w, raw, &req) {
		return true
	}
	switch action {
	case "/scan":
		if err := fm.startScan(); err != nil {
			return fail(err)
		}
	case "/cancel":
		fm.mu.Lock()
		if fm.cancel != nil {
			fm.cancel()
		}
		fm.mu.Unlock()
	case "/folders/add", "/folders/remove", "/folders/toggle", "/options":
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if fm.busyLocked() {
			modelFlowError(w, 409, "Wait for the current scan or import to finish.")
			return true
		}
		prev := fm.settings
		prev.Folders = append([]findFolder{}, fm.settings.Folders...)
		idx := -1
		p := strings.TrimSpace(req.Path)
		if p != "" {
			p = filepath.Clean(p)
		}
		for i, x := range fm.settings.Folders {
			if sameFindPath(x.Path, p) {
				idx = i
			}
		}
		switch action {
		case "/folders/add":
			if p == "" || !filepath.IsAbs(p) {
				return fail(fmt.Errorf("Enter a full folder path."))
			}
			st, err := os.Stat(p)
			if err != nil || !st.IsDir() {
				return fail(fmt.Errorf("That folder does not exist."))
			}
			if idx >= 0 {
				fm.settings.Folders[idx].Enabled = true
			} else {
				fm.settings.Folders = append(fm.settings.Folders, findFolder{Path: p, Label: "Added folder", Enabled: true})
			}
		case "/folders/remove":
			if idx < 0 {
				return fail(fmt.Errorf("That folder is not in the list."))
			}
			if fm.settings.Folders[idx].Default {
				return fail(fmt.Errorf("Default folders can be turned off."))
			}
			fm.settings.Folders = append(fm.settings.Folders[:idx:idx], fm.settings.Folders[idx+1:]...)
		case "/folders/toggle":
			if idx < 0 {
				return fail(fmt.Errorf("That folder is not in the list."))
			}
			fm.settings.Folders[idx].Enabled = req.Enabled
		case "/options":
			if req.MinSizeMB == nil || *req.MinSizeMB < 0 || *req.MinSizeMB > 1000000 {
				return fail(fmt.Errorf("Enter a minimum size of 0 MB or more."))
			}
			v := *req.MinSizeMB
			fm.settings.MinSizeMB = &v
		}
		if err := fm.saveLocked(); err != nil {
			fm.settings = prev
			modelFlowError(w, 500, err.Error())
			return true
		}
		writeBenchJSON(w, 200, map[string]any{"folders": fm.settings.Folders})
		return true
	case "/add":
		if err := fm.startAdd(req.IDs, principal); err != nil {
			return fail(err)
		}
	default:
		modelFlowError(w, 404, "Not found.")
		return true
	}
	writeBenchJSON(w, 200, map[string]any{"ok": true})
	return true
}

func (m *modelFinder) minSizeLocked() float64 {
	if m.settings.MinSizeMB == nil {
		return 100
	}
	return *m.settings.MinSizeMB
}

type ownedModel struct {
	imageModelClass
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Size     int64  `json:"size_bytes"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Source   string `json:"source"`
	ModelID  string `json:"model_id"`
	Modified int64  `json:"modified_ms"`
}

func (m *modelFinder) owned() []ownedModel {
	f := m.f
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []ownedModel{}
	for _, j := range f.jobs {
		if j.Status != "verified" && j.Status != "local_registered" {
			continue
		}
		p := f.final(j)
		kind := j.Format
		if kind == "" {
			kind = findModelType(j.File)
		}
		if kind == "" {
			kind = "GGUF"
		}
		mod := j.Updated
		status := j.Status
		if st, err := os.Stat(p); err == nil {
			mod = st.ModTime().UnixMilli()
		} else {
			status = "missing"
		}
		image := ownedImageClass(j, p)
		out = append(out, ownedModel{imageModelClass: image, ID: j.ID, Name: j.Name, Path: p, Size: j.Size, Type: kind, Status: status, Source: j.Source, ModelID: j.ModelID, Modified: mod})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (m *modelFinder) startAdd(ids []string, principal string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busyLocked() {
		return fmt.Errorf("Wait for the current scan or import to finish.")
	}
	if len(ids) == 0 {
		return fmt.Errorf("Select at least one model.")
	}
	byID := map[string]findResult{}
	for _, x := range m.found {
		byID[x.ID] = x
	}
	selected := []findResult{}
	seen := map[string]bool{}
	for _, id := range ids {
		x, ok := byID[id]
		if !ok {
			return fmt.Errorf("The scan results changed. Scan again and select the models.")
		}
		if !seen[id] {
			seen[id] = true
			selected = append(selected, x)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	previous := m.status
	m.status = "adding"
	m.errors = []string{}
	m.added = 0
	go func() {
		defer cancel()
		for _, x := range selected {
			if ctx.Err() != nil {
				break
			}
			m.mu.Lock()
			m.current = x.Path
			m.mu.Unlock()
			added, err := m.registerLocal(ctx, x, principal)
			m.mu.Lock()
			if err != nil {
				if ctx.Err() == nil {
					m.errors = append(m.errors, x.Name+": "+err.Error())
				}
			} else if added {
				m.added++
			}
			m.mu.Unlock()
		}
		m.mu.Lock()
		list := append([]findResult{}, m.found...)
		m.mu.Unlock()
		list = m.annotate(context.Background(), list)
		m.mu.Lock()
		m.found = list
		m.current = ""
		m.status = previous
		m.cancel = nil
		m.mu.Unlock()
	}()
	return nil
}

func (m *modelFinder) registerLocal(ctx context.Context, x findResult, principal string) (bool, error) {
	p, err := filepath.EvalSymlinks(x.Path)
	if err != nil {
		return false, fmt.Errorf("The file is no longer available.")
	}
	if !sameFindPath(p, x.Resolved) {
		return false, fmt.Errorf("The file changed since the scan. Scan again.")
	}
	file, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != x.Size || st.ModTime().UnixNano() != x.Modified {
		return false, fmt.Errorf("The file changed since the scan. Scan again.")
	}
	h := sha256.New()
	if _, err := io.Copy(h, modelContextReader{ctx: ctx, r: file}); err != nil {
		return false, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	res, verr := modelverify.Verify(modelContextReader{ctx: ctx, r: file}, sum)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if verr != nil || !res.Loadable() {
		if res.Unsafe || res.Format == modelverify.FormatPickle {
			return false, fmt.Errorf("This file uses the pickle format, which is not added automatically. The original file was not changed.")
		}
		return false, fmt.Errorf("This is not a supported or readable model file. The original file was not changed.")
	}
	after, err := file.Stat()
	if err != nil || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return false, fmt.Errorf("The file changed while it was being read. Scan again.")
	}
	image := classifyImageModel(x.Path)
	format := x.Type
	switch res.Format {
	case modelverify.FormatGGUF:
		format = "GGUF"
	case modelverify.FormatSafetensors:
		format = "Safetensors"
	}
	status := "verified"
	notice := localImportNotice
	if res.Format != modelverify.FormatGGUF {
		status = "local_registered"
		notice += " The built-in llama.cpp server runs GGUF files only."
	}
	if image.Image {
		status = "local_registered"
		notice = localImportNotice + " This is an image-generation file. Use an image engine such as ComfyUI."
	}
	f := m.f
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, j := range f.jobs {
		if j.Status == "verified" || j.Status == "local_registered" {
			existing := f.final(j)
			if r, e := filepath.EvalSymlinks(existing); e == nil {
				existing = r
			}
			if sameFindPath(existing, p) {
				return false, nil
			}
		}
	}
	j := &modelDownload{
		ID: modelRandomID(), ModelID: "local:" + x.Name, Name: x.Name,
		Source: "local", SourceModel: x.Name, File: filepath.Base(x.Path),
		Size: st.Size(), Received: st.Size(), SHA256: sum, License: "unknown",
		Status: status, Notice: notice, Route: "local", ApprovedBy: principal,
		Updated: time.Now().UnixMilli(), LocalPath: p, LocalOriginalPath: x.Path, Format: format,
	}
	f.jobs[j.ID] = j
	if err := f.saveLocked(); err != nil {
		delete(f.jobs, j.ID)
		return false, err
	}
	return true, nil
}
