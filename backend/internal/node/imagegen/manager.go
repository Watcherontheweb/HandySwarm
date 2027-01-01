package imagegen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Quality preferences.
const (
	QualityAsk  = "ask"
	QualityFast = "fast"
	QualityBest = "best"
)

// NoModelMessage is shown when no image backend is set up.
const NoModelMessage = "No image model set up yet. To add one, open Task Routing, find Image generation, and either let HandySwarm download and start stable-diffusion.cpp with a model, or connect an existing ComfyUI, AUTOMATIC1111/Forge or InvokeAI server."

// Worker is one configured image backend, as advertised to the router.
type Worker struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Plugin   string `json:"plugin"`
	URL      string `json:"url"`
	APIKey   string `json:"api_key,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Workflow string `json:"workflow,omitempty"`
	Model    string `json:"model,omitempty"`
	// Capabilities always includes image_gen.
	Capabilities []string `json:"capabilities"`
	// VRAMMB is the memory the model needs, in MB.
	VRAMMB int `json:"vram_mb"`
	// SecondsPerImage is the rough time for one image. Measured after each run.
	SecondsPerImage float64 `json:"seconds_per_image"`
	Measured        bool    `json:"measured"`
	// QualityTier: 1 fast/basic, 2 good, 3 best.
	QualityTier int  `json:"quality_tier"`
	Managed     bool `json:"managed,omitempty"`
	Enabled     bool `json:"enabled"`
}

// PublicWorker is a Worker without secrets.
type PublicWorker struct {
	Worker
	HasAuth    bool   `json:"has_auth"`
	Healthy    bool   `json:"healthy"`
	Busy       bool   `json:"busy"`
	Detail     string `json:"detail,omitempty"`
	PluginName string `json:"plugin_name"`
}

type settingsFile struct {
	Version      int       `json:"version"`
	ImageQuality string    `json:"image_quality"`
	Workers      []*Worker `json:"workers"`
}

// Status is reported while a request waits.
type Status struct {
	Phase  string `json:"phase"` // queued | generating
	Worker string `json:"worker"`
	Ahead  int    `json:"ahead"`
}

type slot struct {
	mu      sync.Mutex
	busy    bool
	waiting int
}

// Manager stores image backends and routes requests.
type Manager struct {
	mu      sync.Mutex
	dir     string
	path    string
	quality string
	workers map[string]*Worker
	slots   map[string]*slot
	health  map[string]Health
	hc      *http.Client
	// BackendFor builds a backend; replaced in tests.
	BackendFor func(cfg Config) (Backend, error)
	lastStatus Status
}

// NewManager opens the image settings in dir (created on demand).
func NewManager(dir string) *Manager {
	m := &Manager{dir: dir, quality: QualityAsk, workers: map[string]*Worker{}, slots: map[string]*slot{}, health: map[string]Health{}}
	if dir != "" {
		m.path = filepath.Join(dir, "image-backends.json")
	}
	m.BackendFor = func(cfg Config) (Backend, error) { return NewBackend(cfg, m.hc) }
	m.load()
	return m
}

// Dir is where images and settings live.
func (m *Manager) Dir() string { return m.dir }

func (m *Manager) load() {
	if m.path == "" {
		return
	}
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var f settingsFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	if f.ImageQuality == QualityBest {
		m.quality = QualityBest
	} else if f.Version >= 2 && f.ImageQuality == QualityFast {
		m.quality = QualityFast
	}
	for _, w := range f.Workers {
		if w == nil || w.ID == "" {
			continue
		}
		w.Capabilities = []string{Capability}
		m.workers[w.ID] = w
	}
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	f := settingsFile{Version: 2, ImageQuality: m.quality}
	for _, w := range m.workers {
		f.Workers = append(f.Workers, w)
	}
	sort.Slice(f.Workers, func(i, j int) bool { return f.Workers[i].ID < f.Workers[j].ID })
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// Quality returns fast or best.
func (m *Manager) Quality() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quality
}

// SetQuality stores fast or best.
func (m *Manager) SetQuality(q string) error {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		q = QualityAsk
	}
	if q != QualityAsk && q != QualityFast && q != QualityBest {
		return errors.New("Choose Ask each time, Always fast or Always best")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quality = q
	return m.saveLocked()
}

// HasWorkers reports whether at least one image backend is enabled.
func (m *Manager) HasWorkers() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, w := range m.workers {
		if w.Enabled {
			return true
		}
	}
	return false
}

// Put adds or updates a worker.
func (m *Manager) Put(w Worker) (Worker, error) {
	p, ok := LookupPlugin(w.Plugin)
	if !ok {
		return Worker{}, fmt.Errorf("Unknown image backend %q", w.Plugin)
	}
	w.Plugin = p.ID
	if strings.TrimSpace(w.URL) == "" {
		w.URL = p.DefaultURL
	}
	w.URL = strings.TrimRight(strings.TrimSpace(w.URL), "/")
	if err := ValidateURL(w.URL); err != nil {
		return Worker{}, err
	}
	if w.ID == "" {
		w.ID = p.ID + "-" + strings.NewReplacer("http://", "", "https://", "", ":", "-", ".", "-", "/", "-").Replace(w.URL)
	}
	if w.Name == "" {
		w.Name = p.Name
	}
	if w.QualityTier <= 0 {
		w.QualityTier = 1
	}
	if w.QualityTier > 3 {
		w.QualityTier = 3
	}
	if w.SecondsPerImage <= 0 {
		w.SecondsPerImage = 30
	}
	w.Capabilities = []string{Capability}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.workers[w.ID]; ok {
		if w.APIKey == "" {
			w.APIKey = old.APIKey
		}
		if w.Password == "" {
			w.Password = old.Password
		}
		if w.Username == "" {
			w.Username = old.Username
		}
		if w.Workflow == "" {
			w.Workflow = old.Workflow
		}
		if w.VRAMMB == 0 {
			w.VRAMMB = old.VRAMMB
		}
		if old.Measured && !w.Measured {
			w.SecondsPerImage, w.Measured = old.SecondsPerImage, true
		}
	}
	cp := w
	m.workers[w.ID] = &cp
	return w, m.saveLocked()
}

// Remove deletes a worker.
func (m *Manager) Remove(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.workers, id)
	return m.saveLocked()
}

func (m *Manager) slotLocked(id string) *slot {
	s := m.slots[id]
	if s == nil {
		s = &slot{}
		m.slots[id] = s
	}
	return s
}

func (m *Manager) backend(w Worker) (Backend, error) {
	return m.BackendFor(Config{Plugin: w.Plugin, URL: w.URL, APIKey: w.APIKey, Username: w.Username, Password: w.Password, Workflow: w.Workflow})
}

// List returns workers with health, without secrets.
func (m *Manager) List(ctx context.Context) []PublicWorker {
	m.mu.Lock()
	var ws []Worker
	for _, w := range m.workers {
		ws = append(ws, *w)
	}
	m.mu.Unlock()
	sort.Slice(ws, func(i, j int) bool { return ws[i].ID < ws[j].ID })
	out := make([]PublicWorker, 0, len(ws))
	for _, w := range ws {
		pw := PublicWorker{Worker: w, HasAuth: w.APIKey != "" || w.Password != "" || w.Username != ""}
		pw.APIKey, pw.Password = "", ""
		if p, ok := LookupPlugin(w.Plugin); ok {
			pw.PluginName = p.Name
		}
		h := m.checkHealth(ctx, w)
		pw.Healthy, pw.Detail = h.OK, h.Detail
		m.mu.Lock()
		pw.Busy = m.slotLocked(w.ID).busy
		m.mu.Unlock()
		out = append(out, pw)
	}
	return out
}

func (m *Manager) checkHealth(ctx context.Context, w Worker) Health {
	b, err := m.backend(w)
	if err != nil {
		return Health{Detail: err.Error()}
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	h, err := b.Health(cctx)
	if err != nil && h.Detail == "" {
		h.Detail = err.Error()
	}
	m.mu.Lock()
	m.health[w.ID] = h
	m.mu.Unlock()
	return h
}

// Models lists models of one worker.
func (m *Manager) Models(ctx context.Context, id string) ([]Model, error) {
	m.mu.Lock()
	w, ok := m.workers[id]
	var cp Worker
	if ok {
		cp = *w
	}
	m.mu.Unlock()
	if !ok {
		return nil, errors.New("Unknown image backend")
	}
	b, err := m.backend(cp)
	if err != nil {
		return nil, err
	}
	return b.Models(ctx)
}

// Detect probes the usual local ports and returns plugins that answer.
func (m *Manager) Detect(ctx context.Context) []map[string]any {
	var out []map[string]any
	for _, p := range Plugins() {
		addr := fmt.Sprintf("127.0.0.1:%d", p.DefaultPort)
		conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err != nil {
			continue
		}
		conn.Close()
		b, err := m.BackendFor(Config{Plugin: p.ID, URL: p.DefaultURL})
		if err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		h, herr := b.Health(cctx)
		var models []Model
		if herr == nil && h.OK {
			models, _ = b.Models(cctx)
		}
		cancel()
		if herr == nil && h.OK {
			out = append(out, map[string]any{"plugin": p.ID, "name": p.Name, "url": p.DefaultURL, "models": models})
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out
}

// Pick chooses a worker for the preference. It returns the worker and how
// many requests are ahead of this one on it.
func Pick(quality string, ws []Worker, busy map[string]bool, waiting map[string]int) (Worker, bool) {
	if len(ws) == 0 {
		return Worker{}, false
	}
	load := func(w Worker) float64 {
		n := waiting[w.ID]
		if busy[w.ID] {
			n++
		}
		return float64(n) * w.SecondsPerImage
	}
	best := ws[0]
	for _, w := range ws[1:] {
		switch quality {
		case QualityBest:
			if w.QualityTier > best.QualityTier ||
				(w.QualityTier == best.QualityTier && load(w)+w.SecondsPerImage < load(best)+best.SecondsPerImage) {
				best = w
			}
		default: // fast: soonest finished, idle workers with the lowest expected time first
			a, b := load(w)+w.SecondsPerImage, load(best)+best.SecondsPerImage
			if a < b || (a == b && w.SecondsPerImage < best.SecondsPerImage) {
				best = w
			}
		}
	}
	return best, true
}

// Result is a finished generation.
type Result struct {
	Input     *Request `json:"-"`
	Requester string   `json:"-"`
	Image
	WorkerID   string  `json:"worker_id"`
	WorkerName string  `json:"worker_name"`
	Plugin     string  `json:"plugin"`
	Model      string  `json:"model,omitempty"`
	Seconds    float64 `json:"seconds"`
	Quality    string  `json:"image_quality"`
	Waited     bool    `json:"waited"`
	Path       string  `json:"path,omitempty"`
	File       string  `json:"file,omitempty"`
}

// Generate routes req by the saved preference. notify is called when the
// request has to wait for a busy backend.
func (m *Manager) Generate(ctx context.Context, req Request, notify func(Status)) (Result, error) {
	if err := req.Normalize(); err != nil {
		return Result{}, err
	}
	m.mu.Lock()
	quality := m.quality
	if req.Quality == QualityFast || req.Quality == QualityBest {
		quality = req.Quality
	} else if quality == QualityAsk {
		quality = QualityFast
	}
	var all []Worker
	for _, w := range m.workers {
		if w.Enabled {
			all = append(all, *w)
		}
	}
	m.mu.Unlock()
	if len(all) == 0 {
		return Result{}, errors.New(NoModelMessage)
	}
	var healthy []Worker
	for _, w := range all {
		if m.checkHealth(ctx, w).OK {
			healthy = append(healthy, w)
		}
	}
	if len(healthy) == 0 {
		return Result{}, errors.New("No image model is answering right now. Check that the image server is running, then try again. " + NoModelMessage)
	}
	m.mu.Lock()
	busy, waiting := map[string]bool{}, map[string]int{}
	for _, w := range healthy {
		s := m.slotLocked(w.ID)
		busy[w.ID], waiting[w.ID] = s.busy, s.waiting
	}
	m.mu.Unlock()
	w, _ := Pick(quality, healthy, busy, waiting)

	m.mu.Lock()
	s := m.slotLocked(w.ID)
	ahead := s.waiting
	if s.busy {
		ahead++
	}
	s.waiting++
	m.mu.Unlock()
	waited := ahead > 0
	if waited && notify != nil {
		notify(Status{Phase: "queued", Worker: w.Name, Ahead: ahead})
	}
	// Take the backend's single slot, waiting in line.
	got := make(chan struct{})
	go func() {
		s.mu.Lock()
		close(got)
	}()
	select {
	case <-got:
	case <-ctx.Done():
		go func() { <-got; s.mu.Unlock() }()
		m.mu.Lock()
		s.waiting--
		m.mu.Unlock()
		return Result{}, ctx.Err()
	}
	m.mu.Lock()
	s.waiting--
	s.busy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		s.busy = false
		m.mu.Unlock()
		s.mu.Unlock()
	}()
	if notify != nil {
		notify(Status{Phase: "generating", Worker: w.Name})
	}
	b, err := m.backend(w)
	if err != nil {
		return Result{}, err
	}
	if req.Model == "" {
		req.Model = w.Model
	}
	start := time.Now()
	img, err := b.Generate(ctx, req)
	if err != nil {
		return Result{}, err
	}
	secs := time.Since(start).Seconds()
	m.mu.Lock()
	if cur, ok := m.workers[w.ID]; ok {
		if cur.Measured {
			cur.SecondsPerImage = 0.5*cur.SecondsPerImage + 0.5*secs
		} else {
			cur.SecondsPerImage = secs
		}
		cur.Measured = true
		_ = m.saveLocked()
	}
	m.mu.Unlock()
	res := Result{Image: img, WorkerID: w.ID, WorkerName: w.Name, Plugin: w.Plugin, Model: w.Model, Seconds: secs, Quality: quality, Waited: waited}
	if m.dir != "" {
		ext := ".png"
		switch img.ContentType {
		case "image/jpeg":
			ext = ".jpg"
		case "image/webp":
			ext = ".webp"
		}
		name := fmt.Sprintf("image-%s%s", time.Now().Format("20060102-150405.000"), ext)
		dir := filepath.Join(m.dir, "images")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			p := filepath.Join(dir, name)
			if os.WriteFile(p, img.Data, 0o600) == nil {
				res.Path, res.File = p, name
			}
		}
	}
	return res, nil
}

// ImagePath returns the saved image path for a file name, refusing traversal.
func (m *Manager) ImagePath(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.Contains(name, "..") {
		return "", errors.New("bad image name")
	}
	return filepath.Join(m.dir, "images", name), nil
}
