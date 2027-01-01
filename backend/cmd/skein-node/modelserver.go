package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"skeinworks/shim/pkg/bugreport"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/swarmdecomp"
)

const noModelEngine = "No supported engine is installed. Use Install engine to download the official llama.cpp build, then check again."

type localModelSettings struct {
	Context        int    `json:"context_size"`
	Threads        int    `json:"threads"`
	Parallel       int    `json:"parallel"`
	Batch          int    `json:"batch_size"`
	Device         string `json:"device"`
	FlashAttention string `json:"flash_attention"`
	CacheType      string `json:"cache_type"`
	GPULayers      int    `json:"gpu_layers,omitempty"`
}

// localModelProfile is the portable description of a model server on this
// machine. Its ID is the worker ID registered with the lifecycle manager.
type localModelProfile struct {
	ID         string              `json:"id"`
	DownloadID string              `json:"download_id"`
	Name       string              `json:"name"`
	Engine     string              `json:"engine"`
	SHA256     string              `json:"sha256"`
	Port       int                 `json:"port"`
	Settings   localModelSettings  `json:"settings"`
	Previous   *localModelSettings `json:"previous_settings,omitempty"`
	MMProj     string              `json:"mmproj,omitempty"`
	Revision   int                 `json:"revision"`
}

type localModelFile struct {
	Version  int                           `json:"version"`
	Profiles map[string]*localModelProfile `json:"profiles"`
}

type localModelRuntime struct {
	starting bool
	err      string
	log      func() string
	cancel   context.CancelFunc
	done     chan struct{}
}

type localModelServers struct {
	f        *modelFlow
	op       sync.Mutex
	mu       sync.Mutex
	init     sync.Once
	manager  *swarmdecomp.ModelLifecycleManager
	sandbox  modelSandbox
	find     func() string
	path     string
	profiles map[string]*localModelProfile
	runtime  map[string]*localModelRuntime
	loadErr  error
	closed   bool

	tuning    *modelTuningState
	checkMu   sync.Mutex
	checkedAt time.Time
	checkErr  error
}

func defaultLocalModelSettings() localModelSettings {
	threads := runtime.NumCPU()
	if threads > 4 {
		threads = 4
	}
	return localModelSettings{Context: 4096, Threads: threads, Parallel: 1, Batch: 512, Device: "cpu", FlashAttention: "auto", CacheType: "f16"}
}

func validateLocalSettings(s localModelSettings) error {
	switch {
	case s.Context < 512 || s.Context > 131072:
		return errors.New("Context size must be between 512 and 131072.")
	case s.Threads < 1 || s.Threads > runtime.NumCPU():
		return fmt.Errorf("CPU threads must be between 1 and %d.", runtime.NumCPU())
	case s.Parallel < 1 || s.Parallel > 8:
		return errors.New("Parallel requests must be between 1 and 8.")
	case s.Batch < 32 || s.Batch > 4096:
		return errors.New("Batch size must be between 32 and 4096.")
	case s.Device != "cpu" && s.Device != "nvidia":
		return errors.New("Choose the CPU or an NVIDIA GPU.")
	case s.FlashAttention != "auto" && s.FlashAttention != "on" && s.FlashAttention != "off":
		return errors.New("Flash attention must be auto, on or off.")
	case s.CacheType != "f16" && s.CacheType != "q8_0" && s.CacheType != "q4_0":
		return errors.New("Choose a supported cache type.")
	}
	return nil
}

func validLocalProfileName(s string) bool {
	if s == "" || len([]rune(s)) > 80 {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._()-", r) {
			return false
		}
	}
	return true
}

func cleanLocalProfileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if len([]rune(b.String())) >= 80 {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" ._()-", r) {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "Local model"
	}
	return out
}

func localModelID(download string) string { return "local-" + download[:24] }

func (p localModelProfile) endpoint() string {
	return "http://127.0.0.1:" + strconv.Itoa(p.Port)
}

func (f *modelFlow) servers() *localModelServers {
	f.mu.Lock()
	if f.serverSet == nil {
		s := &localModelServers{
			f: f, sandbox: runnerModelSandbox{m: f.m}, find: findLlamaServer,
			profiles: map[string]*localModelProfile{}, runtime: map[string]*localModelRuntime{},
		}
		if f.p != nil && f.p.swarm != nil {
			s.manager = f.p.swarm.lifecycle
		}
		if f.m.dir != "" {
			s.path = filepath.Join(f.m.dir, "servers", "profiles.json")
		}
		f.serverSet = s
		f.extraClose = s.close
		s.load()
	}
	s := f.serverSet
	f.mu.Unlock()
	s.init.Do(func() {
		s.mu.Lock()
		list := s.copiesLocked()
		s.mu.Unlock()
		for _, p := range list {
			_ = s.register(p)
		}
	})
	return s
}

func (s *localModelServers) load() {
	if s.path == "" {
		s.loadErr = errors.New("This node has no storage for models.")
		return
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var data localModelFile
	if err == nil {
		err = json.Unmarshal(raw, &data)
	}
	if err == nil && data.Version != 1 {
		err = errors.New("unsupported version")
	}
	if err == nil {
		for id, p := range data.Profiles {
			if p == nil || !modelHex16.MatchString(p.DownloadID) || id != localModelID(p.DownloadID) || p.ID != id {
				err = errors.New("invalid profile")
				break
			}
		}
	}
	if err != nil {
		s.loadErr = errors.New("The saved model server profiles could not be read. No files were changed.")
		return
	}
	if data.Profiles != nil {
		s.profiles = data.Profiles
	}
}

func (s *localModelServers) copiesLocked() []localModelProfile {
	out := make([]localModelProfile, 0, len(s.profiles))
	for _, p := range s.profiles {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *localModelServers) get(id string) (localModelProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[id]
	if !ok {
		return localModelProfile{}, false
	}
	return *p, true
}

func (s *localModelServers) store(p localModelProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	next := map[string]*localModelProfile{}
	for id, old := range s.profiles {
		next[id] = old
	}
	cp := p
	next[p.ID] = &cp
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := modelSaveJSON(s.path, localModelFile{Version: 1, Profiles: next}); err != nil {
		return err
	}
	s.profiles = next
	return nil
}

func (s *localModelServers) verified(p localModelProfile) (string, error) {
	f := s.f
	f.mu.Lock()
	j, ok := f.jobs[p.DownloadID]
	var d modelDownload
	path := ""
	if ok {
		d = *j
		path = f.final(j)
	}
	f.mu.Unlock()
	if !ok || d.Status != "verified" {
		return "", errors.New("Only a verified model download can be set up or started.")
	}
	if !modelRunnableLicense(d) {
		return "", errors.New("The model's license could not be confirmed.")
	}
	if p.SHA256 != d.SHA256 || !modelHex64.MatchString(d.SHA256) {
		return "", errors.New("The model checksum does not match this profile.")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != d.Size {
		return "", errors.New("The verified model file is missing or has changed.")
	}
	return path, nil
}

func (s *localModelServers) checkHash(p localModelProfile) (string, error) {
	path, err := s.verified(p)
	if err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return "", errors.New("The model file no longer matches its checksum. It was not started.")
	}
	return path, nil
}

func (s *localModelServers) register(p localModelProfile) error {
	if s.manager == nil {
		return errors.New("The local model manager is unavailable.")
	}
	if err := validateLocalSettings(p.Settings); err != nil {
		return err
	}
	if p.Engine != "llama.cpp" {
		return errors.New("HandySwarm starts library models with llama.cpp inside the sandbox. Choose llama.cpp to run this model.")
	}
	engine := s.find()
	if engine == "" {
		return errors.New(noModelEngine)
	}
	engine, err := filepath.Abs(engine)
	if err != nil {
		return err
	}
	c := p.Settings
	args := gateway.ServerArgs(gateway.ServerConfig{Model: "/model-data/model.gguf", Socket: "127.0.0.1", Slots: c.Parallel, Ctx: c.Context})
	args = append(args,
		"--port", "18080",
		"--alias", p.ID,
		"--threads", strconv.Itoa(c.Threads),
		"--batch-size", strconv.Itoa(c.Batch),
		"--flash-attn", c.FlashAttention,
		"--cache-type-k", c.CacheType,
		"--cache-type-v", c.CacheType,
		"--n-gpu-layers")
	if c.Device == "cpu" {
		args = append(args, "0", "--device", "none")
	} else {
		if c.GPULayers > 0 {
			args = append(args, strconv.Itoa(c.GPULayers))
		} else {
			args = append(args, "999")
		}
	}
	if p.MMProj != "" {
		args = append(args, "--mmproj", "/model-data/mmproj.gguf")
	}
	id := p.ID
	return s.manager.RegisterProfile(swarmdecomp.ModelLaunchProfile{
		WorkerID: id, BinaryPath: engine, BaseArgs: args,
		HealthURL: p.endpoint() + "/health", Port: p.Port,
		StartupTimeoutSec: 300, ShutdownGraceSec: 5,
		WrapLaunch: func(args []string, settings swarmdecomp.ModelRuntimeSettings, log func() string) ([]string, func(), error) {
			return s.wrap(id, engine, args, settings, log)
		},
	})
}

func (s *localModelServers) wrap(id, engine string, args []string, settings swarmdecomp.ModelRuntimeSettings, log func() string) ([]string, func(), error) {
	p, ok := s.get(id)
	if !ok {
		return nil, nil, errors.New("The model server profile was not found.")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, nil, errors.New("HandySwarm is shutting down.")
	}
	if (settings.NCtx != 0 && settings.NCtx != p.Settings.Context) ||
		(settings.ParallelSlots != 0 && settings.ParallelSlots != p.Settings.Parallel) ||
		len(settings.AppliedTricks) != 0 {
		return nil, nil, errors.New("Change this model's settings in model and server setup.")
	}
	if s.sandbox == nil {
		return nil, nil, errors.New(modelSandboxUnavailable)
	}
	if err := s.sandbox.Check(); err != nil {
		return nil, nil, err
	}
	path, err := s.checkHash(p)
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp("/tmp", "hs-model-")
	if err != nil {
		return nil, nil, err
	}
	socket := filepath.Join(dir, "model.sock")
	command, err := s.sandbox.Build(modelSandboxInput{Engine: engine, Model: path, BridgeDir: dir, Args: args, Device: p.Settings.Device, MMProj: p.MMProj})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}
	proxy, err := startModelProxy(p.Port, socket)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}
	s.mu.Lock()
	rt := s.stateLocked(id)
	rt.log = log
	s.mu.Unlock()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = proxy.Close()
			_ = os.RemoveAll(dir)
		})
	}
	return command, cleanup, nil
}

func (s *localModelServers) stateLocked(id string) *localModelRuntime {
	rt := s.runtime[id]
	if rt == nil {
		rt = &localModelRuntime{}
		s.runtime[id] = rt
	}
	return rt
}

func (s *localModelServers) active(id string) bool {
	if s.manager == nil {
		return false
	}
	for _, r := range s.manager.Status().RunningModels {
		if r.WorkerID == id {
			return true
		}
	}
	return false
}

func (s *localModelServers) stop(id string) error {
	if !s.active(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := s.manager.StopModel(ctx, id)
	if errors.Is(err, swarmdecomp.ErrLifecycleNotRunning) {
		return nil
	}
	return err
}

// launch registers the saved profile and starts it through the existing manager.
func (s *localModelServers) launch(ctx context.Context, p localModelProfile) error {
	if _, err := s.verified(p); err != nil {
		return err
	}
	if err := s.register(p); err != nil {
		return err
	}
	_, err := s.manager.StartModel(ctx, p.ID, swarmdecomp.ModelRuntimeSettings{})
	if err != nil {
		return err
	}
	if s.f.m.engineStore != nil {
		_, err = s.f.m.engineStore.PutCustom(engines.CustomEngine{
			ID: p.ID, Name: p.Name, Endpoint: p.endpoint(), APIPathPrefix: "/v1",
			Notes: "Local sandboxed model server managed by HandySwarm.",
		})
		if err != nil {
			_ = s.stop(p.ID)
			return fmt.Errorf("The model server could not be added to the engine list: %w", err)
		}
	}
	return nil
}

func plainModelStartError(err error) string {
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "out of memory") || strings.Contains(lower, "failed to allocate"):
		return "There is not enough memory to start this model. Choose a smaller context size or a smaller model."
	case strings.Contains(lower, "bwrap:"):
		return modelSandboxUnavailable
	case strings.Contains(lower, "unknown argument") || strings.Contains(lower, "invalid argument"):
		return "The installed llama.cpp engine does not support one of these settings. Update llama.cpp or simplify the settings."
	case strings.Contains(lower, "error while loading shared libraries"):
		return "The installed engine is missing a library. Reinstall llama.cpp and check again."
	}
	return msg
}

func (s *localModelServers) portAvailable(port int, id string) error {
	if port < 1024 || port > 65535 {
		return errors.New("Choose a local port between 1024 and 65535, or 0 for automatic.")
	}
	s.mu.Lock()
	for other, p := range s.profiles {
		if other != id && p.Port == port {
			s.mu.Unlock()
			return errors.New("Another model profile already uses this port.")
		}
	}
	s.mu.Unlock()
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("Local port %d is already in use. Stop the other program or choose another port.", port)
	}
	return ln.Close()
}

func (s *localModelServers) save(req localModelSetup) (localModelProfile, error) {
	if !modelHex16.MatchString(req.DownloadID) {
		return localModelProfile{}, errors.New("Choose a verified model.")
	}
	if !supportedRunEngine(req.Engine) {
		return localModelProfile{}, errors.New("Choose a supported engine.")
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validLocalProfileName(req.Name) {
		return localModelProfile{}, errors.New("Use a name of 1 to 80 letters, numbers, spaces, dots, hyphens, underscores or parentheses.")
	}
	if err := validateLocalSettings(req.Settings); err != nil {
		return localModelProfile{}, err
	}
	s.f.mu.Lock()
	j := s.f.jobs[req.DownloadID]
	sum := ""
	if j != nil {
		sum = j.SHA256
	}
	s.f.mu.Unlock()
	id := localModelID(req.DownloadID)
	old, exists := s.get(id)
	if s.active(id) {
		return localModelProfile{}, errors.New("Stop this model server before changing its setup.")
	}
	p := localModelProfile{ID: id, DownloadID: req.DownloadID, Name: req.Name, Engine: req.Engine, SHA256: sum, Port: req.Port, Settings: req.Settings, Revision: 1}
	if exists {
		p.Revision = old.Revision + 1
	}
	if _, err := s.verified(p); err != nil {
		return localModelProfile{}, err
	}
	if p.Port == 0 && exists {
		p.Port = old.Port
	}
	if p.Port == 0 {
		for attempt := 0; attempt < 20; attempt++ {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return localModelProfile{}, err
			}
			candidate := ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
			if s.portAvailable(candidate, id) == nil {
				p.Port = candidate
				break
			}
		}
	}
	if err := s.portAvailable(p.Port, id); err != nil {
		return localModelProfile{}, err
	}
	if s.f.m.engineStore != nil {
		if _, ok := s.f.m.engineStore.Find(id); ok && !exists {
			return localModelProfile{}, errors.New("Another engine already uses this model server's identifier.")
		}
	}
	if err := s.store(p); err != nil {
		return localModelProfile{}, fmt.Errorf("The model server setup could not be saved: %w", err)
	}
	if s.manager != nil && s.find() != "" {
		if err := s.register(p); err != nil {
			return p, err
		}
	}
	return p, nil
}

type localModelSetup struct {
	DownloadID string             `json:"download_id"`
	Name       string             `json:"name"`
	Engine     string             `json:"engine"`
	Port       int                `json:"port"`
	Settings   localModelSettings `json:"settings"`
}

func (s *localModelServers) setResult(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := s.stateLocked(id)
	rt.err = ""
	if err != nil {
		rt.err = plainModelStartError(err)
	}
}

func (s *localModelServers) beginStart(p localModelProfile) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.mu.Lock()
	rt := s.stateLocked(p.ID)
	rt.starting = true
	rt.err = ""
	rt.log = nil
	rt.cancel = cancel
	rt.done = done
	s.mu.Unlock()
	go func() {
		defer s.op.Unlock()
		err := s.launch(ctx, p)
		if err != nil {
			bugreport.Problem("engine", "could not start local model %s: %v", p.ID, err)
		} else {
			bugreport.Debug("engine", "local model %s is ready", p.ID)
		}
		s.mu.Lock()
		rt.starting = false
		rt.cancel = nil
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				rt.err = ""
			} else {
				rt.err = plainModelStartError(err)
			}
		}
		s.mu.Unlock()
		cancel()
		close(done)
	}()
}

func localModelHealth(p localModelProfile) bool {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Get(p.endpoint() + "/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK
}

type localModelView struct {
	localModelProfile
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
	Log      string `json:"log,omitempty"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"served_model"`
}

func (s *localModelServers) view() []localModelView {
	s.mu.Lock()
	list := s.copiesLocked()
	s.mu.Unlock()
	running := map[string]swarmdecomp.ModelProcessState{}
	if s.manager != nil {
		for _, r := range s.manager.Status().RunningModels {
			running[r.WorkerID] = r.State
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []localModelView{}
	for _, p := range list {
		v := localModelView{localModelProfile: p, Status: "stopped", Endpoint: p.endpoint(), Model: p.ID}
		rt := s.stateLocked(p.ID)
		if state, ok := running[p.ID]; ok {
			v.Status = string(state)
		}
		if rt.starting {
			v.Status = "starting"
		}
		v.Error = rt.err
		if v.Error != "" && v.Status == "stopped" {
			v.Status = "failed"
		}
		if rt.log != nil && (v.Status == "failed" || v.Status == "stopped") {
			log := rt.log()
			if len(log) > 4000 {
				log = log[len(log)-4000:]
			}
			v.Log = log
		}
		out = append(out, v)
	}
	return out
}

func (s *localModelServers) availability(force bool) error {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	if force || time.Since(s.checkedAt) > 15*time.Second {
		if s.sandbox == nil {
			s.checkErr = errors.New(modelSandboxUnavailable)
		} else {
			s.checkErr = s.sandbox.Check()
		}
		s.checkedAt = time.Now()
	}
	return s.checkErr
}

func (s *localModelServers) close() {
	s.mu.Lock()
	s.closed = true
	var waits []chan struct{}
	if s.tuning != nil && s.tuning.run != nil {
		s.tuning.cancel()
		waits = append(waits, s.tuning.done)
	}
	for _, rt := range s.runtime {
		if rt.starting {
			if rt.cancel != nil {
				rt.cancel()
			}
			waits = append(waits, rt.done)
		}
	}
	list := s.copiesLocked()
	s.mu.Unlock()
	for _, p := range list {
		_ = s.stop(p.ID)
	}
	for _, w := range waits {
		select {
		case <-w:
		case <-time.After(15 * time.Second):
		}
	}
	for _, p := range list {
		_ = s.stop(p.ID)
	}
}

func (m *modelWiring) serveLocalModelServers(w http.ResponseWriter, r *http.Request, principal string, raw []byte) bool {
	if r.URL.Path != modelPrefix+"/servers" && !strings.HasPrefix(r.URL.Path, modelPrefix+"/servers/") {
		return false
	}
	s := m.flow().servers()
	if s.loadErr != nil {
		modelFlowError(w, 503, s.loadErr.Error())
		return true
	}
	route := strings.TrimPrefix(r.URL.Path, modelPrefix+"/servers")
	if s.serveRunRoutes(w, r, route, raw) {
		return true
	}
	if route == "" && r.Method == http.MethodGet {
		sandboxErr := s.availability(r.URL.Query().Get("recheck") == "1")
		sandboxMessage := ""
		if sandboxErr != nil {
			sandboxMessage = sandboxErr.Error()
		}
		engineMessage := ""
		if s.find() == "" {
			engineMessage = noModelEngine
		}
		sandboxName := ""
		if s.sandbox != nil {
			sandboxName = s.sandbox.Name()
		}
		writeBenchJSON(w, 200, map[string]any{
			"profiles": s.view(), "defaults": defaultLocalModelSettings(),
			"engine_available": engineMessage == "", "engine_message": engineMessage,
			"sandbox": sandboxName, "sandbox_available": sandboxErr == nil, "sandbox_message": sandboxMessage,
			"max_threads": runtime.NumCPU(),
		})
		return true
	}
	if r.Method != http.MethodPost {
		modelFlowError(w, 405, "Method not allowed.")
		return true
	}
	var action struct {
		ID string `json:"id"`
	}
	var setup localModelSetup
	switch route {
	case "/save":
		if !decodeModelFlow(w, raw, &setup) {
			return true
		}
	case "/start", "/stop", "/health":
		if !decodeModelFlow(w, raw, &action) {
			return true
		}
	default:
		return s.serveExtensions(w, r, route, raw, principal)
	}

	if route == "/health" {
		p, ok := s.get(action.ID)
		if !ok {
			modelFlowError(w, 404, "The model server profile was not found.")
			return true
		}
		healthy := s.manager != nil && s.manager.IsRunning(p.ID) && localModelHealth(p)
		writeBenchJSON(w, 200, map[string]any{"healthy": healthy, "profile": p.ID})
		return true
	}
	if route == "/stop" {
		s.mu.Lock()
		rt := s.runtime[action.ID]
		var cancel context.CancelFunc
		var done chan struct{}
		if rt != nil && rt.starting {
			cancel, done = rt.cancel, rt.done
		}
		s.mu.Unlock()
		if cancel != nil {
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				modelFlowError(w, 409, "The model server is still stopping. Try again.")
				return true
			}
		}
	}
	if !s.op.TryLock() {
		modelFlowError(w, 409, "Another model server operation is in progress. Wait for it to finish.")
		return true
	}
	release := true
	defer func() {
		if release {
			s.op.Unlock()
		}
	}()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		modelFlowError(w, 503, "HandySwarm is shutting down.")
		return true
	}
	if route == "/save" {
		p, err := s.save(setup)
		if err != nil {
			modelFlowError(w, 409, err.Error())
			return true
		}
		s.setResult(p.ID, nil)
		writeBenchJSON(w, 200, p)
		return true
	}
	p, ok := s.get(action.ID)
	if !ok {
		modelFlowError(w, 404, "The model server profile was not found.")
		return true
	}
	if route == "/stop" {
		if err := s.stop(p.ID); err != nil {
			modelFlowError(w, 409, err.Error())
			return true
		}
		s.setResult(p.ID, nil)
		writeBenchJSON(w, 200, map[string]any{"stopped": true})
		return true
	}
	if s.active(p.ID) {
		modelFlowError(w, 409, "This model server is already running.")
		return true
	}
	if _, err := s.verified(p); err != nil {
		modelFlowError(w, 409, err.Error())
		return true
	}
	if s.find() == "" {
		modelFlowError(w, 409, noModelEngine)
		return true
	}
	if err := s.availability(true); err != nil {
		modelFlowError(w, 409, err.Error())
		return true
	}
	release = false
	s.beginStart(p)
	writeBenchJSON(w, 202, map[string]any{"starting": true, "id": p.ID})
	return true
}
