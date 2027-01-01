package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
	"skeinworks/shim/pkg/bugreport"
)

// SupportMachine is a safe summary supplied by the desktop node.
type SupportMachine struct {
	Kind   string
	Model  string
	Status string
	Detail string
}

var supportInventory struct {
	sync.RWMutex
	fn func(context.Context) []SupportMachine
}

// SetSupportInventory reports configured machines, including offline servers.
func SetSupportInventory(fn func(context.Context) []SupportMachine) {
	supportInventory.Lock()
	supportInventory.fn = fn
	supportInventory.Unlock()
}

func supportCrashPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "SkeinWorks", "recorded-crash.log")
}

func startCrashCapture() func() {
	path := supportCrashPath()
	if path == "" || os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return nil
	}
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	_ = f.Close()
	return func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) }
}

var supportDesktop struct {
	sync.Mutex
	owner  string
	path   string
	offset int64
}

func captureDesktopRecording(owner string) {
	supportDesktop.Lock()
	defer supportDesktop.Unlock()
	if supportDesktop.owner != owner || supportDesktop.path == "" || !bugreport.RecordingEnabled() {
		return
	}
	f, err := os.Open(supportDesktop.path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	start := supportDesktop.offset
	if info.Size() < start {
		start = 0
	}
	if info.Size()-start > 32<<10 {
		start = info.Size() - 32<<10
	}
	if _, err := f.Seek(start, 0); err != nil {
		return
	}
	data, _ := io.ReadAll(io.LimitReader(f, info.Size()-start))
	end := strings.LastIndexByte(string(data), '\n')
	if end < 0 {
		return
	}
	supportDesktop.offset = start + int64(end) + 1
	for _, line := range strings.Split(string(data[:end]), "\n") {
		low := strings.ToLower(line)
		for _, prefix := range []string{"settings:", "node start:", "node ", "desktop", "window", "tray"} {
			if strings.HasPrefix(low, prefix) {
				bugreport.Debug("desktop", "%s", line)
				break
			}
		}
	}
}

func (s *Server) supportRecording(r *http.Request, me string) (any, error) {
	var in struct {
		Action string `json:"action"`
	}
	if r.Body == nil {
		return nil, fail(http.StatusBadRequest, "Malformed JSON body")
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4096)).Decode(&in); err != nil {
		return nil, fail(http.StatusBadRequest, "Malformed JSON body")
	}
	owner := supportOwner(s, me)
	if !supportLocalRequest(r) {
		// Remote users record only their own app-window errors.
		if in.Action == "start" {
			return map[string]any{"active": true, "client_only": true, "remaining_seconds": int(bugreport.RecordingLimit.Seconds())}, nil
		}
		return bugreport.Recording{}, nil
	}
	var out bugreport.Recording
	switch in.Action {
	case "start":
		path := ""
		var offset int64
		if dir, err := os.UserCacheDir(); err == nil {
			path = filepath.Join(dir, "SkeinWorks", "desktop-node.log")
			if info, err := os.Stat(path); err == nil {
				offset = info.Size()
			}
		}
		var err error
		out, err = bugreport.StartRecording(owner, bugreport.RecordingLimit, func() func() {
			supportDesktop.Lock()
			supportDesktop.owner, supportDesktop.path, supportDesktop.offset = owner, path, offset
			supportDesktop.Unlock()
			return startCrashCapture()
		})
		if err != nil {
			return nil, fail(http.StatusConflict, err.Error())
		}
	case "status", "stop", "discard":
		if in.Action != "discard" {
			captureDesktopRecording(owner)
		}
		out = bugreport.GetRecording(owner, in.Action)
	default:
		return nil, fail(http.StatusBadRequest, "Unknown recording action")
	}
	out.Log = bugreport.Scrub(out.Log, s.supportIdentity(me))
	return out, nil
}

type supportHardware struct{ cpu, ram string }

var hardwareCache struct {
	sync.Mutex
	value supportHardware
}

func (s *Server) supportHardwareInfo(ctx context.Context) supportHardware {
	hardwareCache.Lock()
	defer hardwareCache.Unlock()
	if hardwareCache.value.cpu != "" {
		return hardwareCache.value
	}
	var h supportHardware
	var ram uint64
	switch runtime.GOOS {
	case "linux":
		cpu, _ := os.ReadFile("/proc/cpuinfo")
		for _, l := range strings.Split(string(cpu), "\n") {
			k, v, ok := strings.Cut(l, ":")
			k = strings.TrimSpace(k)
			if ok && (k == "model name" || k == "Model" || k == "Hardware") {
				h.cpu = strings.TrimSpace(v)
				break
			}
		}
		mem, _ := os.ReadFile("/proc/meminfo")
		for _, l := range strings.Split(string(mem), "\n") {
			if strings.HasPrefix(l, "MemTotal:") {
				f := strings.Fields(l)
				if len(f) > 1 {
					n, _ := strconv.ParseUint(f[1], 10, 64)
					ram = n * 1024
				}
			}
		}
	case "windows":
		h.cpu = os.Getenv("PROCESSOR_IDENTIFIER")
		v := supportCommand(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory")
		ram, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
	case "darwin":
		h.cpu = supportCommand(ctx, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string")
		ram, _ = strconv.ParseUint(supportCommand(ctx, "/usr/sbin/sysctl", "-n", "hw.memsize"), 10, 64)
	}
	if h.cpu == "" {
		h.cpu = runtime.GOARCH
	}
	h.cpu = fmt.Sprintf("%s, %d logical CPUs", h.cpu, runtime.NumCPU())
	h.ram = "unknown"
	if ram > 0 {
		h.ram = fmt.Sprintf("%.1f GiB", float64(ram)/(1<<30))
	}
	hardwareCache.value = h
	return h
}

func supportEndpointLocal(ep workers.EngineEndpoint) bool {
	return !ep.Paid && !engines.IsOpenRouterEndpoint(ep.Endpoint) && !engines.ExternalEndpoint(ep.Endpoint)
}

func (s *Server) supportMachines(parent context.Context) string {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	var probes []workers.EngineEndpoint
	seen := map[string]bool{}
	add := func(ep workers.EngineEndpoint) {
		k := strings.TrimRight(ep.Endpoint, "/")
		if k == "" || seen[k] || len(probes) >= 12 {
			return
		}
		seen[k] = true
		probes = append(probes, ep)
	}
	if llm := s.localLLM(); llm != nil {
		add(llm.Endpoint())
	}
	supportInventory.RLock()
	fn := supportInventory.fn
	supportInventory.RUnlock()
	var inventory []SupportMachine
	if fn != nil {
		inventory = fn(ctx)
	} else {
		for _, m := range s.intakeModels(ctx) {
			if m.Peer == "" {
				add(workers.EngineEndpoint{ID: m.Model, Endpoint: m.Endpoint, Prefix: m.Prefix, APIKey: m.APIKey})
			} else {
				inventory = append(inventory, SupportMachine{Kind: "Paired computer", Model: m.Model, Status: "connected"})
			}
		}
	}
	lines := make([]string, len(probes))
	var wg sync.WaitGroup
	for i, ep := range probes {
		wg.Add(1)
		go func(i int, ep workers.EngineEndpoint) {
			defer wg.Done()
			name := fmt.Sprintf("Model server %d", i+1)
			if !supportEndpointLocal(ep) {
				lines[i] = name + ": external or paid provider (not checked automatically)"
				return
			}
			start := time.Now()
			models, err := engines.ListModelsPrefixWithKey(ctx, ep.Endpoint, ep.Prefix, ep.APIKey, 1500*time.Millisecond)
			if err != nil {
				lines[i] = fmt.Sprintf("%s: unavailable: %v", name, err)
				return
			}
			if len(models) > 12 {
				models = append(models[:12], "...")
			}
			lines[i] = fmt.Sprintf("%s: healthy (%d ms); models: %s", name, time.Since(start).Milliseconds(), strings.Join(models, ", "))
		}(i, ep)
	}
	wg.Wait()
	out := append([]string{"This computer: running"}, lines...)
	for _, item := range inventory {
		line := item.Kind + ": " + item.Status
		if item.Model != "" {
			line += "; model: " + item.Model
		}
		if item.Detail != "" {
			line += "; " + item.Detail
		}
		out = append(out, line)
	}
	if len(out) == 1 {
		out = append(out, "No model servers or paired computers configured.")
	}
	return strings.Join(out, "\n")
}

func safeSupportRouting(v string) string {
	if strings.HasPrefix(v, "mode:") || strings.HasPrefix(v, "model:") || strings.HasPrefix(v, "agent:") {
		return v
	}
	if v == "" {
		return "automatic"
	}
	k, _, ok := strings.Cut(v, ":")
	if ok && (k == "local" || k == "paired" || k == "api" || k == "web") {
		return k + " (specific choice)"
	}
	return "specific choice"
}

func (s *Server) supportSettings(me, screen string) string {
	var b strings.Builder
	p := workers.RoutingPrefsNow()
	fmt.Fprintf(&b, "Routing mode: %s\nDefault routing: %s\n", p.Mode, safeSupportRouting(p.Default))
	keys := make([]string, 0, len(p.Tasks))
	for k := range p.Tasks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "Routing for %s: %s\n", k, safeSupportRouting(p.Tasks[k]))
	}
	_ = s.view(func(db *store.DB) error {
		fmt.Fprintf(&b, "Chat-only account: %t\n", chatOnly(db, me))
		low := strings.ToLower(screen)
		if strings.Contains(low, "/channels") || strings.Contains(low, "/routing") || strings.Contains(low, "/setup") {
			fmt.Fprintf(&b, "Automatic question intake: %s\n", s.intakeSettings(db, me).Mode)
		}
		keys := []string{"readback"}
		if strings.Contains(low, "/settings") || strings.Contains(low, "/channels") || strings.HasPrefix(low, "screen: /\n") {
			keys = append(keys, "feature_tour", "secondary_panel")
		}
		for _, k := range keys {
			if v, err := db.UserPref(me, k); err && v != "" {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		return nil
	})
	fmt.Fprintf(&b, "Agent replies enabled: %t\nDetailed log recording: %t", s.opt.AgentReplies, bugreport.RecordingEnabled())
	return b.String()
}

type supportDetails struct {
	Screen           string `json:"screen,omitempty"`
	Environment      string `json:"environment,omitempty"`
	Machines         string `json:"machines,omitempty"`
	Settings         string `json:"settings,omitempty"`
	RecordedLogs     string `json:"recorded_logs,omitempty"`
	ModelDiagnostics string `json:"model_diagnostics,omitempty"`
}

func (s *Server) collectSupportDetails(r *http.Request, me string, out *bugreport.Report, in supportInput) {
	out.Category = bugreport.Categorize(in.WhatHappened + " " + in.TryingToDo)
	if in.Type == "suggestion" {
		out.Category = "suggestion"
	}
	if d := in.Details; d != nil {
		out.Screen, out.Environment, out.Machines = d.Screen, d.Environment, d.Machines
		out.Settings, out.RecordedLogs, out.ModelDiagnostics = d.Settings, d.RecordedLogs, d.ModelDiagnostics
	} else {
		out.Screen = bugreport.Tail(in.Screen, 12000)
		hw := s.supportHardwareInfo(r.Context())
		out.Environment = fmt.Sprintf("App version: %s\nBuild: %s\nOS: %s\nCPU: %s\nRAM: %s\nGPU/VRAM: %s",
			out.AppVersion, bugreport.BuildHash(), out.OS, hw.cpu, hw.ram, out.GPU)
		if supportLocalRequest(r) {
			out.Machines = s.supportMachines(r.Context())
		} else {
			out.Machines = "Machine details are available only on the computer running HandySwarm."
		}
		out.Settings = s.supportSettings(me, in.Screen)
		if in.ClientSettings != "" {
			out.Settings += "\n" + bugreport.Tail(in.ClientSettings, 4000)
		}
	}
	out.Followups = in.Followups
}
