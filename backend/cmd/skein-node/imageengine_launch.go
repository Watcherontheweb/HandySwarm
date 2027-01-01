package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ieLaunchState struct {
	endpoint string
	cmd      *exec.Cmd
	stopFile string
	dir      string
	logFile  string
	port     int
	exe      string
	args     []string
}

var (
	ieLaunchMu     sync.Mutex
	ieLaunchStates map[string]*ieLaunchState
)

func ieLaunchInit() {
	if ieLaunchStates == nil {
		ieLaunchStates = make(map[string]*ieLaunchState)
	}
}

func ieLaunchKey(path string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(path)))
	return fmt.Sprintf("%x", sum)
}

// sandboxWritableBase returns a directory AISandbox can read/write on
// Windows. The logged-in user's %TEMP% ACL excludes AISandbox, so
// scripts, stop files and logs placed there cannot be started by
// BoxInner (CreateProcess failure, exit code 5). On other OSes the
// OS temp directory is used.
func sandboxWritableBase() string {
	if runtime.GOOS == "windows" {
		return `C:\AI-Sandbox`
	}
	return ""
}

func ieLaunchTempDir(path string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(`C:\AI-Sandbox`, "handyswarm-imageengine", ieLaunchKey(path))
	}
	return filepath.Join(os.TempDir(), "handyswarm-imageengine", ieLaunchKey(path))
}

func ieLaunchStopFile(path string) string {
	return filepath.Join(ieLaunchTempDir(path), "stop.flag")
}

func ieLaunchLogFile(path string) string {
	return filepath.Join(ieLaunchTempDir(path), "engine.log")
}

func imageEngineLaunchArgs(path string, port int) (exe string, args []string, err error) {
	det, ok := identifyImageEngine(path)
	if !ok {
		return "", nil, fmt.Errorf("not a recognized image engine: %s", path)
	}
	engine := strings.ToLower(det.Engine + " " + det.Name + " " + path)
	isComfy := strings.Contains(engine, "comfy")
	isA1111 := strings.Contains(engine, "a1111") || strings.Contains(engine, "stable-diffusion-webui") || strings.Contains(engine, "sd-webui")
	isForge := strings.Contains(engine, "forge")
	isFooocus := strings.Contains(engine, "fooocus")

	var python string
	if isComfy {
		if fileExists(filepath.Join(path, "main.py")) {
			candidates := []string{
				filepath.Join(filepath.Dir(path), "python_embeded", "python.exe"),
				filepath.Join(filepath.Dir(path), "python_embeded", "python"),
				filepath.Join(path, "python_embeded", "python.exe"),
				filepath.Join(path, "python_embeded", "python"),
			}
			for _, c := range candidates {
				if fileExists(c) {
					python = c
					break
				}
			}
		}
		if python == "" {
			return "", nil, fmt.Errorf("ComfyUI portable python not found (expected python_embeded/python.exe next to %s)", path)
		}
		return python, []string{
			"-s",
			filepath.Join(path, "main.py"),
			"--windows-standalone-build",
			"--disable-auto-launch",
			"--listen", "127.0.0.1",
			"--port", fmt.Sprintf("%d", port),
		}, nil
	}

	if isA1111 || isForge || isFooocus {
		candidates := []string{
			filepath.Join(path, "python.exe"),
			filepath.Join(path, "python"),
			filepath.Join(filepath.Dir(path), "python_embeded", "python.exe"),
			filepath.Join(filepath.Dir(path), "python_embeded", "python"),
			filepath.Join(path, "venv", "Scripts", "python.exe"),
			filepath.Join(path, "venv", "bin", "python"),
			filepath.Join(path, "python", "python.exe"),
			filepath.Join(path, "python", "python"),
		}
		for _, c := range candidates {
			if fileExists(c) {
				python = c
				break
			}
		}
		if python == "" {
			return "", nil, fmt.Errorf("python interpreter not found for %s engine at %s", det.Engine, path)
		}
		var entry string
		switch {
		case isFooocus:
			entry = filepath.Join(path, "main.py")
		case isForge:
			entry = filepath.Join(path, "launch.py")
		default:
			entry = filepath.Join(path, "launch.py")
		}
		if !fileExists(entry) {
			if fileExists(filepath.Join(path, "main.py")) {
				entry = filepath.Join(path, "main.py")
			} else {
				return "", nil, fmt.Errorf("entry script %s not found for %s", entry, det.Engine)
			}
		}
		return python, []string{
			entry,
			"--listen", "127.0.0.1",
			"--port", fmt.Sprintf("%d", port),
		}, nil
	}

	candidates := []string{
		filepath.Join(path, "python.exe"),
		filepath.Join(path, "python"),
		filepath.Join(filepath.Dir(path), "python_embeded", "python.exe"),
		filepath.Join(filepath.Dir(path), "python_embeded", "python"),
	}
	for _, c := range candidates {
		if fileExists(c) {
			python = c
			break
		}
	}
	if python == "" {
		return "", nil, fmt.Errorf("python interpreter not found for engine at %s", path)
	}
	entry := filepath.Join(path, "main.py")
	if !fileExists(entry) {
		entry = filepath.Join(path, "launch.py")
	}
	if !fileExists(entry) {
		return "", nil, fmt.Errorf("no main.py or launch.py found at %s", path)
	}
	return python, []string{entry, "--listen", "127.0.0.1", "--port", fmt.Sprintf("%d", port)}, nil
}

func startImageEngine(path string) (endpoint string, err error) {
	if _, ok := identifyImageEngine(path); !ok {
		return "", fmt.Errorf("not a recognized image engine: %s", path)
	}
	ieLaunchMu.Lock()
	defer ieLaunchMu.Unlock()
	ieLaunchInit()
	if st, exists := ieLaunchStates[path]; exists && st != nil {
		if st.cmd != nil && st.cmd.Process != nil && st.cmd.ProcessState == nil {
			if ieEndpointAlive(st.endpoint, 2*time.Second) || ieProcessAlive(st) {
				return st.endpoint, nil
			}
		}
		delete(ieLaunchStates, path)
	}
	port, err := allocateLoopbackPort()
	if err != nil {
		return "", fmt.Errorf("allocate loopback port: %w", err)
	}
	exe, args, err := imageEngineLaunchArgs(path, port)
	if err != nil {
		return "", err
	}
	endpoint = fmt.Sprintf("http://127.0.0.1:%d", port)
	dir := ieLaunchTempDir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create sandbox launch dir %s: %w", dir, err)
	}
	_ = os.Remove(ieLaunchStopFile(path))

	switch runtime.GOOS {
	case "windows":
		return startImageEngineWindows(path, exe, args, endpoint, dir)
	case "linux":
		return startImageEngineLinux(path, exe, args, endpoint, dir)
	default:
		return "", fmt.Errorf("unsupported OS for image engine launch: %s", runtime.GOOS)
	}
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// slashPath converts Windows backslash paths to forward slashes.
// BoxInner CreateProcess fails (exit code 5) with bare names and
// backslash paths; the known working launcher uses forward slashes
// and an absolute PowerShell path.
func slashPath(s string) string {
	return strings.ReplaceAll(s, `\`, "/")
}

func startImageEngineWindows(path, exe string, args []string, endpoint, dir string) (string, error) {
	// Caller (startImageEngine) already holds ieLaunchMu; do not
	// lock it again here (sync.Mutex is not reentrant).
	sbx, box, err := findWindowsLaunchers()
	if err != nil {
		return "", fmt.Errorf("Windows sandbox launchers not found: %w", err)
	}
	cred := windowsCredentialPath()
	if cred == "" || !fileExists(cred) {
		return "", fmt.Errorf("Windows sandbox credential not found at %s; refusing to start image engine", cred)
	}
	if sbx == "" || box == "" || !fileExists(sbx) || !fileExists(box) {
		return "", fmt.Errorf("SbxLaunch.exe/BoxInner.exe not found; refusing to start image engine")
	}

	stopFile := ieLaunchStopFile(path)
	logFile := ieLaunchLogFile(path)
	innerScript := filepath.Join(dir, "inner.ps1")
	supervisorScript := filepath.Join(dir, "supervisor.ps1")

	engineArgsLiteral := "@(" + strings.Join(func() []string {
		out := make([]string, len(args))
		for i, a := range args {
			out[i] = psSingleQuote(slashPath(a))
		}
		return out
	}(), ", ") + ")"
	innerContent := fmt.Sprintf(`$ErrorActionPreference = "SilentlyContinue"
$Exe = %s
$StopFile = %s
$Cwd = %s
$EngineArgs = %s
$proc = Start-Process -FilePath $Exe -ArgumentList $EngineArgs -WorkingDirectory $Cwd -PassThru -NoNewWindow
while (-not (Test-Path -LiteralPath $StopFile)) {
    if ($proc.HasExited) { break }
    Start-Sleep -Milliseconds 500
}
if (-not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force
    $proc.WaitForExit(5000) | Out-Null
}
`, psSingleQuote(slashPath(exe)), psSingleQuote(slashPath(stopFile)), psSingleQuote(slashPath(path)), engineArgsLiteral)

	innerArgs := []string{
		"--no-container", "--job", "AISandbox", slashPath(logFile), slashPath(path),
		"C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", slashPath(innerScript),
	}
	cmdline := strings.Join(quoteArgs(innerArgs), " ")

	supervisorContent := fmt.Sprintf(`$ErrorActionPreference = "SilentlyContinue"
$Sbx = %s
$StopFile = %s
$Cwd = %s
$Cmdline = %s
$Exe = %s
$started = $false
while (-not (Test-Path -LiteralPath $StopFile)) {
    if (-not $started) {
        $started = $true
        & $Sbx 3600 $Exe $Cmdline $Cwd
    }
    Start-Sleep -Seconds 1
}
`, psSingleQuote(slashPath(sbx)), psSingleQuote(slashPath(stopFile)), psSingleQuote(slashPath(path)), psSingleQuote(cmdline), psSingleQuote(slashPath(box)))

	if err := os.WriteFile(innerScript, []byte(innerContent), 0o644); err != nil {
		return "", fmt.Errorf("write inner script: %w", err)
	}
	if err := os.WriteFile(supervisorScript, []byte(supervisorContent), 0o644); err != nil {
		return "", fmt.Errorf("write supervisor script: %w", err)
	}

	cmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", supervisorScript)
	logF, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("open log file: %w", err)
	}
	defer logF.Close()
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start supervisor: %w", err)
	}
	port := 0
	for i, a := range args {
		if a == "--port" && i+1 < len(args) {
			port, _ = strconv.Atoi(args[i+1])
		}
	}
	st := &ieLaunchState{
		endpoint: endpoint,
		cmd:      cmd,
		stopFile: stopFile,
		dir:      dir,
		logFile:  logFile,
		port:     port,
		exe:      exe,
		args:     append([]string(nil), args...),
	}
	ieLaunchStates[path] = st

	// Verify the sandboxed launch actually came up. The supervisor
	// process staying alive is not proof: it loops on the stop file
	// even when BoxInner fails (e.g. exit code 5, CreateProcess
	// failure). Only report success once the endpoint answers, or
	// fail if the supervisor exits / the endpoint never appears.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil {
			delete(ieLaunchStates, path)
			return "", fmt.Errorf("sandboxed image engine launch failed: supervisor exited (see %s)", logFile)
		}
		if ieEndpointAlive(endpoint, 2*time.Second) {
			return endpoint, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Timed out: do not report as running. Stop the supervisor.
	_ = os.WriteFile(stopFile, []byte("stop\n"), 0o644)
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	delete(ieLaunchStates, path)
	return "", fmt.Errorf("sandboxed image engine did not start on %s within 30s (see %s)", endpoint, logFile)
}

func quoteArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\"") {
			out[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		} else {
			out[i] = a
		}
	}
	return out
}

func ieEndpointAlive(endpoint string, timeout time.Duration) bool {
	if endpoint == "" {
		return false
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(endpoint + "/")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

// ieProcessAlive is platform-specific in its pid check; see *_linux.go / *_windows.go.
// On Windows the supervisor stays alive even after a failed BoxInner
// launch, so only an answering endpoint counts as running.
func ieProcessAlive(st *ieLaunchState) bool {
	if st == nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return ieEndpointAlive(st.endpoint, 2*time.Second)
	}
	if st.cmd != nil && st.cmd.Process != nil && st.cmd.ProcessState == nil && iePidAlive(st.cmd.Process.Pid) {
		return true
	}
	if runtime.GOOS == "linux" && len(ieFindEnginePids(st)) > 0 {
		return true
	}
	return false
}

func stopImageEngine(path string) error {
	if _, ok := identifyImageEngine(path); !ok {
		return fmt.Errorf("not a recognized image engine: %s", path)
	}
	ieLaunchMu.Lock()
	st, exists := ieLaunchStates[path]
	ieLaunchMu.Unlock()
	if !exists || st == nil {
		dir := ieLaunchTempDir(path)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(ieLaunchStopFile(path), []byte("stop\n"), 0o644)
		return nil
	}
	if err := os.MkdirAll(st.dir, 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(st.stopFile, []byte("stop\n"), 0o644)

	if runtime.GOOS == "linux" {
		if err := ieStopLinux(path, st); err != nil {
			return err
		}
	} else {
		if st.cmd != nil && st.cmd.Process != nil && st.cmd.ProcessState == nil {
			done := make(chan error, 1)
			go func() { done <- st.cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = st.cmd.Process.Kill()
				<-done
			}
		}
		if ieEndpointAlive(st.endpoint, 500*time.Millisecond) {
			return fmt.Errorf("image engine at %s still listening on %s after stop", path, st.endpoint)
		}
	}

	ieLaunchMu.Lock()
	delete(ieLaunchStates, path)
	ieLaunchMu.Unlock()
	return nil
}

func imageEngineRunning() []map[string]any {
	result := []map[string]any{}
	for _, det := range imageEngineInstalls() {
		running := det.Running
		endpoint := det.Endpoint
		ieLaunchMu.Lock()
		st, ok := ieLaunchStates[det.Path]
		ieLaunchMu.Unlock()
		if ok && st != nil {
			endpoint = st.endpoint
			// Windows: supervisor liveness alone is not running.
			if runtime.GOOS == "windows" {
				running = ieEndpointAlive(st.endpoint, 2*time.Second)
			} else if ieEndpointAlive(st.endpoint, 2*time.Second) || ieProcessAlive(st) {
				running = true
			} else {
				running = false
			}
		} else if endpoint != "" {
			running = ieEndpointAlive(endpoint, 2*time.Second)
		}
		result = append(result, map[string]any{
			"engine":   det.Engine,
			"name":     det.Name,
			"path":     det.Path,
			"version":  det.Version,
			"source":   det.Source,
			"running":  running,
			"endpoint": endpoint,
		})
	}
	return result
}

func (s *localModelServers) serveImageEngineRoutes(w http.ResponseWriter, r *http.Request, route string, raw []byte) bool {
	switch route {
	case "/engines/image/status":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"engines": imageEngineRunning()})
		return true
	case "/engines/image/start":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(raw, &req); err != nil || req.Path == "" {
			http.Error(w, "invalid request: expected {\"path\":\"...\"}", http.StatusBadRequest)
			return true
		}
		endpoint, err := startImageEngine(req.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": req.Path, "endpoint": endpoint})
		return true
	case "/engines/image/stop":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(raw, &req); err != nil || req.Path == "" {
			http.Error(w, "invalid request: expected {\"path\":\"...\"}", http.StatusBadRequest)
			return true
		}
		if err := stopImageEngine(req.Path); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": req.Path})
		return true
	}
	return false
}
