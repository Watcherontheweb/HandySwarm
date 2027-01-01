package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

type windowsModelSandbox struct{}

func (windowsModelSandbox) Name() string { return "windows-aisandbox" }

// sandboxTempBase returns a directory AISandbox can read/write on
// Windows (C:\AI-Sandbox). The logged-in user's %TEMP% ACL excludes
// AISandbox, so bridge scripts/logs placed there fail in BoxInner.
// Empty on non-Windows, where os.MkdirTemp uses the OS temp dir.
func sandboxTempBase() string {
	if runtime.GOOS == "windows" {
		return `C:\AI-Sandbox`
	}
	return ""
}

func windowsStopFilePath(bridgeDir string) string {
	return filepath.Join(bridgeDir, "stop.txt")
}

func writeModelStopFile(bridgeDir string) error {
	if bridgeDir == "" {
		return errors.New("no bridge directory for stop file")
	}
	return os.WriteFile(windowsStopFilePath(bridgeDir), []byte("stop\n"), 0o644)
}

func windowsInnerPortFile(bridgeDir string) string {
	return filepath.Join(bridgeDir, "inner-port.txt")
}

func readWindowsInnerPort(bridgeDir string) (int, error) {
	b, err := os.ReadFile(windowsInnerPortFile(bridgeDir))
	if err != nil {
		return 0, fmt.Errorf("sandbox did not report an inner port: %w", err)
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || p <= 0 {
		return 0, errors.New("sandbox reported an invalid inner port")
	}
	return p, nil
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func findWindowsLaunchers() (string, string, error) {
	var dirs []string
	if self, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(self))
	}
	dirs = append(dirs,
		`C:\AI-Sandbox\imagegen`,
		`C:\AI-Sandbox\swarm-glimmer`,
	)
	var sbx, box string
	for _, d := range dirs {
		if sbx == "" {
			if p := filepath.Join(d, "SbxLaunch.exe"); fileExists(p) {
				sbx = p
			}
		}
		if box == "" {
			if p := filepath.Join(d, "BoxInner.exe"); fileExists(p) {
				box = p
			}
		}
		if sbx != "" && box != "" {
			return sbx, box, nil
		}
	}
	if sbx == "" {
		return "", "", errors.New("SbxLaunch.exe was not found next to HandySwarm or in C:\\AI-Sandbox\\imagegen or C:\\AI-Sandbox\\swarm-glimmer. The model was not started.")
	}
	return "", "", errors.New("BoxInner.exe was not found next to HandySwarm or in C:\\AI-Sandbox\\imagegen or C:\\AI-Sandbox\\swarm-glimmer. The model was not started.")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func windowsCredentialPath() string {
	la := os.Getenv("LOCALAPPDATA")
	if la == "" {
		home, _ := os.UserHomeDir()
		la = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(la, "AISandbox", "aisandbox.cred")
}

func transformLlamaArgs(args []string, model, mmproj string, innerPort int) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--port":
			if i+1 < len(args) {
				i++
				out = append(out, a, strconv.Itoa(innerPort))
			} else {
				out = append(out, a)
			}
		case "--model":
			if i+1 < len(args) {
				i++
				out = append(out, a, model)
			} else {
				out = append(out, a)
			}
		case "--mmproj":
			if i+1 < len(args) {
				i++
				out = append(out, a, mmproj)
			} else {
				out = append(out, a)
			}
		default:
			if strings.HasPrefix(a, "--port=") {
				out = append(out, "--port="+strconv.Itoa(innerPort))
			} else if strings.HasPrefix(a, "--model=") {
				out = append(out, "--model="+model)
			} else if strings.HasPrefix(a, "--mmproj=") {
				out = append(out, "--mmproj="+mmproj)
			} else if a == "/model-data/model.gguf" {
				out = append(out, model)
			} else if a == "/model-data/mmproj.gguf" {
				out = append(out, mmproj)
			} else {
				out = append(out, a)
			}
		}
	}
	return out
}

func windowsInnerScript(engine string, llamaArgs []string, stopFile string) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference='Stop'\n")
	fmt.Fprintf(&b, "$stopFile = %q\n", stopFile)
	b.WriteString("$llama = Start-Process -PassThru -WindowStyle Hidden -FilePath ")
	fmt.Fprintf(&b, "%q -ArgumentList @(", engine)
	for i, a := range llamaArgs {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", a)
	}
	b.WriteString(")\n")
	b.WriteString("while (-not (Test-Path -LiteralPath $stopFile)) {\n")
	b.WriteString("  if ($llama.HasExited) { exit $llama.ExitCode }\n")
	b.WriteString("  Start-Sleep -Milliseconds 500\n")
	b.WriteString("}\n")
	b.WriteString("try { if (-not $llama.HasExited) { Stop-Process -Id $llama.Id -Force -ErrorAction SilentlyContinue } } catch {}\n")
	b.WriteString("try { $llama.WaitForExit(5000) | Out-Null } catch {}\n")
	b.WriteString("exit 0\n")
	return b.String()
}

func windowsOuterScript(sbx, box, innerScript, logFile, stopFile, cwd string) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference='Stop'\n")
	fmt.Fprintf(&b, "$stopFile = %q\n", stopFile)
	fmt.Fprintf(&b, "$sbx = %q\n", sbx)
	fmt.Fprintf(&b, "$box = %q\n", box)
	fmt.Fprintf(&b, "$inner = %q\n", innerScript)
	fmt.Fprintf(&b, "$logFile = %q\n", logFile)
	fmt.Fprintf(&b, "$cwd = %q\n", cwd)
	b.WriteString("$cmdline = '--no-container --job SwarmGlimmer ' + $logFile + ' ' + $cwd + ' powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + $inner\n")
	b.WriteString("$proc = Start-Process -PassThru -WindowStyle Hidden -FilePath $sbx -ArgumentList @('3600', $box, $cmdline, $cwd)\n")
	b.WriteString("while (-not (Test-Path -LiteralPath $stopFile)) {\n")
	b.WriteString("  Start-Sleep -Milliseconds 500\n")
	b.WriteString("}\n")
	b.WriteString("exit 0\n")
	return b.String()
}

var windowsModelProxyAllowedGET = map[string]bool{
	"/health": true,
	"/v1/health": true,
	"/v1/models": true,
	"/models": true,
	"/props": true,
	"/v1/props": true,
	"/slots": true,
}

var windowsModelProxyAllowedPOST = map[string]bool{
	"/v1/chat/completions": true,
	"/chat/completions": true,
	"/v1/completions": true,
	"/completions": true,
	"/completion": true,
	"/v1/embeddings": true,
	"/embeddings": true,
	"/tokenize": true,
	"/detokenize": true,
	"/apply-template": true,
	"/v1/responses": true,
	"/rerank": true,
	"/v1/rerank": true,
}

func windowsModelProxyAllowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet:
		return windowsModelProxyAllowedGET[r.URL.Path]
	case http.MethodPost:
		return windowsModelProxyAllowedPOST[r.URL.Path]
	default:
		return false
	}
}

func windowsModelProxyLoopbackHost(host string, publicPort int) bool {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n != publicPort {
		return false
	}
	if h == "127.0.0.1" {
		return true
	}
	return strings.EqualFold(h, "localhost")
}

type windowsModelProxy struct {
	ln   net.Listener
	srv  *http.Server
	once sync.Once
}

func (p *windowsModelProxy) Close() error {
	var err error
	p.once.Do(func() { err = p.srv.Close() })
	return err
}

func startWindowsModelProxy(publicPort, innerPort int) (*windowsModelProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(publicPort))
	if err != nil {
		return nil, err
	}
	target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(innerPort)}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, present := r.Header["Origin"]; present {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if !windowsModelProxyLoopbackHost(r.Host, publicPort) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if !windowsModelProxyAllowed(r) {
			http.Error(w, "not allowed", http.StatusNotFound)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler}
	p := &windowsModelProxy{ln: ln, srv: srv}
	go func() { _ = srv.Serve(ln) }()
	return p, nil
}
