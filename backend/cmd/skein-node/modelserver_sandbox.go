package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/runner"
	"skeinworks/shim/internal/workers"
)

// modelSandbox is the only way a downloaded model may be launched. There is
// deliberately no unsandboxed implementation.
type modelSandbox interface {
	Name() string
	Check() error
	Build(modelSandboxInput) ([]string, error)
}

type modelSandboxInput struct {
	Engine    string
	Model     string
	BridgeDir string
	Args      []string
	Device    string
	MMProj    string
}

type runnerModelSandbox struct{ m *modelWiring }

const modelSandboxUnavailable = "This computer cannot run the model in a sandbox. The model was not started. HandySwarm currently needs Linux with bubblewrap, user namespaces and Landlock."

func (s runnerModelSandbox) probe() (runner.Report, error) {
	if runtime.GOOS != "linux" {
		return runner.Report{}, errors.New(modelSandboxUnavailable)
	}
	report, err := runner.ProbeWith(s.m.probeFS, s.m.lookPath)
	if err != nil || report.Blocked() {
		return report, errors.New(modelSandboxUnavailable)
	}
	return report, nil
}

func (s runnerModelSandbox) Name() string { return "bubblewrap" }

func (s runnerModelSandbox) Check() error {
	report, err := s.probe()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, report.BwrapPath, "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/", "--", "/usr/bin/env", "-i", "/bin/true")
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return errors.New(modelSandboxUnavailable)
	}
	return nil
}

func modelExecutable(p string) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode().Perm()&0o111 != 0)
}

// findLlamaServer finds an installed engine. The browser can never supply a path.
func findLlamaServer() string {
	name := "llama-server"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if p := os.Getenv("HANDYSWARM_LLAMA_SERVER"); p != "" {
		if filepath.Base(p) == name && modelExecutable(p) {
			return filepath.Clean(p)
		}
		return ""
	}
	if p := recordedEnginePath("llama.cpp"); p != "" {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		if abs, err := filepath.Abs(p); err == nil && modelExecutable(abs) {
			return abs
		}
	}
	var candidates []string
	if self, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(self), name))
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", name),
			filepath.Join(home, ".handyswarm", "bin", name))
	}
	candidates = append(candidates, filepath.Join("/usr", "local", "bin", name), filepath.Join("/usr", "bin", name), filepath.Join("/opt", "homebrew", "bin", name))
	for _, p := range candidates {
		if modelExecutable(p) {
			return p
		}
	}
	return ""
}

func (s runnerModelSandbox) Build(in modelSandboxInput) ([]string, error) {
	report, err := s.probe()
	if err != nil {
		return nil, err
	}
	engine, err := filepath.EvalSymlinks(in.Engine)
	if err != nil {
		return nil, errors.New("The installed llama.cpp engine could not be read.")
	}
	mounts := []runner.SandboxMount{}
	for _, p := range []string{"/lib64", "/lib32", "/sbin"} {
		if _, err := os.Lstat(p); err == nil {
			mounts = append(mounts, runner.SandboxMount{Source: p, Target: p})
		}
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	mounts = append(mounts,
		runner.SandboxMount{Source: engine, Target: "/model-engine/llama-server"},
		runner.SandboxMount{Source: self, Target: "/model-engine/model-bridge"},
		runner.SandboxMount{Source: in.Model, Target: "/model-data/model.gguf"},
	)
	if in.MMProj != "" {
		mounts = append(mounts, runner.SandboxMount{Source: in.MMProj, Target: "/model-data/mmproj.gguf"})
	}
	mounts = append(mounts,
		runner.SandboxMount{Source: in.BridgeDir, Target: "/model-bridge", Writable: true},
	)
	mounts = append([]runner.SandboxMount{{Target: "/tmp", Temporary: true}}, mounts...)
	dir := filepath.Dir(engine)
	libDirs := []string{dir, filepath.Join(filepath.Dir(dir), "lib"), filepath.Join(filepath.Dir(dir), "lib64")}
	if in.Device == "nvidia" {
		libDirs = append(libDirs, "/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib/aarch64-linux-gnu")
	}
	seen := map[string]bool{}
	for _, d := range libDirs {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			n := e.Name()
			if !strings.HasSuffix(n, ".so") && !strings.Contains(n, ".so.") {
				continue
			}
			lower := strings.ToLower(n)
			related := strings.HasPrefix(lower, "libllama") || strings.HasPrefix(lower, "libggml") || strings.HasPrefix(lower, "libmtmd")
			gpu := in.Device == "nvidia" && (strings.HasPrefix(lower, "libcuda") || strings.HasPrefix(lower, "libnvidia") || strings.HasPrefix(lower, "libcublas"))
			if (!related && !gpu) || seen[n] {
				continue
			}
			real, err := filepath.EvalSymlinks(filepath.Join(d, n))
			if err != nil {
				continue
			}
			st, err := os.Stat(real)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			seen[n] = true
			mounts = append(mounts, runner.SandboxMount{Source: real, Target: "/model-engine/" + n})
		}
	}
	if in.Device == "nvidia" {
		devices, _ := filepath.Glob("/dev/nvidia*")
		sort.Strings(devices)
		if len(devices) == 0 {
			return nil, errors.New("No NVIDIA device is available. Choose the CPU instead.")
		}
		for _, d := range devices {
			mounts = append(mounts, runner.SandboxMount{Source: d, Target: d, Device: true})
		}
	}
	argv := []string{"/model-engine/model-bridge", "model-bridge", "--", "/model-engine/llama-server"}
	argv = append(argv, in.Args...)
	env := map[string]string{"HOME": "/model-home", "LD_LIBRARY_PATH": "/model-engine"}
	if in.Device == "cpu" {
		env["CUDA_VISIBLE_DEVICES"] = ""
		env["HIP_VISIBLE_DEVICES"] = ""
	}
	out, err := runner.BuildArgv(runner.SandboxConfig{
		Argv: argv, HomeDir: "/model-home",
		AllowEnv: []string{"LD_LIBRARY_PATH", "CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES"},
		Env:      env, Mounts: mounts,
	})
	if err != nil {
		return nil, err
	}
	out[0] = report.BwrapPath
	return out, nil
}

func startModelProxy(port int, socket string) (*http.Server, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("Local port %d is already in use. Stop the other program or choose another port.", port)
	}
	target := &url.URL{Scheme: "http", Host: "model"}
	proxy := httputil.NewSingleHostReverseProxy(target)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	}}
	proxy.Transport = transport
	proxy.FlushInterval = -1
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "The model server is not ready.", http.StatusServiceUnavailable)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if host != fmt.Sprintf("127.0.0.1:%d", port) && host != fmt.Sprintf("localhost:%d", port) {
			http.Error(w, "Only local model requests are allowed.", http.StatusForbidden)
			return
		}
		if r.Header.Get("Origin") != "" {
			http.Error(w, "Use HandySwarm to send requests to this model.", http.StatusForbidden)
			return
		}
		allowed := false
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case "/health", "/v1/health", "/v1/models", "/models", "/props", "/v1/props", "/slots":
				allowed = true
			}
		} else if r.Method == http.MethodPost {
			switch r.URL.Path {
			case "/v1/chat/completions", "/chat/completions", "/v1/completions", "/completions", "/completion",
				"/v1/embeddings", "/embeddings", "/tokenize", "/detokenize", "/apply-template", "/v1/responses", "/rerank", "/v1/rerank":
				allowed = true
			}
		}
		if !allowed {
			http.Error(w, "This model endpoint is not available.", http.StatusNotFound)
			return
		}
		r.Header.Del("Cookie")
		r.Header.Del("Authorization")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
		}
		if r.Method == http.MethodPost {
			ep := workers.EngineEndpoint{Endpoint: fmt.Sprintf("http://127.0.0.1:%d", port), Prefix: "/v1"}
			if r.Context().Err() == nil && workers.ModelLineRestarting(ep) {
				http.Error(w, "The model server is restarting with a new number of lines. Try again in a moment.", http.StatusServiceUnavailable)
				return
			}
			release, err := workers.EnterModelLine(r.Context(), ep)
			if err != nil {
				return
			}
			defer release()
		}
		proxy.ServeHTTP(w, r)
	})
	srv.RegisterOnShutdown(transport.CloseIdleConnections)
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}
