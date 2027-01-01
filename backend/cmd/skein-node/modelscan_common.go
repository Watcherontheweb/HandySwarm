package main

import (
	"net"
	"strconv"
	"strings"
)

// listeningModelPort is a TCP listener on this computer. Its command line,
// which may contain an API key, is never included in a scan response.
type listeningModelPort struct {
	Host    string
	Port    int
	PID     int
	Process string
	Args    []string
}

func scanBaseName(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "\"'")
	if i := strings.LastIndexAny(s, "/\\"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.ToLower(s)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".app"} {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

func listenerBase(l listeningModelPort) string {
	return "http://" + net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
}

func knownEngineName(s string) string {
	n := scanBaseName(s)
	n = strings.TrimSuffix(n, ".py")
	switch {
	case n == "llama-server" || n == "llama-cpp-server" || n == "llama_cpp.server" || n == "llamafile" || n == "llama.cpp" || n == "llama" || n == "llama-cpp":
		return "llama-server"
	case n == "ollama" || n == "ollama app" || n == "ollama_llama_server" || n == "ollama-server":
		return "Ollama"
	case n == "lms" || n == "lm studio" || n == "lmstudio" || n == "lm studio helper" || n == "lm-studio":
		return "LM Studio"
	case strings.HasPrefix(n, "koboldcpp") || n == "koboldai":
		return "KoboldCpp"
	case n == "vllm" || strings.HasPrefix(n, "vllm.") || n == "vllm_server":
		return "vLLM"
	case n == "text-generation-webui" || n == "oobabooga":
		return "text-generation-webui"
	case n == "localai" || n == "local-ai" || n == "localai-core":
		return "LocalAI"
	case n == "jan" || n == "jan-server" || n == "jan-llama-worker" || n == "cortex" || n == "cortex-server" || n == "cortex-llama-worker":
		return "Jan"
	case n == "sglang" || strings.HasPrefix(n, "sglang."):
		return "SGLang"
	case n == "text-generation-launcher" || n == "text-generation-router":
		return "Text Generation Inference"
	case n == "mlx_lm.server" || n == "mlx-lm":
		return "MLX"
	case n == "tabbyapi" || n == "tabby" || n == "xinference" || n == "xinference-local":
		return n
	case n == "gpt4all" || n == "gpt4all-server":
		return "GPT4All"
	case n == "mistralrs" || n == "mistralrs-server":
		return "mistral.rs"
	case n == "llama-cpp-python":
		return "llama-server"
	}
	return ""
}

func listenerEngine(l listeningModelPort) string {
	if n := knownEngineName(l.Process); n != "" {
		return n
	}
	if len(l.Args) == 0 {
		return ""
	}
	if n := knownEngineName(l.Args[0]); n != "" {
		return n
	}
	exe := scanBaseName(l.Args[0])
	proc := scanBaseName(l.Process)
	interpreter := func(s string) bool {
		return strings.HasPrefix(s, "python") || strings.HasPrefix(s, "pypy") || s == "node" || s == "nodejs" || s == "bun" || s == "deno" || s == "uv" || s == "uvicorn" || s == "script" || s == ""
	}
	// Older llama.cpp builds are named server or server.exe.
	if (proc == "server" || exe == "server") && strings.Contains(strings.ToLower(l.Args[0]), "llama") {
		return "llama-server"
	}
	if !interpreter(exe) && !interpreter(proc) {
		return ""
	}
	for i := 1; i < len(l.Args) && i <= 8; i++ {
		a := l.Args[i]
		if a == "--api-key" || a == "--api-key-file" || a == "--prompt" || a == "-p" {
			i++
			continue
		}
		if a == "-c" || a == "-e" {
			break
		}
		low := strings.ToLower(strings.ReplaceAll(a, "\\", "/"))
		if strings.Contains(low, "/text-generation-webui/") || strings.Contains(low, "/oobabooga/") {
			return "text-generation-webui"
		}
		if n := knownEngineName(a); n != "" {
			return n
		}
		if a == "-m" || a == "run" {
			continue
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
	}
	return ""
}

// commandLineAPIKey reads a key only for an explicit user action.
func commandLineAPIKey(l listeningModelPort) string {
	for i := 1; i < len(l.Args); i++ {
		a := l.Args[i]
		for _, flag := range []string{"--api-key", "--apikey", "--api_key"} {
			v := ""
			if a == flag && i+1 < len(l.Args) {
				v = l.Args[i+1]
			} else if strings.HasPrefix(a, flag+"=") {
				v = strings.TrimPrefix(a, flag+"=")
			}
			v = strings.Trim(strings.TrimSpace(v), "\"'")
			if v != "" && !strings.HasPrefix(v, "--") {
				// llama-server accepts a comma-separated list of allowed keys.
				if listenerEngine(l) == "llama-server" {
					v = strings.TrimSpace(strings.SplitN(v, ",", 2)[0])
				}
				return v
			}
		}
	}
	return ""
}

func splitScanCommand(s string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	active := false
	for _, r := range strings.TrimSpace(s) {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			active = true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if active {
				out = append(out, b.String())
				b.Reset()
				active = false
			}
		default:
			active = true
			b.WriteRune(r)
		}
	}
	if active {
		out = append(out, b.String())
	}
	return out
}

// localListenerHost maps wildcard listeners to loopback and keeps servers
// bound to one specific private address.
func localListenerHost(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if ip.IsUnspecified() {
		if ip.To4() != nil {
			return "127.0.0.1"
		}
		return "::1"
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return ip.String()
	}
	return ""
}
