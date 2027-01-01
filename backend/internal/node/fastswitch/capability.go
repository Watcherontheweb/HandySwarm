package fastswitch

import "strings"

// Capability describes the fast model switching technique a runtime supports.
type Capability struct {
	Runtime     string `json:"runtime"`
	Technique   string `json:"technique"`
	Description string `json:"description"`
	Supported   bool   `json:"supported"`
}

// Launch is the runtime configuration that turns the technique on.
// HandySwarm talks to model servers over HTTP and does not start them itself,
// so this is the configuration an administrator (or a future launcher) applies
// to the model server on that machine.
type Launch struct {
	Runtime   string            `json:"runtime"`
	Supported bool              `json:"supported"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	Note      string            `json:"note"`
}

func normRuntime(rt string) string {
	rt = strings.ToLower(strings.TrimSpace(rt))
	switch rt {
	case "llama-cpp", "llamacpp", "llama_cpp":
		return "llama.cpp"
	case "mlx-lm", "mlx_lm":
		return "mlx"
	case "koboldcpp":
		return "llama.cpp"
	}
	return rt
}

// CapabilityFor returns the plain-English fast-swap capability of a runtime.
func CapabilityFor(rt string) Capability {
	n := normRuntime(rt)
	c := Capability{Runtime: rt}
	switch n {
	case "vllm":
		c.Technique = "vLLM memory-mapped model swapping"
		c.Description = "vLLM maps model weights from disk and can put a sleeping model's weights in normal memory, so swapping back to it is quicker."
		c.Supported = true
	case "sglang":
		c.Technique = "SGLang radix cache hot-loading"
		c.Description = "SGLang keeps its radix cache and can keep model weights ready in normal memory, so switching back to a model avoids a full reload."
		c.Supported = true
	case "mlx":
		c.Technique = "MLX mmap'd weights for fast cold starts"
		c.Description = "On Apple Silicon, MLX can memory-map model weights and load them lazily, so a model starts faster."
		c.Supported = true
	case "llama.cpp":
		c.Technique = "llama.cpp memory-mapped weights and model keep-alive"
		c.Description = "llama.cpp memory-maps model files, so loading a model again is quicker."
		c.Supported = true
	case "ollama":
		c.Technique = "Ollama model keep-alive"
		c.Description = "Ollama can keep a model loaded in memory longer, so switching back to it does not reload it from disk."
		c.Supported = true
	default:
		c.Technique = "No built-in fast model switching"
		c.Description = "This model server does not offer a known fast model switching option, so HandySwarm will not change how it loads models."
		c.Supported = false
	}
	return c
}

// LaunchPlan returns the flags and environment for fast model switching on a
// runtime. When enabled is false, or the runtime has no known technique, it
// returns no flags.
func LaunchPlan(rt string, enabled bool) Launch {
	c := CapabilityFor(rt)
	p := Launch{Runtime: rt, Supported: c.Supported, Args: []string{}, Env: map[string]string{}, Note: c.Description}
	if !enabled || !c.Supported {
		return p
	}
	switch normRuntime(rt) {
	case "vllm":
		p.Args = []string{"--load-format=safetensors", "--enable-sleep-mode"}
	case "sglang":
		p.Args = []string{"--enable-weights-cpu-backup"}
	case "mlx":
		p.Args = []string{"--lazy"}
	case "llama.cpp":
		p.Args = []string{"--mmap"}
	case "ollama":
		p.Env["OLLAMA_KEEP_ALIVE"] = "24h"
	}
	return p
}
