// Package engines lists the local inference engines SkeinWorks can talk to,
// keeps the user's engine choice, per-engine endpoint overrides, and
// user-defined custom engines on disk, and probes / lists / chats with those
// engines over their OpenAI-compatible HTTP API on loopback.
//
// No engine binaries or model weights are bundled (D135/D136): every engine
// is installed and started by the user.
package engines

import "strings"

// Engine identifiers. These are the values accepted and persisted as the
// selected engine (plus user-defined custom engine ids).
const (
	IDLlamaCpp   = "llama.cpp"
	IDMagnitude  = "magnitude"
	IDOllama     = "ollama"
	IDLMStudio   = "lmstudio"
	IDMLX        = "mlx"
	IDVLLM       = "vllm"
	IDSGLang     = "sglang"
	IDKoboldCpp  = "koboldcpp"
	IDJan        = "jan"
	IDTabbyAPI   = "tabbyapi"
	IDOpenVINO   = "openvino"
	IDGufo       = "gufo"
	IDTensorFold = "tensorfold"
	IDCustom     = "custom"
)

// Default loopback endpoints.
const (
	DefaultLlamaCppEndpoint   = "http://127.0.0.1:8080"
	DefaultMagnitudeEndpoint  = "http://127.0.0.1:10100"
	DefaultOllamaEndpoint     = "http://127.0.0.1:11434"
	DefaultLMStudioEndpoint   = "http://127.0.0.1:1234"
	DefaultMLXEndpoint        = "http://127.0.0.1:8080"
	DefaultVLLMEndpoint       = "http://127.0.0.1:8000"
	DefaultSGLangEndpoint     = "http://127.0.0.1:30000"
	DefaultKoboldCppEndpoint  = "http://127.0.0.1:5001"
	DefaultJanEndpoint        = "http://127.0.0.1:1337"
	DefaultTabbyAPIEndpoint   = "http://127.0.0.1:5000"
	DefaultOpenVINOEndpoint   = "http://127.0.0.1:8000"
	DefaultGufoEndpoint       = "http://127.0.0.1:8080"
	DefaultTensorFoldEndpoint = "http://127.0.0.1:8080"
)

// DefaultAPIPathPrefix is the OpenAI-compatible path prefix used when none is given.
const DefaultAPIPathPrefix = "/v1"

// Engine is one local inference engine option.
type Engine struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	License         string `json:"license,omitempty"`
	Description     string `json:"description"`
	DefaultEndpoint string `json:"default_endpoint"`
	API             string `json:"api"`
	APIPathPrefix   string `json:"api_path_prefix"`
	Bundled         bool   `json:"bundled"`
	// Custom is true for the "custom" quick slot and for user-defined engines.
	Custom bool `json:"custom,omitempty"`
	// Source says where a user-defined engine came from: "config" (added in
	// the app) or "dropin" (a JSON file in <state>/engines/custom/).
	Source string `json:"source,omitempty"`
	Notes  string `json:"notes,omitempty"`
}

func preset(id, name, license, desc, endpoint string) Engine {
	return Engine{ID: id, Name: name, License: license, Description: desc, DefaultEndpoint: endpoint, API: "openai-compatible", APIPathPrefix: DefaultAPIPathPrefix}
}

var catalog = []Engine{
	preset(IDLlamaCpp, "llama.cpp (llama-server)", "MIT",
		"The default local engine. A universal GGUF runner across CPU, NVIDIA CUDA, AMD ROCm/Vulkan, Intel SYCL/Vulkan, and Apple Metal. No weights are bundled.",
		DefaultLlamaCppEndpoint),
	preset(IDMagnitude, "Magnitude", "Apache-2.0",
		"Apache 2.0 local engine that spreads large mixture-of-experts (MoE) models across GPU memory, system RAM, and NVMe SSD, with kernels tuned per chip (NVIDIA, AMD, Intel, Apple Silicon, CPU). Serves on port 10100 by default. No weights are bundled.",
		DefaultMagnitudeEndpoint),
	preset(IDOllama, "Ollama", "MIT",
		"One-command local model runner on Windows, macOS, and Linux (CPU, NVIDIA, AMD, Apple Silicon). Serves an OpenAI-compatible API on port 11434. No weights are bundled.",
		DefaultOllamaEndpoint),
	preset(IDLMStudio, "LM Studio", "",
		"Beginner-friendly desktop app on Windows, macOS, and Linux (GGUF + MLX). Turn on its local server to serve an OpenAI-compatible API on port 1234. No weights are bundled.",
		DefaultLMStudioEndpoint),
	preset(IDMLX, "MLX / mlx-lm", "MIT",
		"Native Apple Silicon unified-memory engine for M-series Macs. Uses port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. No weights are bundled.",
		DefaultMLXEndpoint),
	preset(IDVLLM, "vLLM", "Apache-2.0",
		"High-throughput Linux multi-GPU server (NVIDIA CUDA, AMD ROCm, Intel XPU/CPU) with continuous batching and multi-LoRA. Serves on port 8000 by default. No weights are bundled.",
		DefaultVLLMEndpoint),
	preset(IDSGLang, "SGLang", "Apache-2.0",
		"High-throughput multi-GPU agent engine (NVIDIA, AMD) with RadixAttention shared prefix caching. Serves on port 30000 by default. No weights are bundled.",
		DefaultSGLangEndpoint),
	preset(IDKoboldCpp, "KoboldCpp", "",
		"Single-executable Windows/Linux/macOS GGUF runner, handy for older or mixed GPUs and CPU-only machines (CUDA, Vulkan, ROCm, CPU). Serves on port 5001 by default. No weights are bundled.",
		DefaultKoboldCppEndpoint),
	preset(IDJan, "Jan", "",
		"Privacy-first local desktop runner for Windows, macOS, and Linux. Serves an OpenAI-compatible API on port 1337 by default. No weights are bundled.",
		DefaultJanEndpoint),
	preset(IDTabbyAPI, "TabbyAPI / ExLlama", "",
		"Low-latency engine for consumer NVIDIA/AMD GPUs running EXL2/EXL3 quantizations. Serves on port 5000 by default. No weights are bundled.",
		DefaultTabbyAPIEndpoint),
	preset(IDOpenVINO, "OpenVINO Model Server", "Apache-2.0",
		"Intel-optimized serving for Intel CPUs, Arc GPUs, and Core Ultra NPUs. Serves an OpenAI-compatible API on port 8000 by default. No weights are bundled.",
		DefaultOpenVINOEndpoint),
	preset(IDGufo, "Gufo", "MIT",
		"Open-source engine tuned for AMD Ryzen AI unified-memory machines (Strix Halo, Gorgon Halo, Strix Point, Gorgon Point) on Linux and Windows, serving text, embedding, speech, image, and video models. Serves an OpenAI-compatible API on port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. No weights are bundled.",
		DefaultGufoEndpoint),
	preset(IDTensorFold, "TensorFold", "Apache-2.0",
		"Apache 2.0 native engine (no Python needed) for Apple Silicon (Metal), NVIDIA GPUs (CUDA), and AMD GPUs (HIP/ROCm) on macOS, Linux, and Windows. Serves an OpenAI-compatible API on port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. If it was started with an API key, requests without that key are refused. No weights are bundled.",
		DefaultTensorFoldEndpoint),
	{
		ID: IDOpenRouter, Name: "OpenRouter",
		Description: "Optional cloud provider. Uses your own OpenRouter API key. You can pin models such as DeepSeek and GLM to US zero-data-retention hosts.",
		DefaultEndpoint: OpenRouterEndpoint, API: "openai-compatible", APIPathPrefix: DefaultAPIPathPrefix,
	},
	{
		ID: IDCustom, Name: "Custom OpenAI-compatible", Custom: true,
		Description: "Catch-all for any other local server that speaks the OpenAI-compatible API, such as AMD Lemonade, ik_llama.cpp, KTransformers, TensorRT-LLM, Docker Model Runner, or LocalAI. Enter its local address. No weights are bundled.",
		API:         "openai-compatible", APIPathPrefix: DefaultAPIPathPrefix,
	},
}

// Catalog returns a copy of the built-in engine options, in display order.
func Catalog() []Engine {
	out := make([]Engine, len(catalog))
	copy(out, catalog)
	return out
}

var aliases = map[string]string{
	"llama.cpp": IDLlamaCpp, "llama-cpp": IDLlamaCpp, "llamacpp": IDLlamaCpp, "llama_cpp": IDLlamaCpp, "llama-server": IDLlamaCpp,
	"magnitude": IDMagnitude, "magnitude-serve": IDMagnitude,
	"ollama":   IDOllama,
	"lmstudio": IDLMStudio, "lm-studio": IDLMStudio, "lm_studio": IDLMStudio, "lm studio": IDLMStudio,
	"mlx": IDMLX, "mlx-lm": IDMLX, "mlx_lm": IDMLX, "mlxlm": IDMLX, "mlx.lm": IDMLX,
	"vllm": IDVLLM, "v-llm": IDVLLM,
	"sglang": IDSGLang, "sg-lang": IDSGLang,
	"koboldcpp": IDKoboldCpp, "kobold": IDKoboldCpp, "kobold-cpp": IDKoboldCpp, "kobold_cpp": IDKoboldCpp,
	"jan": IDJan, "jan-ai": IDJan,
	"tabbyapi": IDTabbyAPI, "tabby": IDTabbyAPI, "tabby-api": IDTabbyAPI, "exllama": IDTabbyAPI, "exllamav2": IDTabbyAPI,
	"openvino": IDOpenVINO, "openvino-ms": IDOpenVINO, "openvino_ms": IDOpenVINO, "ovms": IDOpenVINO,
	"gufo": IDGufo, "gufo-runtime": IDGufo,
	"tensorfold": IDTensorFold, "tensor-fold": IDTensorFold, "tensor_fold": IDTensorFold, "tensorfold-native": IDTensorFold,
	"custom": IDCustom, "openai-compatible": IDCustom, "openai_compatible": IDCustom, "openai": IDCustom,
}

// NormalizeID maps common spellings onto a catalog id ("Magnitude",
// "lm-studio", "mlx-lm", "exllama", "openai-compatible"). Other ids are
// returned trimmed and lowercased (user-defined custom engine ids).
func NormalizeID(id string) string {
	s := strings.ToLower(strings.TrimSpace(id))
	if c, ok := aliases[s]; ok {
		return c
	}
	return s
}

// Lookup returns the built-in catalog entry for id.
func Lookup(id string) (Engine, bool) {
	n := NormalizeID(id)
	for _, e := range catalog {
		if e.ID == n {
			return e, true
		}
	}
	return Engine{}, false
}

// IsBuiltin reports whether id names a built-in preset or the custom slot.
func IsBuiltin(id string) bool {
	_, ok := Lookup(id)
	return ok
}
