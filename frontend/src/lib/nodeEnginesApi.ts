import { api } from './api'

/**
 * Local inference engine options for /api/node/v1/models/engines*.
 * Matches backend/cmd/skein-node/enginewire.go.
 * No engine programs or model weights are bundled; users install their own.
 */

export interface EngineInfo {
  api_key_set?: boolean
  id: string
  name: string
  license?: string
  description: string
  api_path_prefix?: string
  custom?: boolean
  source?: 'config' | 'dropin' | ''
  notes?: string
  default_endpoint: string
  api: string
  bundled: boolean
  endpoint: string
  override?: string
  selected: boolean
}

export interface EngineConfig {
  selected: string
  endpoints?: Record<string, string>
  openrouter?: import('./openrouter').OpenRouterRouting
}

export interface EnginesResponse {
  engines: EngineInfo[]
  dropin_problems?: string[]
  selected: string
  config: EngineConfig
  saved?: boolean
  notice?: string
}

export interface EngineProbe {
  engine: string
  shared_with?: string[]
  endpoint: string
  reachable: boolean
  models: string[]
  latency_ms: number
  error?: string
}

export interface EngineDiscoverResponse {
  probes: EngineProbe[]
  selected: string
}

export interface EngineModelsResponse {
  engine: string
  endpoint: string
  reachable: boolean
  models: string[]
  error?: string
}

export const MAGNITUDE_ENGINE_ID = 'magnitude'

/** Engines shown front and center; the rest live under "Advanced / More Engines". */
export const EVERYDAY_ENGINE_IDS = ['llama.cpp', 'magnitude', 'ollama', 'lmstudio']

export interface CustomEngineInput {
  id?: string
  name: string
  endpoint: string
  api_path_prefix?: string
  notes?: string
}

export function fetchEngines(): Promise<EnginesResponse> {
  return api.get<EnginesResponse>('/node/v1/models/engines')
}

export function saveEngineConfig(patch: { selected?: string; endpoints?: Record<string, string>; api_keys?: Record<string, string>; openrouter?: import('./openrouter').OpenRouterRouting }): Promise<EnginesResponse> {
  return api.post<EnginesResponse>('/node/v1/models/engines/config', patch)
}

export function discoverEngines(): Promise<EngineDiscoverResponse> {
  return api.get<EngineDiscoverResponse>('/node/v1/models/engines/discover')
}

export function fetchEngineModels(engine?: string): Promise<EngineModelsResponse> {
  const q = engine ? `?engine=${encodeURIComponent(engine)}` : ''
  return api.get<EngineModelsResponse>(`/node/v1/models/engines/models${q}`)
}

export function saveCustomEngine(input: CustomEngineInput): Promise<EnginesResponse & { custom_engine: CustomEngineInput }> {
  return api.post<EnginesResponse & { custom_engine: CustomEngineInput }>('/node/v1/models/engines/custom', input)
}

export function removeCustomEngine(id: string): Promise<EnginesResponse> {
  return api.post<EnginesResponse>('/node/v1/models/engines/custom/remove', { id })
}

const e = (id: string, name: string, license: string, description: string, default_endpoint: string): EngineInfo => ({
  id, name, license, description, default_endpoint, api: 'openai-compatible', api_path_prefix: '/v1', bundled: false, endpoint: default_endpoint, selected: id === 'llama.cpp',
})

/** Fallback catalog used only if the node cannot be reached. */
export const FALLBACK_ENGINES: EngineInfo[] = [

  e('llama.cpp', 'llama.cpp (llama-server)', 'MIT', 'The default local engine. A universal GGUF runner across CPU, NVIDIA CUDA, AMD ROCm/Vulkan, Intel SYCL/Vulkan, and Apple Metal. No weights are bundled.', 'http://127.0.0.1:8080'),
  e('magnitude', 'Magnitude', 'Apache-2.0', 'Apache 2.0 local engine that spreads large mixture-of-experts (MoE) models across GPU memory, system RAM, and NVMe SSD, with kernels tuned per chip (NVIDIA, AMD, Intel, Apple Silicon, CPU). Serves on port 10100 by default. No weights are bundled.', 'http://127.0.0.1:10100'),
  e('ollama', 'Ollama', 'MIT', 'One-command local model runner on Windows, macOS, and Linux (CPU, NVIDIA, AMD, Apple Silicon). Serves an OpenAI-compatible API on port 11434. No weights are bundled.', 'http://127.0.0.1:11434'),
  e('lmstudio', 'LM Studio', '', 'Beginner-friendly desktop app on Windows, macOS, and Linux (GGUF + MLX). Turn on its local server to serve an OpenAI-compatible API on port 1234. No weights are bundled.', 'http://127.0.0.1:1234'),
  e('mlx', 'MLX / mlx-lm', 'MIT', 'Native Apple Silicon unified-memory engine for M-series Macs. Uses port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. No weights are bundled.', 'http://127.0.0.1:8080'),
  e('vllm', 'vLLM', 'Apache-2.0', 'High-throughput Linux multi-GPU server (NVIDIA CUDA, AMD ROCm, Intel XPU/CPU) with continuous batching and multi-LoRA. Serves on port 8000 by default. No weights are bundled.', 'http://127.0.0.1:8000'),
  e('sglang', 'SGLang', 'Apache-2.0', 'High-throughput multi-GPU agent engine (NVIDIA, AMD) with RadixAttention shared prefix caching. Serves on port 30000 by default. No weights are bundled.', 'http://127.0.0.1:30000'),
  e('koboldcpp', 'KoboldCpp', '', 'Single-executable Windows/Linux/macOS GGUF runner, handy for older or mixed GPUs and CPU-only machines (CUDA, Vulkan, ROCm, CPU). Serves on port 5001 by default. No weights are bundled.', 'http://127.0.0.1:5001'),
  e('jan', 'Jan', '', 'Privacy-first local desktop runner for Windows, macOS, and Linux. Serves an OpenAI-compatible API on port 1337 by default. No weights are bundled.', 'http://127.0.0.1:1337'),
  e('tabbyapi', 'TabbyAPI / ExLlama', '', 'Low-latency engine for consumer NVIDIA/AMD GPUs running EXL2/EXL3 quantizations. Serves on port 5000 by default. No weights are bundled.', 'http://127.0.0.1:5000'),
  e('openvino', 'OpenVINO Model Server', 'Apache-2.0', 'Intel-optimized serving for Intel CPUs, Arc GPUs, and Core Ultra NPUs. Serves an OpenAI-compatible API on port 8000 by default. No weights are bundled.', 'http://127.0.0.1:8000'),
  e('gufo', 'Gufo', 'MIT', 'Open-source engine tuned for AMD Ryzen AI unified-memory machines (Strix Halo, Gorgon Halo, Strix Point, Gorgon Point) on Linux and Windows, serving text, embedding, speech, image, and video models. Serves an OpenAI-compatible API on port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. No weights are bundled.', 'http://127.0.0.1:8080'),
  e('tensorfold', 'TensorFold', 'Apache-2.0', 'Apache 2.0 native engine (no Python needed) for Apple Silicon (Metal), NVIDIA GPUs (CUDA), and AMD GPUs (HIP/ROCm) on macOS, Linux, and Windows. Serves an OpenAI-compatible API on port 8080 by default, the same as llama.cpp, so give one of them a different port if you run both. If it was started with an API key, requests without that key are refused. No weights are bundled.', 'http://127.0.0.1:8080'),
  e('openrouter', 'OpenRouter', '', 'Optional cloud provider. Uses your own OpenRouter API key. You can pin models such as DeepSeek and GLM to US zero-data-retention hosts.', 'https://openrouter.ai/api/v1'),
    { ...e('custom', 'Custom OpenAI-compatible', '', 'Catch-all for any other local server that speaks the OpenAI-compatible API, such as AMD Lemonade, ik_llama.cpp, KTransformers, TensorRT-LLM, Docker Model Runner, or LocalAI. Enter its local address. No weights are bundled.', ''), custom: true },
]

