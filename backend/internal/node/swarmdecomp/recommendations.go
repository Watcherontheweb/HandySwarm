// Hardware-fit model recommendations for capability gaps.
//
// When The Switchboard detects a MissingCapabilityGap (a specialty no
// configured worker can serve), it enriches the gap with ranked
// HardwareFitRecommendation entries drawn from a curated recommendation
// catalog and matched against the user's reported host hardware budgets.
//
// Licensing (D135/D136): the catalog carries metadata only. No model weights
// are ever bundled; every entry must declare bundled=false, an upstream
// license, and an upstream source reference, and the validator rejects anything
// else. Built-in source references are scheme-less (e.g. "huggingface.co/...")
// so production code carries no external URL literals; signed catalogs may use
// https:// source URLs.
//
// Trust: network catalogs are accepted only as Ed25519-signed envelopes
// verified against locally configured trusted public keys. Verification is
// fail-closed. Nothing here contacts the network; catalogs arrive only when an
// administrator submits one.
package swarmdecomp

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// RecommendationSignatureAlgorithm is the only accepted catalog signature
	// algorithm.
	RecommendationSignatureAlgorithm = "ed25519"
	// DefaultRecommendationLimit is the proposed default number of hardware-fit
	// recommendations attached to each missing capability.
	DefaultRecommendationLimit = 3
	// RecommendationCatalogFileName is the persisted accepted signed catalog
	// file under <stateDir>/swarmdecomp.
	RecommendationCatalogFileName = "recommendations.json"
	// RecommendationTrustFileName is the optional local trusted-key file under
	// <stateDir>/swarmdecomp listing Ed25519 public keys allowed to sign
	// recommendation catalogs.
	RecommendationTrustFileName = "recommendation-trust.json"
	// BaselineCatalogSource labels recommendations served from the built-in
	// offline baseline catalog.
	BaselineCatalogSource = "builtin_offline_baseline"
	// SignedCatalogSource labels recommendations served from an accepted
	// Ed25519-signed network catalog.
	SignedCatalogSource = "signed_network_catalog"

	recommendationCatalogMaxBytes = 4 << 20
)

// ModelRecommendationEntry is one metadata-only model suggestion in the
// recommendation catalog. Bundled must always be false.
type ModelRecommendationEntry struct {
	ModelID           string   `json:"model_id"`
	DisplayName       string   `json:"display_name"`
	Capabilities      []string `json:"capabilities"`
	MinVRAMMB         int      `json:"min_vram_mb"`
	RecommendedVRAMMB int      `json:"recommended_vram_mb"`
	MinRAMMB          int      `json:"min_ram_mb"`
	QuantizationNote  string   `json:"quantization_note,omitempty"`
	License           string   `json:"license"`
	QualityTier       int      `json:"quality_tier"`
	SourceURL         string   `json:"source_url"`
	Bundled           bool     `json:"bundled"`

	// Optional architecture metadata used by efficiency-trick fit evaluation.
	// All fields are omitempty so catalogs signed before they existed keep
	// identical canonical bytes and remain verifiable.
	IsMoE           bool `json:"is_moe,omitempty"`
	MoEActiveVRAMMB int  `json:"moe_active_vram_mb,omitempty"`
	MoEOffloadRAMMB int  `json:"moe_offload_ram_mb,omitempty"`
	SupportsBasinKV bool `json:"supports_basin_kv,omitempty"`
	SupportsKVQuant bool `json:"supports_kv_quant,omitempty"`
	SupportsMTP     bool `json:"supports_mtp,omitempty"`
}

// FitLevel classifies how well a recommended model fits the user's hardware.
type FitLevel string

const (
	FitVRAMOptimal     FitLevel = "vram_optimal"
	FitVRAMTight       FitLevel = "vram_tight"
	FitRAMOffload      FitLevel = "ram_offload"
	FitExceedsHardware FitLevel = "exceeds_hardware"
)

func fitRank(f FitLevel) int {
	switch f {
	case FitVRAMOptimal:
		return 0
	case FitVRAMTight:
		return 1
	case FitRAMOffload:
		return 2
	default:
		return 3
	}
}

// HostBudget is one host's available memory budget used for hardware-fit
// scoring.
type HostBudget struct {
	HostID          string `json:"host_id"`
	AvailableVRAMMB int    `json:"available_vram_mb"`
	AvailableRAMMB  int    `json:"available_ram_mb,omitempty"`
	Offline         bool   `json:"offline,omitempty"`

	// SupportedTricks / EnabledTricks optionally declare the runtime efficiency
	// tricks this host's runtimes support and have enabled (see efficiency.go).
	// When both are empty, undeclared hosts are evaluated against every trick
	// the candidate model supports, and any recommendation that depends on a
	// trick says so in its prerequisite.
	SupportedTricks []string `json:"supported_tricks,omitempty"`
	EnabledTricks   []string `json:"enabled_tricks,omitempty"`
}

// EfficiencyTrickRecommendation describes one runtime trick that improves a
// recommended model's fit on the target host.
type EfficiencyTrickRecommendation struct {
	TrickID      string `json:"trick_id"`
	Summary      string `json:"summary"`
	Effect       string `json:"effect"`
	Prerequisite string `json:"prerequisite,omitempty"`
}

// HardwareFitRecommendation is a catalog entry scored against the user's
// hardware. Runnable is false for exceeds_hardware entries, which are listed
// only as clearly labeled upgrade guidance.
type HardwareFitRecommendation struct {
	Model        ModelRecommendationEntry `json:"model"`
	FitLevel     FitLevel                 `json:"fit_level"`
	TargetHostID string                   `json:"target_host_id,omitempty"`
	HeadroomMB   int                      `json:"headroom_mb"`
	FitReason    string                   `json:"fit_reason"`
	Runnable     bool                     `json:"runnable"`

	// RecommendedTricks lists the runtime efficiency tricks that unlock or
	// improve this fit, if any.
	RecommendedTricks []EfficiencyTrickRecommendation `json:"recommended_tricks,omitempty"`
	// NativeFitLevel is the fit level without any efficiency tricks, set only
	// when tricks changed the outcome.
	NativeFitLevel FitLevel `json:"native_fit_level,omitempty"`
}

// BaselineRecommendationCatalog returns a copy of the curated, metadata-only
// offline baseline catalog. It spans tight 4-8 GB VRAM / CPU-only setups
// through 16-24 GB and 48+ GB multi-GPU setups. Licenses are the upstream
// licenses as published by each model source; weights are never bundled.
func BaselineRecommendationCatalog() []ModelRecommendationEntry {
	out := make([]ModelRecommendationEntry, len(baselineRecommendationCatalog))
	for i, e := range baselineRecommendationCatalog {
		e.Capabilities = append([]string(nil), e.Capabilities...)
		e.Bundled = false
		out[i] = e
	}
	return out
}

var baselineRecommendationCatalog = []ModelRecommendationEntry{
	// code
	{ModelID: "qwen2.5-coder-1.5b-instruct-q4_k_m", DisplayName: "Qwen2.5-Coder 1.5B Instruct (Q4_K_M)", Capabilities: []string{"code"}, MinVRAMMB: 2048, RecommendedVRAMMB: 4096, MinRAMMB: 4096, QuantizationNote: "Q4_K_M GGUF; CPU-only viable", License: "Apache-2.0", QualityTier: 1, SourceURL: "huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-coder-7b-instruct-q4_k_m", DisplayName: "Qwen2.5-Coder 7B Instruct (Q4_K_M)", Capabilities: []string{"code"}, MinVRAMMB: 6144, RecommendedVRAMMB: 8192, MinRAMMB: 8192, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 2, SourceURL: "huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-coder-14b-instruct-q4_k_m", DisplayName: "Qwen2.5-Coder 14B Instruct (Q4_K_M)", Capabilities: []string{"code"}, MinVRAMMB: 11264, RecommendedVRAMMB: 16384, MinRAMMB: 16384, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/Qwen/Qwen2.5-Coder-14B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-coder-32b-instruct-q4_k_m", DisplayName: "Qwen2.5-Coder 32B Instruct (Q4_K_M)", Capabilities: []string{"code"}, MinVRAMMB: 22528, RecommendedVRAMMB: 24576, MinRAMMB: 32768, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 4, SourceURL: "huggingface.co/Qwen/Qwen2.5-Coder-32B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	// checker
	{ModelID: "qwen2.5-coder-7b-instruct-review-q5_k_m", DisplayName: "Qwen2.5-Coder 7B Instruct as checker (Q5_K_M)", Capabilities: []string{"checker"}, MinVRAMMB: 7168, RecommendedVRAMMB: 8192, MinRAMMB: 8192, QuantizationNote: "Q5_K_M GGUF for review fidelity", License: "Apache-2.0", QualityTier: 2, SourceURL: "huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-14b-instruct-review-q4_k_m", DisplayName: "Qwen2.5 14B Instruct as checker (Q4_K_M)", Capabilities: []string{"checker"}, MinVRAMMB: 11264, RecommendedVRAMMB: 16384, MinRAMMB: 16384, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/Qwen/Qwen2.5-14B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-32b-instruct-review-q4_k_m", DisplayName: "Qwen2.5 32B Instruct as checker (Q4_K_M)", Capabilities: []string{"checker"}, MinVRAMMB: 22528, RecommendedVRAMMB: 24576, MinRAMMB: 32768, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 4, SourceURL: "huggingface.co/Qwen/Qwen2.5-32B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	// planner
	{ModelID: "qwen2.5-3b-instruct-q4_k_m", DisplayName: "Qwen2.5 3B Instruct (Q4_K_M)", Capabilities: []string{"planner", "general"}, MinVRAMMB: 3072, RecommendedVRAMMB: 4096, MinRAMMB: 6144, QuantizationNote: "Q4_K_M GGUF; CPU-only viable", License: "Qwen Research License (non-commercial; review upstream terms)", QualityTier: 1, SourceURL: "huggingface.co/Qwen/Qwen2.5-3B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-14b-instruct-planner-q4_k_m", DisplayName: "Qwen2.5 14B Instruct as planner (Q4_K_M)", Capabilities: []string{"planner"}, MinVRAMMB: 11264, RecommendedVRAMMB: 16384, MinRAMMB: 16384, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/Qwen/Qwen2.5-14B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-32b-instruct-planner-q4_k_m", DisplayName: "Qwen2.5 32B Instruct as planner (Q4_K_M)", Capabilities: []string{"planner"}, MinVRAMMB: 22528, RecommendedVRAMMB: 24576, MinRAMMB: 32768, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 4, SourceURL: "huggingface.co/Qwen/Qwen2.5-32B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-72b-instruct-planner-q4_k_m", DisplayName: "Qwen2.5 72B Instruct as planner (Q4_K_M)", Capabilities: []string{"planner"}, MinVRAMMB: 45056, RecommendedVRAMMB: 49152, MinRAMMB: 65536, QuantizationNote: "Q4_K_M GGUF; 48+ GB or multi-GPU", License: "Qwen License (review upstream terms)", QualityTier: 5, SourceURL: "huggingface.co/Qwen/Qwen2.5-72B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	// research
	{ModelID: "qwen2.5-7b-instruct-q4_k_m", DisplayName: "Qwen2.5 7B Instruct (Q4_K_M)", Capabilities: []string{"research", "general"}, MinVRAMMB: 6144, RecommendedVRAMMB: 8192, MinRAMMB: 8192, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 2, SourceURL: "huggingface.co/Qwen/Qwen2.5-7B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-14b-instruct-research-q5_k_m", DisplayName: "Qwen2.5 14B Instruct for research (Q5_K_M)", Capabilities: []string{"research"}, MinVRAMMB: 13312, RecommendedVRAMMB: 16384, MinRAMMB: 24576, QuantizationNote: "Q5_K_M GGUF", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/Qwen/Qwen2.5-14B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-72b-instruct-research-q4_k_m", DisplayName: "Qwen2.5 72B Instruct for research (Q4_K_M)", Capabilities: []string{"research"}, MinVRAMMB: 45056, RecommendedVRAMMB: 49152, MinRAMMB: 65536, QuantizationNote: "Q4_K_M GGUF; 48+ GB or multi-GPU", License: "Qwen License (review upstream terms)", QualityTier: 5, SourceURL: "huggingface.co/Qwen/Qwen2.5-72B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	// vision
	{ModelID: "qwen2.5-vl-3b-instruct-q4_k_m", DisplayName: "Qwen2.5-VL 3B Instruct (Q4_K_M)", Capabilities: []string{"vision"}, MinVRAMMB: 4096, RecommendedVRAMMB: 6144, MinRAMMB: 8192, QuantizationNote: "Q4_K_M GGUF plus vision projector", License: "Qwen Research License (non-commercial; review upstream terms)", QualityTier: 2, SourceURL: "huggingface.co/Qwen/Qwen2.5-VL-3B-Instruct", SupportsKVQuant: true},
	{ModelID: "qwen2.5-vl-7b-instruct-q4_k_m", DisplayName: "Qwen2.5-VL 7B Instruct (Q4_K_M)", Capabilities: []string{"vision"}, MinVRAMMB: 7168, RecommendedVRAMMB: 12288, MinRAMMB: 12288, QuantizationNote: "Q4_K_M GGUF plus vision projector", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/Qwen/Qwen2.5-VL-7B-Instruct", SupportsKVQuant: true},
	{ModelID: "qwen2.5-vl-32b-instruct-q4_k_m", DisplayName: "Qwen2.5-VL 32B Instruct (Q4_K_M)", Capabilities: []string{"vision"}, MinVRAMMB: 23552, RecommendedVRAMMB: 32768, MinRAMMB: 40960, QuantizationNote: "Q4_K_M GGUF plus vision projector", License: "Apache-2.0", QualityTier: 4, SourceURL: "huggingface.co/Qwen/Qwen2.5-VL-32B-Instruct", SupportsKVQuant: true},
	// speech_in
	{ModelID: "whisper-base", DisplayName: "Whisper base (speech-in)", Capabilities: []string{"speech_in"}, MinVRAMMB: 1024, RecommendedVRAMMB: 2048, MinRAMMB: 2048, QuantizationNote: "fp16 or GGML; CPU-only viable", License: "MIT", QualityTier: 1, SourceURL: "huggingface.co/openai/whisper-base"},
	{ModelID: "whisper-small", DisplayName: "Whisper small (speech-in)", Capabilities: []string{"speech_in"}, MinVRAMMB: 2048, RecommendedVRAMMB: 4096, MinRAMMB: 4096, QuantizationNote: "fp16 or GGML; CPU-only viable", License: "MIT", QualityTier: 2, SourceURL: "huggingface.co/openai/whisper-small"},
	{ModelID: "whisper-large-v3-turbo", DisplayName: "Whisper large-v3-turbo (speech-in)", Capabilities: []string{"speech_in"}, MinVRAMMB: 4096, RecommendedVRAMMB: 6144, MinRAMMB: 8192, QuantizationNote: "fp16 or q5 GGML", License: "MIT", QualityTier: 4, SourceURL: "huggingface.co/openai/whisper-large-v3-turbo"},
	// tts
	{ModelID: "piper-en-us-lessac-medium", DisplayName: "Piper en_US lessac medium (talk-back)", Capabilities: []string{"tts"}, MinVRAMMB: 0, RecommendedVRAMMB: 0, MinRAMMB: 1024, QuantizationNote: "ONNX; CPU real-time", License: "Engine MIT; voice dataset license per upstream voice card (review before use)", QualityTier: 2, SourceURL: "huggingface.co/rhasspy/piper-voices"},
	{ModelID: "kokoro-82m", DisplayName: "Kokoro 82M (talk-back)", Capabilities: []string{"tts"}, MinVRAMMB: 1024, RecommendedVRAMMB: 2048, MinRAMMB: 2048, QuantizationNote: "fp32/fp16; CPU-only viable", License: "Apache-2.0", QualityTier: 3, SourceURL: "huggingface.co/hexgrad/Kokoro-82M"},
	// audio_cleanup
	{ModelID: "silero-vad", DisplayName: "Silero VAD (audio cleanup / segmentation)", Capabilities: []string{"audio_cleanup"}, MinVRAMMB: 0, RecommendedVRAMMB: 0, MinRAMMB: 1024, QuantizationNote: "ONNX/JIT; CPU real-time", License: "MIT", QualityTier: 2, SourceURL: "github.com/snakers4/silero-vad"},
	{ModelID: "deepfilternet3", DisplayName: "DeepFilterNet3 (noise suppression)", Capabilities: []string{"audio_cleanup"}, MinVRAMMB: 0, RecommendedVRAMMB: 2048, MinRAMMB: 2048, QuantizationNote: "CPU real-time; optional GPU", License: "MIT OR Apache-2.0", QualityTier: 3, SourceURL: "github.com/Rikorose/DeepFilterNet"},
	// voice_train
	{ModelID: "piper-training-vits-medium", DisplayName: "Piper training (VITS medium voice)", Capabilities: []string{"voice_train"}, MinVRAMMB: 8192, RecommendedVRAMMB: 12288, MinRAMMB: 16384, QuantizationNote: "Training workload; single 12 GB GPU typical", License: "MIT", QualityTier: 2, SourceURL: "github.com/rhasspy/piper"},
	{ModelID: "styletts2-finetune", DisplayName: "StyleTTS 2 fine-tune (voice training)", Capabilities: []string{"voice_train"}, MinVRAMMB: 16384, RecommendedVRAMMB: 24576, MinRAMMB: 32768, QuantizationNote: "Training workload; 24 GB GPU recommended", License: "MIT", QualityTier: 4, SourceURL: "github.com/yl4579/StyleTTS2"},
	// media_harvest
	{ModelID: "cpu-media-harvest-whisper-small", DisplayName: "CPU media harvest + Whisper small transcription pipeline", Capabilities: []string{"media_harvest"}, MinVRAMMB: 0, RecommendedVRAMMB: 4096, MinRAMMB: 4096, QuantizationNote: "Download/demux on CPU; optional GPU Whisper", License: "Whisper MIT; harvest tool licenses per component (review upstream)", QualityTier: 2, SourceURL: "huggingface.co/openai/whisper-small"},
	{ModelID: "gpu-media-harvest-whisper-large-v3-turbo", DisplayName: "GPU media harvest + Whisper large-v3-turbo transcription pipeline", Capabilities: []string{"media_harvest"}, MinVRAMMB: 6144, RecommendedVRAMMB: 8192, MinRAMMB: 8192, QuantizationNote: "GPU Whisper for bulk transcription", License: "Whisper MIT; harvest tool licenses per component (review upstream)", QualityTier: 4, SourceURL: "huggingface.co/openai/whisper-large-v3-turbo"},
	// general
	{ModelID: "qwen2.5-1.5b-instruct-q4_k_m", DisplayName: "Qwen2.5 1.5B Instruct (Q4_K_M)", Capabilities: []string{"general"}, MinVRAMMB: 2048, RecommendedVRAMMB: 4096, MinRAMMB: 4096, QuantizationNote: "Q4_K_M GGUF; CPU-only viable", License: "Apache-2.0", QualityTier: 1, SourceURL: "huggingface.co/Qwen/Qwen2.5-1.5B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	{ModelID: "qwen2.5-32b-instruct-general-q4_k_m", DisplayName: "Qwen2.5 32B Instruct (Q4_K_M)", Capabilities: []string{"general"}, MinVRAMMB: 22528, RecommendedVRAMMB: 24576, MinRAMMB: 32768, QuantizationNote: "Q4_K_M GGUF", License: "Apache-2.0", QualityTier: 4, SourceURL: "huggingface.co/Qwen/Qwen2.5-32B-Instruct", SupportsKVQuant: true, SupportsBasinKV: true},
	// 30B MoE reasoning/code contender
	{ModelID: "nemotron-cascade-3-30b-q4_k_m", DisplayName: "Nemotron Cascade 3-30B (30B MoE / 3B active, Q4_K_M)", Capabilities: []string{"code", "planner", "general"}, MinVRAMMB: 16384, RecommendedVRAMMB: 24576, MinRAMMB: 24576, QuantizationNote: "Q4_K_M GGUF (about 18 GB); 30B total / ~3B active MoE with cascade reasoning; fits a single 24 GB GPU or 8-12 GB GPU with MoE offload", License: "NVIDIA Open Model License", QualityTier: 5, SourceURL: "huggingface.co/nvidia/Nemotron-Cascade-3-30B", IsMoE: true, MoEActiveVRAMMB: 6144, MoEOffloadRAMMB: 18432, SupportsKVQuant: true},
	// large multi-GPU / high-VRAM rigs
	{ModelID: "intellect-4-mxfp8", DisplayName: "INTELLECT-4 (MXFP8, 284B MoE / 13B active)", Capabilities: []string{"code", "planner", "general"}, MinVRAMMB: 303104, RecommendedVRAMMB: 327680, MinRAMMB: 327680, QuantizationNote: "MXFP8 weights (about 296 GB); 1M-token context; served with vLLM using tensor parallelism across multiple GPUs; no GGUF release published", License: "MIT", QualityTier: 5, SourceURL: "huggingface.co/PrimeIntellect/INTELLECT-4", IsMoE: true},
	// single 64-80 GB GPU / unified-memory rigs, or 8-12 GB GPU + 64 GB RAM with MoE expert offload
	{ModelID: "mistral-5-nano-mxfp4", DisplayName: "Mistral 5 Nano (MXFP4, 95B MoE / 7B active)", Capabilities: []string{"code", "planner", "general", "vision"}, MinVRAMMB: 57344, RecommendedVRAMMB: 65536, MinRAMMB: 8192, QuantizationNote: "Native MXFP4 experts (about 58-63 GB); Unsloth UD-Q4_K_XL GGUF about 53.4 GB; 95.2B total / 6.7B active MoE; 1M-token context; text and image input; MTP drafting head. Fits one 80 GB GPU or a 64+ GB unified-memory machine; on an 8-12 GB GPU it runs with hybrid MoE expert offload (llama.cpp --moe-cache-fit) when about 64 GB system RAM is available", License: "Mistral 5 Ecosystem Open-Weight License (modified MIT; free for individuals and organizations under $1B annual revenue; no third-party hosted-service use)", QualityTier: 5, SourceURL: "huggingface.co/mistralai/NemoChonk-Nano-95B-A7B-Preview", IsMoE: true, MoEActiveVRAMMB: 8192, MoEOffloadRAMMB: 57344, SupportsMTP: true},
}

// ValidateRecommendationEntry enforces the metadata-only, never-bundled rule
// and basic field sanity for one catalog entry.
func ValidateRecommendationEntry(e ModelRecommendationEntry) error {
	if strings.TrimSpace(e.ModelID) == "" {
		return errors.New("recommendation entry missing model_id")
	}
	if e.Bundled {
		return fmt.Errorf("recommendation entry %q declares bundled=true; model weights are never bundled", e.ModelID)
	}
	if strings.TrimSpace(e.License) == "" {
		return fmt.Errorf("recommendation entry %q missing upstream license", e.ModelID)
	}
	if strings.TrimSpace(e.SourceURL) == "" {
		return fmt.Errorf("recommendation entry %q missing source_url", e.ModelID)
	}
	if strings.Contains(e.SourceURL, "://") && !strings.HasPrefix(e.SourceURL, "https://") {
		return fmt.Errorf("recommendation entry %q source_url must be https or a scheme-less upstream reference", e.ModelID)
	}
	if len(e.Capabilities) == 0 {
		return fmt.Errorf("recommendation entry %q has no capabilities", e.ModelID)
	}
	for _, c := range e.Capabilities {
		if _, err := NormalizeCapability(c); err != nil {
			return fmt.Errorf("recommendation entry %q: %w", e.ModelID, err)
		}
	}
	if e.MinVRAMMB < 0 || e.RecommendedVRAMMB < 0 || e.MinRAMMB < 0 {
		return fmt.Errorf("recommendation entry %q has negative memory requirement", e.ModelID)
	}
	if e.RecommendedVRAMMB > 0 && e.MinVRAMMB > e.RecommendedVRAMMB {
		return fmt.Errorf("recommendation entry %q min_vram_mb exceeds recommended_vram_mb", e.ModelID)
	}
	if e.QualityTier < 0 {
		return fmt.Errorf("recommendation entry %q has negative quality_tier", e.ModelID)
	}
	if e.MoEActiveVRAMMB < 0 || e.MoEOffloadRAMMB < 0 {
		return fmt.Errorf("recommendation entry %q has negative MoE memory requirement", e.ModelID)
	}
	if e.IsMoE && e.MinVRAMMB > 0 && e.MoEActiveVRAMMB > e.MinVRAMMB {
		return fmt.Errorf("recommendation entry %q moe_active_vram_mb exceeds min_vram_mb", e.ModelID)
	}
	return nil
}

// ValidateRecommendationCatalog validates every entry and rejects duplicate
// model IDs and empty catalogs.
func ValidateRecommendationCatalog(entries []ModelRecommendationEntry) error {
	if len(entries) == 0 {
		return errors.New("recommendation catalog is empty")
	}
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if err := ValidateRecommendationEntry(e); err != nil {
			return err
		}
		if _, dup := seen[e.ModelID]; dup {
			return fmt.Errorf("duplicate recommendation model_id %q", e.ModelID)
		}
		seen[e.ModelID] = struct{}{}
	}
	return nil
}

// SignedRecommendationCatalog is an Ed25519-signed network recommendation
// catalog envelope. Signature covers the canonical JSON of every field except
// Signature.
type SignedRecommendationCatalog struct {
	Algorithm   string                     `json:"algorithm"`
	Version     int                        `json:"version"`
	PublishedAt time.Time                  `json:"published_at"`
	ExpiresAt   *time.Time                 `json:"expires_at,omitempty"`
	KeyID       string                     `json:"key_id"`
	Entries     []ModelRecommendationEntry `json:"entries"`
	Signature   string                     `json:"signature"`
}

// RecommendationCatalogInfo describes the catalog currently in use.
type RecommendationCatalogInfo struct {
	Source      string     `json:"source"`
	Version     int        `json:"version,omitempty"`
	KeyID       string     `json:"key_id,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	EntryCount  int        `json:"entry_count"`
}

var (
	// ErrCatalogSignature is returned when a catalog signature is missing,
	// malformed, uses a non-Ed25519 algorithm, or does not verify.
	ErrCatalogSignature = errors.New("recommendation_catalog_signature_invalid")
	// ErrCatalogUnknownKey is returned when the catalog key_id is not trusted.
	ErrCatalogUnknownKey = errors.New("recommendation_catalog_unknown_key")
	// ErrCatalogMalformed is returned when the catalog cannot be parsed or
	// fails validation.
	ErrCatalogMalformed = errors.New("recommendation_catalog_malformed")
	// ErrCatalogExpired is returned when the catalog is expired or not yet valid.
	ErrCatalogExpired = errors.New("recommendation_catalog_expired")
)

type catalogSigningPayload struct {
	Algorithm   string                     `json:"algorithm"`
	Version     int                        `json:"version"`
	PublishedAt time.Time                  `json:"published_at"`
	ExpiresAt   *time.Time                 `json:"expires_at,omitempty"`
	KeyID       string                     `json:"key_id"`
	Entries     []ModelRecommendationEntry `json:"entries"`
}

func canonicalCatalogBytes(c SignedRecommendationCatalog) ([]byte, error) {
	p := catalogSigningPayload{
		Algorithm:   strings.ToLower(strings.TrimSpace(c.Algorithm)),
		Version:     c.Version,
		PublishedAt: c.PublishedAt.UTC().Round(0),
		KeyID:       c.KeyID,
		Entries:     c.Entries,
	}
	if c.ExpiresAt != nil {
		t := c.ExpiresAt.UTC().Round(0)
		p.ExpiresAt = &t
	}
	return json.Marshal(p)
}

// SignRecommendationCatalog signs c with an Ed25519 private key (tooling and
// tests). It sets Algorithm to ed25519.
func SignRecommendationCatalog(c SignedRecommendationCatalog, priv ed25519.PrivateKey) (SignedRecommendationCatalog, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedRecommendationCatalog{}, errors.New("signing key is not Ed25519")
	}
	c.Algorithm = RecommendationSignatureAlgorithm
	msg, err := canonicalCatalogBytes(c)
	if err != nil {
		return SignedRecommendationCatalog{}, err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return c, nil
}

func decodeCatalogSignature(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrCatalogSignature
	}
	if len(s) == hex.EncodedLen(ed25519.SignatureSize) {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	return nil, ErrCatalogSignature
}

// VerifyAndLoadCatalog parses and verifies a signed recommendation catalog.
// It is strictly Ed25519-only and fail-closed: unknown key, bad or missing
// signature, tampered payload, expired/not-yet-valid/malformed catalog, or any
// bundled=true entry is rejected. trustedPubKeys maps key_id to raw Ed25519
// public keys.
func VerifyAndLoadCatalog(raw []byte, trustedPubKeys map[string]ed25519.PublicKey) (*SignedRecommendationCatalog, error) {
	return verifyAndLoadCatalogAt(raw, trustedPubKeys, time.Now().UTC())
}

func verifyAndLoadCatalogAt(raw []byte, trustedPubKeys map[string]ed25519.PublicKey, now time.Time) (*SignedRecommendationCatalog, error) {
	if len(raw) == 0 || len(raw) > recommendationCatalogMaxBytes {
		return nil, fmt.Errorf("%w: empty or oversized catalog", ErrCatalogMalformed)
	}
	var c SignedRecommendationCatalog
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogMalformed, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrCatalogMalformed)
	}
	if alg := strings.ToLower(strings.TrimSpace(c.Algorithm)); alg != RecommendationSignatureAlgorithm {
		return nil, fmt.Errorf("%w: algorithm %q is not ed25519", ErrCatalogSignature, c.Algorithm)
	}
	if c.Version <= 0 || strings.TrimSpace(c.KeyID) == "" || c.PublishedAt.IsZero() {
		return nil, fmt.Errorf("%w: missing version, key_id, or published_at", ErrCatalogMalformed)
	}
	pub, ok := trustedPubKeys[c.KeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: %q", ErrCatalogUnknownKey, c.KeyID)
	}
	sig, err := decodeCatalogSignature(c.Signature)
	if err != nil {
		return nil, err
	}
	msg, err := canonicalCatalogBytes(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogMalformed, err)
	}
	if !ed25519.Verify(pub, msg, sig) {
		return nil, ErrCatalogSignature
	}
	if c.PublishedAt.After(now.Add(24 * time.Hour)) {
		return nil, fmt.Errorf("%w: published_at is in the future", ErrCatalogExpired)
	}
	if c.ExpiresAt != nil && !now.Before(*c.ExpiresAt) {
		return nil, ErrCatalogExpired
	}
	if err := ValidateRecommendationCatalog(c.Entries); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogMalformed, err)
	}
	for i := range c.Entries {
		c.Entries[i].Bundled = false
		if norm, nErr := NormalizeCapabilities(c.Entries[i].Capabilities); nErr == nil {
			c.Entries[i].Capabilities = norm
		}
	}
	return &c, nil
}

func entryHasCapability(e ModelRecommendationEntry, capName string) bool {
	for _, c := range e.Capabilities {
		if n, err := NormalizeCapability(c); err == nil && n == capName {
			return true
		}
	}
	return false
}

// scoreEntryOnHost returns the fit level and headroom (negative = shortfall)
// of entry e on host h.
func scoreEntryOnHost(e ModelRecommendationEntry, h HostBudget) (FitLevel, int) {
	if e.RecommendedVRAMMB > 0 && h.AvailableVRAMMB >= e.RecommendedVRAMMB {
		return FitVRAMOptimal, h.AvailableVRAMMB - e.RecommendedVRAMMB
	}
	if e.MinVRAMMB > 0 && h.AvailableVRAMMB >= e.MinVRAMMB {
		return FitVRAMTight, h.AvailableVRAMMB - e.MinVRAMMB
	}
	need := e.MinRAMMB
	if e.MinVRAMMB > 0 {
		// GPU model offloaded to system RAM: weights plus host-side overhead.
		need = e.MinVRAMMB + e.MinRAMMB
	}
	if need > 0 && h.AvailableRAMMB >= need {
		return FitRAMOffload, h.AvailableRAMMB - need
	}
	short := e.MinVRAMMB - h.AvailableVRAMMB
	if e.MinVRAMMB == 0 {
		short = e.MinRAMMB - h.AvailableRAMMB
	}
	if short < 0 {
		short = 0
	}
	return FitExceedsHardware, -short
}

// hostEval is one candidate/host evaluation, optionally improved by tricks.
type hostEval struct {
	level   FitLevel
	head    int
	hostID  string
	tricks  []string
	reason  string
	native  FitLevel
	changed bool
}

func betterEval(a, b hostEval, have bool) bool {
	if !have {
		return true
	}
	if fitRank(a.level) != fitRank(b.level) {
		return fitRank(a.level) < fitRank(b.level)
	}
	if a.head != b.head {
		return a.head > b.head
	}
	return a.hostID < b.hostID
}

// candidateTricks returns the tricks usable for entry e on host h.
func candidateTricks(e ModelRecommendationEntry, h HostBudget) []string {
	var model []string
	llm := e.SupportsKVQuant || e.SupportsBasinKV || e.IsMoE
	if llm {
		model = append(model, TrickFlashAttention, TrickSharedPrefixKV)
	}
	if e.SupportsKVQuant {
		model = append(model, TrickKVQuantQ8)
	}
	if e.SupportsBasinKV {
		model = append(model, TrickBasinKV)
	}
	if e.IsMoE && e.MoEActiveVRAMMB > 0 && e.MoEOffloadRAMMB > 0 {
		model = append(model, TrickMoEExpertOffload)
	}
	if e.SupportsMTP {
		model = append(model, TrickMTPSpeculative)
	}
	if len(h.SupportedTricks) == 0 && len(h.EnabledTricks) == 0 {
		return model
	}
	host := EffectiveTricks(h.SupportedTricks, h.EnabledTricks)
	var out []string
	for _, m := range model {
		if hasTrick(host, m) {
			out = append(out, m)
		}
	}
	// Flash Attention may be declared by the host even when the entry only
	// flags KV support; it is harmless and a prerequisite for KV quant.
	if llm && hasTrick(host, TrickFlashAttention) && !hasTrick(out, TrickFlashAttention) {
		out = append(out, TrickFlashAttention)
	}
	return out
}

// effectiveFootprintMB estimates the VRAM footprint of e at its minimum (or,
// when recommended is true, recommended) requirement after KV tricks.
func effectiveFootprintMB(e ModelRecommendationEntry, base int, tricks []string) int {
	if base <= 0 {
		return base
	}
	kvShare := 1 - AssumedWeightsShareOfMinVRAM - AssumedOverheadShareOfMinVRAM
	if kvShare < 0 {
		kvShare = 0
	}
	kvMult := KVMultiplierForTricks(tricks)
	if RecommendationPlanningSlots > 1 && hasTrick(tricks, TrickSharedPrefixKV) {
		kvMult *= EffectiveKVMBPer1K(1, []string{TrickSharedPrefixKV}, RecommendationPlanningSlots)
	}
	oh := AssumedOverheadShareOfMinVRAM
	if hasTrick(tricks, TrickFlashAttention) {
		oh *= 1 - FlashAttentionOverheadCredit
	}
	f := AssumedWeightsShareOfMinVRAM + oh + kvShare*kvMult
	if f > 1 {
		f = 1
	}
	return int(math.Ceil(float64(base) * f))
}

func gbLabel(mb int) string {
	if mb%1024 == 0 {
		return fmt.Sprintf("%d GB", mb/1024)
	}
	return fmt.Sprintf("%.1f GB", float64(mb)/1024)
}

func trickNames(ids []string) string {
	var names []string
	for _, id := range ids {
		if id == TrickMTPSpeculative {
			continue
		}
		if info, ok := trickInfo(id); ok {
			names = append(names, info.Summary)
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], " + ") + " + " + names[len(names)-1]
}

func trickRecs(ids []string) []EfficiencyTrickRecommendation {
	var out []EfficiencyTrickRecommendation
	for _, id := range ids {
		if info, ok := trickInfo(id); ok {
			out = append(out, EfficiencyTrickRecommendation{TrickID: info.ID, Summary: info.Summary, Effect: info.Effect, Prerequisite: info.Prerequisite})
		}
	}
	return out
}

// evalEntryOnHost evaluates e on h natively first, then checks whether
// applicable runtime efficiency tricks upgrade the fit.
func evalEntryOnHost(e ModelRecommendationEntry, h HostBudget) hostEval {
	native, head := scoreEntryOnHost(e, h)
	ev := hostEval{level: native, head: head, hostID: h.HostID, native: native}
	if native == FitVRAMOptimal || e.MinVRAMMB <= 0 {
		return ev
	}
	tricks := candidateTricks(e, h)
	if len(tricks) == 0 {
		return ev
	}
	kvTricks := AppliedKVTricks(tricks, RecommendationPlanningSlots)
	var kvApplied []string
	for _, t := range kvTricks {
		if t != TrickMTPSpeculative {
			kvApplied = append(kvApplied, t)
		}
	}
	if len(kvApplied) > 0 {
		effMin := effectiveFootprintMB(e, e.MinVRAMMB, kvApplied)
		effRec := effectiveFootprintMB(e, e.RecommendedVRAMMB, kvApplied)
		switch {
		case effRec > 0 && h.AvailableVRAMMB >= effRec && fitRank(FitVRAMOptimal) < fitRank(ev.level):
			ev.level, ev.head, ev.tricks = FitVRAMOptimal, h.AvailableVRAMMB-effRec, kvApplied
		case h.AvailableVRAMMB >= effMin && fitRank(FitVRAMTight) < fitRank(ev.level):
			ev.level, ev.head, ev.tricks = FitVRAMTight, h.AvailableVRAMMB-effMin, kvApplied
		}
		if len(ev.tricks) > 0 {
			ev.changed = true
			hr := 1 / KVMultiplierForTricks(kvApplied)
			ev.reason = fmt.Sprintf("Fits %s VRAM on %s with %s (about %.1fx KV/context headroom; native fit was %s), with %d MB headroom.", gbLabel(h.AvailableVRAMMB), h.HostID, trickNames(kvApplied), hr, native, ev.head)
		}
	}
	// MoE expert CPU offload: only helps when the model still does not fit in
	// VRAM natively or with KV tricks.
	if fitRank(ev.level) > fitRank(FitVRAMTight) && hasTrick(tricks, TrickMoEExpertOffload) {
		vram, ram := EffectiveEntryModelVRAM(e, tricks)
		if ram > 0 && h.AvailableVRAMMB >= vram {
			ramNeed := ram + e.MinRAMMB
			if h.AvailableRAMMB >= ramNeed {
				ev.level = FitVRAMTight
				ev.head = h.AvailableVRAMMB - vram
				ev.tricks = []string{TrickMoEExpertOffload}
				ev.changed = true
				ev.reason = fmt.Sprintf("Fits %s GPU + %s RAM on %s with MoE expert CPU offload (about %d MB active in VRAM, %d MB cold experts in RAM; native fit was %s), with %d MB VRAM headroom.", gbLabel(h.AvailableVRAMMB), gbLabel(h.AvailableRAMMB), h.HostID, vram, ram, native, ev.head)
			}
		}
	}
	return ev
}

// RecommendForCapability returns up to limit hardware-fit recommendations for
// capability, ranked vram_optimal > vram_tight > ram_offload >
// exceeds_hardware, then higher QualityTier, then ModelID. limit <= 0 uses
// DefaultRecommendationLimit. Invalid catalog entries (including bundled=true)
// are skipped. Candidates that do not fit natively (or fit only tight) are
// re-evaluated with applicable runtime efficiency tricks (see efficiency.go).
func RecommendForCapability(capability string, hosts []HostBudget, catalog []ModelRecommendationEntry, limit int) []HardwareFitRecommendation {
	capNorm, err := NormalizeCapability(capability)
	if err != nil {
		return nil
	}
	if limit <= 0 {
		limit = DefaultRecommendationLimit
	}
	var online []HostBudget
	for _, h := range hosts {
		if !h.Offline {
			online = append(online, h)
		}
	}
	out := make([]HardwareFitRecommendation, 0)
	for _, e := range catalog {
		if ValidateRecommendationEntry(e) != nil || !entryHasCapability(e, capNorm) {
			continue
		}
		cp := e
		cp.Capabilities = append([]string(nil), e.Capabilities...)
		cp.Bundled = false
		rec := HardwareFitRecommendation{Model: cp, FitLevel: FitExceedsHardware}
		if len(online) == 0 {
			rec.FitReason = "No online host hardware budget is reported, so fit cannot be confirmed; review requirements before installing."
		} else {
			var best hostEval
			have := false
			for _, h := range online {
				ev := evalEntryOnHost(e, h)
				if betterEval(ev, best, have) {
					best, have = ev, true
				}
			}
			rec.FitLevel, rec.HeadroomMB, rec.TargetHostID = best.level, best.head, best.hostID
			if best.changed {
				rec.FitReason = best.reason
				rec.RecommendedTricks = trickRecs(best.tricks)
				rec.NativeFitLevel = best.native
			} else {
				switch rec.FitLevel {
				case FitVRAMOptimal:
					rec.FitReason = fmt.Sprintf("Fits comfortably in VRAM on %s at the recommended %d MB with %d MB headroom.", rec.TargetHostID, e.RecommendedVRAMMB, rec.HeadroomMB)
				case FitVRAMTight:
					rec.FitReason = fmt.Sprintf("Fits in VRAM on %s at the minimum %d MB (below the recommended %d MB), with %d MB headroom; expect reduced context or batch size.", rec.TargetHostID, e.MinVRAMMB, e.RecommendedVRAMMB, rec.HeadroomMB)
				case FitRAMOffload:
					if e.MinVRAMMB == 0 {
						rec.FitReason = fmt.Sprintf("Runs on CPU using system RAM on %s (needs %d MB RAM), with %d MB headroom.", rec.TargetHostID, e.MinRAMMB, rec.HeadroomMB)
					} else {
						rec.FitReason = fmt.Sprintf("Does not fit in VRAM on %s; can run with CPU/RAM offload (needs about %d MB RAM), with %d MB headroom, at reduced speed.", rec.TargetHostID, e.MinVRAMMB+e.MinRAMMB, rec.HeadroomMB)
					}
				default:
					rec.FitReason = fmt.Sprintf("Needs larger hardware than any reported host (minimum %d MB VRAM or %d MB RAM); not runnable on the current setup.", e.MinVRAMMB, e.MinRAMMB)
				}
				// A tight native fit still benefits from context-extending tricks.
				if rec.FitLevel == FitVRAMTight {
					for _, h := range online {
						if h.HostID != rec.TargetHostID {
							continue
						}
						var kv []string
						for _, t := range AppliedKVTricks(candidateTricks(e, h), RecommendationPlanningSlots) {
							if t != TrickMTPSpeculative {
								kv = append(kv, t)
							}
						}
						if len(kv) > 0 && KVMultiplierForTricks(kv) < 1 {
							rec.RecommendedTricks = trickRecs(kv)
							rec.FitReason += fmt.Sprintf(" Enabling %s gives about %.1fx KV/context headroom.", trickNames(kv), 1/KVMultiplierForTricks(kv))
						}
					}
				}
			}
		}
		rec.Runnable = rec.FitLevel != FitExceedsHardware
		out = append(out, rec)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if fitRank(a.FitLevel) != fitRank(b.FitLevel) {
			return fitRank(a.FitLevel) < fitRank(b.FitLevel)
		}
		if a.Model.QualityTier != b.Model.QualityTier {
			return a.Model.QualityTier > b.Model.QualityTier
		}
		return a.Model.ModelID < b.Model.ModelID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// HostBudgetsFromHardware converts Switchboard host inventory into scoring
// budgets.
func HostBudgetsFromHardware(hosts []HostHardware) []HostBudget {
	out := make([]HostBudget, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, HostBudget{HostID: h.HostID, AvailableVRAMMB: h.AvailableVRAMMB, AvailableRAMMB: h.AvailableRAMMB, Offline: h.Offline,
			SupportedTricks: append([]string(nil), h.SupportedTricks...), EnabledTricks: append([]string(nil), h.EnabledTricks...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostID < out[j].HostID })
	return out
}

// RecommendationStore holds the active recommendation catalog (a verified
// signed network catalog, else the built-in offline baseline) and the trusted
// Ed25519 public keys.
type RecommendationStore struct {
	mu      sync.RWMutex
	dir     string
	trusted map[string]ed25519.PublicKey
	active  *SignedRecommendationCatalog
	loadErr string
}

// RecommendationTrustFile is the on-disk format of recommendation-trust.json.
type RecommendationTrustFile struct {
	Keys map[string]string `json:"keys"` // key_id -> base64 (std or raw) or hex Ed25519 public key
}

func decodePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if len(s) == hex.EncodedLen(ed25519.PublicKeySize) {
		if b, err := hex.DecodeString(s); err == nil {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("not an Ed25519 public key")
}

// OpenRecommendationStore loads trusted keys and any persisted signed catalog
// from dir (<stateDir>/swarmdecomp). dir may be empty (memory only). A
// persisted catalog that fails re-verification is ignored fail-closed and the
// baseline stays active; the reason is reported by LoadWarning.
func OpenRecommendationStore(dir string) (*RecommendationStore, error) {
	s := &RecommendationStore{dir: dir, trusted: map[string]ed25519.PublicKey{}}
	if err := ValidateRecommendationCatalog(baselineRecommendationCatalog); err != nil {
		return nil, err
	}
	if strings.TrimSpace(dir) == "" {
		return s, nil
	}
	if raw, err := os.ReadFile(filepath.Join(dir, RecommendationTrustFileName)); err == nil {
		var tf RecommendationTrustFile
		if jErr := json.Unmarshal(raw, &tf); jErr != nil {
			s.loadErr = "trust file malformed; no trusted catalog keys loaded"
		} else {
			for id, k := range tf.Keys {
				pub, kErr := decodePublicKey(k)
				if kErr != nil || strings.TrimSpace(id) == "" {
					continue
				}
				s.trusted[id] = pub
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if raw, err := os.ReadFile(filepath.Join(dir, RecommendationCatalogFileName)); err == nil {
		c, vErr := VerifyAndLoadCatalog(raw, s.trusted)
		if vErr != nil {
			s.loadErr = "persisted catalog rejected: " + vErr.Error()
		} else {
			s.active = c
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

// SetTrustedKeys replaces the trusted Ed25519 public keys (tests/tooling).
func (s *RecommendationStore) SetTrustedKeys(keys map[string]ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trusted = map[string]ed25519.PublicKey{}
	for k, v := range keys {
		s.trusted[k] = append(ed25519.PublicKey(nil), v...)
	}
}

// TrustedKeyCount reports how many catalog signing keys are trusted.
func (s *RecommendationStore) TrustedKeyCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.trusted)
}

// LoadWarning returns a non-empty reason when persisted state was rejected.
func (s *RecommendationStore) LoadWarning() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

// Accept verifies raw as a signed catalog and, only if valid, makes it active
// and persists it (0600) when the store has a directory. Rollback to an older
// or equal version than the active signed catalog is refused.
func (s *RecommendationStore) Accept(raw []byte) (*SignedRecommendationCatalog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := VerifyAndLoadCatalog(raw, s.trusted)
	if err != nil {
		return nil, err
	}
	if s.active != nil && c.Version <= s.active.Version {
		return nil, fmt.Errorf("%w: version %d is not newer than active version %d", ErrCatalogMalformed, c.Version, s.active.Version)
	}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return nil, err
		}
		out, mErr := json.MarshalIndent(c, "", "  ")
		if mErr != nil {
			return nil, mErr
		}
		tmp, tErr := os.CreateTemp(s.dir, ".recommendations-*.tmp")
		if tErr != nil {
			return nil, tErr
		}
		tmpName := tmp.Name()
		fail := func(e error) (*SignedRecommendationCatalog, error) {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return nil, e
		}
		if chErr := tmp.Chmod(0o600); chErr != nil {
			return fail(chErr)
		}
		if _, wErr := tmp.Write(out); wErr != nil {
			return fail(wErr)
		}
		if cErr := tmp.Close(); cErr != nil {
			_ = os.Remove(tmpName)
			return nil, cErr
		}
		if rErr := os.Rename(tmpName, filepath.Join(s.dir, RecommendationCatalogFileName)); rErr != nil {
			_ = os.Remove(tmpName)
			return nil, rErr
		}
	}
	s.active = c
	return c, nil
}

// ActiveCatalog returns a copy of the active entries and catalog info. An
// active signed catalog that has expired since acceptance falls back to the
// built-in baseline.
func (s *RecommendationStore) ActiveCatalog() ([]ModelRecommendationEntry, RecommendationCatalogInfo) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	useBaseline := s.active == nil
	if !useBaseline && s.active.ExpiresAt != nil && !time.Now().UTC().Before(*s.active.ExpiresAt) {
		useBaseline = true
	}
	if useBaseline {
		b := BaselineRecommendationCatalog()
		return b, RecommendationCatalogInfo{Source: BaselineCatalogSource, EntryCount: len(b)}
	}
	entries := make([]ModelRecommendationEntry, len(s.active.Entries))
	for i, e := range s.active.Entries {
		e.Capabilities = append([]string(nil), e.Capabilities...)
		entries[i] = e
	}
	pub := s.active.PublishedAt
	info := RecommendationCatalogInfo{Source: SignedCatalogSource, Version: s.active.Version, KeyID: s.active.KeyID, PublishedAt: &pub, EntryCount: len(entries)}
	if s.active.ExpiresAt != nil {
		exp := *s.active.ExpiresAt
		info.ExpiresAt = &exp
	}
	return entries, info
}
