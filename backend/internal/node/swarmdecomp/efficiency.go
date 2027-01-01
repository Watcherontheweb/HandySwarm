// Deterministic runtime efficiency tricks for hardware-fit sizing.
//
// Runtime tricks such as Flash Attention, quantized KV caches, BasinKV-style
// adaptive KV compression, MoE expert CPU offload, and shared-prefix KV reuse
// let a host run larger contexts or more parallel slots inside the same VRAM.
// This file models those tricks with conservative, deterministic multipliers so
// The Switchboard never overcommits VRAM. Every multiplier is a proposed
// default and is deliberately less aggressive than the theoretical saving.
package swarmdecomp

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Efficiency trick slugs. The set is extensible: unknown slugs are ignored
// (never credited) so a newer catalog or host declaration fails safe.
const (
	TrickFlashAttention   = "flash_attention"
	TrickKVQuantQ8        = "kv_quant_q8"
	TrickKVQuantQ4        = "kv_quant_q4"
	TrickBasinKV          = "basin_kv"
	TrickMoEExpertOffload = "moe_expert_offload"
	TrickSharedPrefixKV   = "shared_prefix_kv"
	TrickMTPSpeculative   = "mtp_speculative"
)

const (
	// KVQuantQ8Multiplier is the effective KV VRAM multiplier for a Q8_0 KV
	// cache (proposed default 0.55; conservative vs the theoretical ~0.5x).
	KVQuantQ8Multiplier = 0.55
	// KVQuantQ4Multiplier is the effective KV VRAM multiplier for a Q4_0 KV
	// cache (proposed default 0.35; conservative vs the theoretical ~0.25x).
	KVQuantQ4Multiplier = 0.35
	// BasinKVMultiplier is the effective KV VRAM multiplier for BasinKV-style
	// adaptive KV compression (proposed default 0.40).
	BasinKVMultiplier = 0.40
	// MinStackedKVMultiplier is the strict floor on the stacked KV multiplier
	// (proposed default 0.20) so combined tricks never claim unrealistic savings.
	MinStackedKVMultiplier = 0.20
	// SharedPrefixExtraSlotMultiplier is the marginal KV multiplier applied to
	// every parallel slot beyond the first when the shared system/contract
	// prefix KV is reused (proposed default 0.80).
	SharedPrefixExtraSlotMultiplier = 0.80
	// FlashAttentionOverheadCredit is the fraction of the non-KV VRAM overhead
	// credited back by Flash Attention's smaller attention scratch buffers
	// (proposed default 0.25, deliberately small).
	FlashAttentionOverheadCredit = 0.25
	// AssumedOverheadShareOfMinVRAM is the assumed share of a catalog entry's
	// min_vram_mb that is runtime overhead rather than weights (proposed
	// default 0.05); only this share is eligible for the Flash Attention credit.
	AssumedOverheadShareOfMinVRAM = 0.05
	// AssumedWeightsShareOfMinVRAM is the assumed share of a catalog entry's
	// min_vram_mb that is model weights (proposed default 0.75). The remainder
	// after weights and overhead is treated as the KV-bound share, which is the
	// only part KV tricks may shrink. This keeps KV-trick upgrades conservative.
	AssumedWeightsShareOfMinVRAM = 0.75
	// RecommendationPlanningSlots is the assumed slot count when evaluating
	// shared-prefix KV reuse for a recommendation (proposed default 2).
	RecommendationPlanningSlots = 2
)

// EfficiencyTrickInfo describes one known runtime efficiency trick.
type EfficiencyTrickInfo struct {
	ID           string  `json:"id"`
	Summary      string  `json:"summary"`
	Effect       string  `json:"effect"`
	Prerequisite string  `json:"prerequisite,omitempty"`
	KVMultiplier float64 `json:"kv_multiplier,omitempty"`
	VRAMReducing bool    `json:"vram_reducing"`
}

var efficiencyTrickCatalog = []EfficiencyTrickInfo{
	{ID: TrickFlashAttention, Summary: "Flash Attention", Effect: "Reduces attention scratch overhead and is required before a quantized KV cache can be used.", VRAMReducing: true},
	{ID: TrickKVQuantQ8, Summary: "Q8_0 KV cache quantization", Effect: "Shrinks KV cache VRAM to about 0.55x (proposed default, conservative vs theoretical ~0.5x).", Prerequisite: "flash_attention and a runtime with quantized KV cache support", KVMultiplier: KVQuantQ8Multiplier, VRAMReducing: true},
	{ID: TrickKVQuantQ4, Summary: "Q4_0 KV cache quantization", Effect: "Shrinks KV cache VRAM to about 0.35x (proposed default, conservative vs theoretical ~0.25x) with a small quality trade-off.", Prerequisite: "flash_attention and a runtime with quantized KV cache support", KVMultiplier: KVQuantQ4Multiplier, VRAMReducing: true},
	{ID: TrickBasinKV, Summary: "BasinKV adaptive KV-cache compression", Effect: "Shrinks KV cache VRAM to about 0.40x (proposed default); stacks with KV quantization down to a strict 0.20 floor, unlocking larger NCtx or extra parallel slots in the same VRAM.", Prerequisite: "a runtime with BasinKV / adaptive KV compression support", KVMultiplier: BasinKVMultiplier, VRAMReducing: true},
	{ID: TrickMoEExpertOffload, Summary: "MoE expert CPU offload", Effect: "Keeps attention, KV cache, and active layers in VRAM while cold MoE experts live in system RAM.", Prerequisite: "a mixture-of-experts model and enough system RAM for the offloaded experts", VRAMReducing: true},
	{ID: TrickSharedPrefixKV, Summary: "Shared-prefix KV reuse", Effect: "Reuses the shared system/contract prefix KV across parallel slots, cutting marginal KV cost of each slot after the first to about 0.80x (proposed default).", Prerequisite: "a runtime with shared/unified KV across slots and 2+ parallel slots", VRAMReducing: true},
	{ID: TrickMTPSpeculative, Summary: "Multi-token prediction / speculative decoding", Effect: "Throughput-only: speeds up generation when the model and runtime support it; does not reduce VRAM.", Prerequisite: "model and runtime support for MTP or speculative decoding", VRAMReducing: false},
}

// EfficiencyTrickCatalog returns a copy of the known efficiency tricks.
func EfficiencyTrickCatalog() []EfficiencyTrickInfo {
	return append([]EfficiencyTrickInfo(nil), efficiencyTrickCatalog...)
}

func trickInfo(id string) (EfficiencyTrickInfo, bool) {
	for _, t := range efficiencyTrickCatalog {
		if t.ID == id {
			return t, true
		}
	}
	return EfficiencyTrickInfo{}, false
}

// NormalizeTricks lowercases, trims, validates, and deduplicates trick slugs,
// preserving first-seen order. Slugs must match the capability slug syntax.
// Unknown but well-formed slugs are kept (forward compatibility) but are never
// credited by the sizing math.
func NormalizeTricks(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s := strings.ToLower(strings.TrimSpace(r))
		if !capabilitySlugPattern.MatchString(s) {
			return nil, fmt.Errorf("invalid efficiency trick slug %q", r)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out, nil
}

func hasTrick(tricks []string, id string) bool {
	for _, t := range tricks {
		if strings.ToLower(strings.TrimSpace(t)) == id {
			return true
		}
	}
	return false
}

// EffectiveTricks resolves the tricks a host may use. When supported is
// non-empty it acts as an allow-list: only enabled tricks that are also
// supported are returned (and when enabled is empty, supported is used as-is).
// When both are empty the result is empty, which means the conservative
// baseline with no tricks.
func EffectiveTricks(supported, enabled []string) []string {
	sup, _ := NormalizeTricks(supported)
	en, _ := NormalizeTricks(enabled)
	switch {
	case len(sup) == 0:
		return en
	case len(en) == 0:
		return sup
	}
	allow := map[string]struct{}{}
	for _, s := range sup {
		allow[s] = struct{}{}
	}
	out := make([]string, 0, len(en))
	for _, e := range en {
		if _, ok := allow[e]; ok {
			out = append(out, e)
		}
	}
	return out
}

// KVMultiplierForTricks returns the stacked effective KV VRAM multiplier for
// the given tricks (>= MinStackedKVMultiplier, <= 1). Quantized KV caches are
// credited only when flash_attention is also present; when both Q8 and Q4 are
// declared the less aggressive Q8 factor is used.
func KVMultiplierForTricks(tricks []string) float64 {
	m := 1.0
	if hasTrick(tricks, TrickFlashAttention) {
		switch {
		case hasTrick(tricks, TrickKVQuantQ8):
			m *= KVQuantQ8Multiplier
		case hasTrick(tricks, TrickKVQuantQ4):
			m *= KVQuantQ4Multiplier
		}
	}
	if hasTrick(tricks, TrickBasinKV) {
		m *= BasinKVMultiplier
	}
	if m < MinStackedKVMultiplier {
		m = MinStackedKVMultiplier
	}
	if m > 1 {
		m = 1
	}
	return m
}

// EffectiveKVMBPer1K returns the average effective KV-cache MB per 1024 context
// tokens per slot after applying KV-reducing tricks and, when slotCount > 1,
// shared-prefix KV reuse. Invalid base values return 0; slotCount < 1 is
// treated as 1. The result is never larger than baseKVMB and never smaller
// than baseKVMB * MinStackedKVMultiplier * SharedPrefixExtraSlotMultiplier.
func EffectiveKVMBPer1K(baseKVMB float64, tricks []string, slotCount int) float64 {
	if math.IsNaN(baseKVMB) || math.IsInf(baseKVMB, 0) || baseKVMB <= 0 {
		return 0
	}
	if slotCount < 1 {
		slotCount = 1
	}
	per := baseKVMB * KVMultiplierForTricks(tricks)
	if slotCount > 1 && hasTrick(tricks, TrickSharedPrefixKV) {
		units := 1 + float64(slotCount-1)*SharedPrefixExtraSlotMultiplier
		per *= units / float64(slotCount)
	}
	floor := baseKVMB * MinStackedKVMultiplier * SharedPrefixExtraSlotMultiplier
	if per < floor {
		per = floor
	}
	if per > baseKVMB {
		per = baseKVMB
	}
	return per
}

// TotalKVUnits returns the slot-equivalent KV units for slotCount parallel
// slots (shared-prefix reuse discounts slots after the first).
func TotalKVUnits(tricks []string, slotCount int) float64 {
	if slotCount < 1 {
		return 0
	}
	if slotCount > 1 && hasTrick(tricks, TrickSharedPrefixKV) {
		return 1 + float64(slotCount-1)*SharedPrefixExtraSlotMultiplier
	}
	return float64(slotCount)
}

// AppliedKVTricks lists, in catalog order, the declared tricks that actually
// affect KV/VRAM sizing for slotCount slots.
func AppliedKVTricks(tricks []string, slotCount int) []string {
	var out []string
	flash := hasTrick(tricks, TrickFlashAttention)
	if flash {
		out = append(out, TrickFlashAttention)
	}
	if flash && hasTrick(tricks, TrickKVQuantQ8) {
		out = append(out, TrickKVQuantQ8)
	} else if flash && hasTrick(tricks, TrickKVQuantQ4) {
		out = append(out, TrickKVQuantQ4)
	}
	if hasTrick(tricks, TrickBasinKV) {
		out = append(out, TrickBasinKV)
	}
	if slotCount > 1 && hasTrick(tricks, TrickSharedPrefixKV) {
		out = append(out, TrickSharedPrefixKV)
	}
	if hasTrick(tricks, TrickMTPSpeculative) {
		out = append(out, TrickMTPSpeculative)
	}
	return out
}

// MoEProfile is the architecture metadata needed to evaluate MoE expert
// CPU offload.
type MoEProfile struct {
	IsMoE           bool
	MoEActiveVRAMMB int
	MoEOffloadRAMMB int
	FullMinVRAMMB   int
}

// EffectiveModelVRAM returns the VRAM a model needs for its weights/overhead
// and the system RAM needed for offloaded experts. Without moe_expert_offload,
// or for non-MoE models, or when MoE metadata is missing or inconsistent, it
// returns the full minimum VRAM and zero RAM offload (fail-closed baseline).
func EffectiveModelVRAM(p MoEProfile, tricks []string) (vramMB int, ramOffloadMB int) {
	full := p.FullMinVRAMMB
	if full < 0 {
		full = 0
	}
	if !hasTrick(tricks, TrickMoEExpertOffload) || !p.IsMoE || p.MoEActiveVRAMMB <= 0 || p.MoEOffloadRAMMB <= 0 {
		return full, 0
	}
	if full > 0 && p.MoEActiveVRAMMB >= full {
		return full, 0
	}
	return p.MoEActiveVRAMMB, p.MoEOffloadRAMMB
}

// entryMoEProfile builds the MoE profile for a catalog entry.
func entryMoEProfile(e ModelRecommendationEntry) MoEProfile {
	return MoEProfile{IsMoE: e.IsMoE, MoEActiveVRAMMB: e.MoEActiveVRAMMB, MoEOffloadRAMMB: e.MoEOffloadRAMMB, FullMinVRAMMB: e.MinVRAMMB}
}

// EffectiveEntryModelVRAM is EffectiveModelVRAM for a recommendation entry.
func EffectiveEntryModelVRAM(e ModelRecommendationEntry, tricks []string) (int, int) {
	return EffectiveModelVRAM(entryMoEProfile(e), tricks)
}

func sortedUniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
