// Package swarmdecomp implements swarm-capacity-aware sizing, task-general
// decomposition under fail-closed guardrails, and a logged, reversible
// self-refining split-coordinate-recombine pipeline.
package swarmdecomp

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// MinNCtx is the minimum valid context window in tokens (proposed default).
	MinNCtx = 2048
	// DefaultMaxNCtx lifts the legacy 262144 cap so 1M, 2M, 4M+ context models
	// are first-class while preserving a sane sanity bound (proposed default: 16M).
	DefaultMaxNCtx = 16_777_216
	// DefaultWholeJobUtilization is the proposed default fraction of usable
	// worker context a single job may occupy before splitting is triggered.
	DefaultWholeJobUtilization = 0.85
)

// WorkerRole identifies the primary operational role of a worker.
type WorkerRole string

const (
	RoleCoder   WorkerRole = "coder"
	RoleChecker WorkerRole = "checker"
	RolePlanner WorkerRole = "planner"
	RoleGeneral WorkerRole = "general"
)

// RoutingTier classifies a job's context need relative to the configured swarm
// rather than against a hardcoded token threshold.
type RoutingTier string

const (
	TierSmall    RoutingTier = "small"
	TierMedium   RoutingTier = "medium"
	TierLarge    RoutingTier = "large"
	TierOverflow RoutingTier = "overflow"
)

var workerIDPattern = regexp.MustCompile("^[a-z0-9._-]{1,32}$")

// PoolConfig configures pool-wide validation bounds.
type PoolConfig struct {
	MinNCtx int // proposed default: MinNCtx (2048)
	MaxNCtx int // proposed default: DefaultMaxNCtx (16_777_216)
}

func (c PoolConfig) normalized() PoolConfig {
	if c.MinNCtx <= 0 {
		c.MinNCtx = MinNCtx
	}
	if c.MaxNCtx <= 0 {
		c.MaxNCtx = DefaultMaxNCtx
	}
	return c
}

var capabilitySlugPattern = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,47}$")

// Worker describes one configured model worker in the user's swarm.
type Worker struct {
	ID                 string     `json:"id"`
	Model              string     `json:"model,omitempty"`
	ModelFamily        string     `json:"model_family,omitempty"`
	Role               WorkerRole `json:"role"`
	Capabilities       []string   `json:"capabilities,omitempty"`
	HostID             string     `json:"host_id,omitempty"`
	HardwareOffline    bool       `json:"hardware_offline,omitempty"`
	MaxConcurrency     int        `json:"max_concurrency,omitempty"`
	EstimatedWarmupSec int        `json:"estimated_warmup_sec,omitempty"`
	VRAMMB             int        `json:"vram_mb,omitempty"`
	RAMMB              int        `json:"ram_mb,omitempty"`
	KVMBPer1KTokens    float64    `json:"kv_mb_per_1k_tokens,omitempty"`

	// Optional architecture metadata for MoE expert CPU offload sizing.
	IsMoE             bool    `json:"is_moe,omitempty"`
	MoEActiveVRAMMB   int     `json:"moe_active_vram_mb,omitempty"`
	MoEOffloadRAMMB   int     `json:"moe_offload_ram_mb,omitempty"`
	NCtx              int     `json:"n_ctx"`
	OutputReservation int     `json:"output_reservation"`
	CapabilityScore   float64 `json:"capability_score"`
	Endpoint          string  `json:"endpoint,omitempty"`
	Awake             bool    `json:"awake"`
	// IsCloud marks a model hosted outside the owner's own machines.
	// Cloud models are left out of a job unless that job opts in.
	IsCloud bool `json:"is_cloud,omitempty"`
}

// NormalizeCapability validates and normalizes a specialty/capability slug.
func NormalizeCapability(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !capabilitySlugPattern.MatchString(s) {
		return "", fmt.Errorf("invalid capability slug %q", raw)
	}
	return s, nil
}

// NormalizeCapabilities validates, normalizes, and deduplicates capability slugs
// while preserving first-seen order.
func NormalizeCapabilities(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		norm, err := NormalizeCapability(r)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

// WorkerEffectiveCapabilities returns a worker's normalized specialty tags.
// When Capabilities is empty, a baseline tag is inferred from Role so legacy
// callers remain compatible without silently granting unrelated specialties.
func WorkerEffectiveCapabilities(w Worker) []string {
	if len(w.Capabilities) > 0 {
		norm, err := NormalizeCapabilities(w.Capabilities)
		if err == nil && len(norm) > 0 {
			return norm
		}
	}
	switch w.Role {
	case RoleCoder:
		return []string{"code"}
	case RoleChecker:
		return []string{"checker"}
	case RolePlanner:
		return []string{"planner"}
	default:
		return []string{"general"}
	}
}

// WorkerSatisfiesCapabilities reports whether w explicitly satisfies every
// capability in required. Specialized capabilities are NEVER satisfied by a
// generic "general" worker unless that worker explicitly declares the specialty.
func WorkerSatisfiesCapabilities(w Worker, required []string) bool {
	if len(required) == 0 {
		return true
	}
	eff := WorkerEffectiveCapabilities(w)
	have := make(map[string]struct{}, len(eff))
	for _, c := range eff {
		have[c] = struct{}{}
	}
	for _, req := range required {
		norm, err := NormalizeCapability(req)
		if err != nil {
			return false
		}
		if _, ok := have[norm]; !ok {
			return false
		}
	}
	return true
}

// BudgetOverhead specifies token reservations that share a worker's context
// window alongside the unit payload and output reservation.
type BudgetOverhead struct {
	SystemTokens   int
	ContractTokens int
}

// SwarmTiers summarizes the swarm-relative context cutoffs computed from the
// awake eligible workers in a pool.
type SwarmTiers struct {
	AwakeCount   int
	MinUsable    int
	MedianUsable int
	MaxUsable    int
	SmallCutoff  int // <= SmallCutoff => TierSmall
	MediumCutoff int // <= MediumCutoff => TierMedium
	LargeCutoff  int // <= LargeCutoff => TierLarge; > LargeCutoff => TierOverflow
}

// RouteDecision is the result of selecting a worker for a context need.
type RouteDecision struct {
	WorkerID      string
	Tier          RoutingTier
	UsablePayload int
	FitsWhole     bool
	Tiers         SwarmTiers
}

// ValidateWorkers validates a worker pool fail-closed.
func ValidateWorkers(ws []Worker, cfg PoolConfig) error {
	cfg = cfg.normalized()
	if cfg.MaxNCtx < cfg.MinNCtx {
		return fmt.Errorf("invalid pool config: max_n_ctx (%d) < min_n_ctx (%d)", cfg.MaxNCtx, cfg.MinNCtx)
	}
	if len(ws) == 0 {
		return errors.New("worker pool is empty")
	}
	seen := make(map[string]struct{}, len(ws))
	for i, w := range ws {
		if !workerIDPattern.MatchString(w.ID) {
			return fmt.Errorf("worker[%d]: invalid id %q", i, w.ID)
		}
		if _, dup := seen[w.ID]; dup {
			return fmt.Errorf("worker[%d]: duplicate id %q", i, w.ID)
		}
		seen[w.ID] = struct{}{}
		switch w.Role {
		case RoleCoder, RoleChecker, RolePlanner, RoleGeneral:
		default:
			return fmt.Errorf("worker %q: unknown role %q", w.ID, w.Role)
		}
		if w.NCtx < cfg.MinNCtx || w.NCtx > cfg.MaxNCtx {
			return fmt.Errorf("worker %q: n_ctx %d out of range [%d, %d]", w.ID, w.NCtx, cfg.MinNCtx, cfg.MaxNCtx)
		}
		if w.OutputReservation <= 0 || w.OutputReservation >= w.NCtx {
			return fmt.Errorf("worker %q: output_reservation %d must be in (0, %d)", w.ID, w.OutputReservation, w.NCtx)
		}
		if math.IsNaN(w.CapabilityScore) || math.IsInf(w.CapabilityScore, 0) || w.CapabilityScore < 0 {
			return fmt.Errorf("worker %q: invalid capability_score %v", w.ID, w.CapabilityScore)
		}
		if w.Endpoint != "" {
			if err := validateEndpoint(w.Endpoint); err != nil {
				return fmt.Errorf("worker %q: %w", w.ID, err)
			}
		}
		if len(w.Capabilities) > 0 {
			if _, err := NormalizeCapabilities(w.Capabilities); err != nil {
				return fmt.Errorf("worker %q: %w", w.ID, err)
			}
		}
		if w.MaxConcurrency < 0 {
			return fmt.Errorf("worker %q: negative max_concurrency %d", w.ID, w.MaxConcurrency)
		}
		if w.EstimatedWarmupSec < 0 {
			return fmt.Errorf("worker %q: negative estimated_warmup_sec %d", w.ID, w.EstimatedWarmupSec)
		}
		if w.VRAMMB < 0 || w.RAMMB < 0 {
			return fmt.Errorf("worker %q: negative memory footprint", w.ID)
		}
		if math.IsNaN(w.KVMBPer1KTokens) || math.IsInf(w.KVMBPer1KTokens, 0) || w.KVMBPer1KTokens < 0 {
			return fmt.Errorf("worker %q: invalid kv_mb_per_1k_tokens %v", w.ID, w.KVMBPer1KTokens)
		}
	}
	return nil
}

func validateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad_endpoint: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("bad_endpoint: unsupported scheme %q", u.Scheme)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || portStr == "" {
		return fmt.Errorf("bad_host: endpoint %q must include IP literal and port", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("bad_host: invalid port %q", portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("bad_host: host %q must be an IP literal", host)
	}
	if addr.IsUnspecified() {
		return fmt.Errorf("bad_host: unspecified IP address rejected")
	}
	return nil
}

// RawUsablePayload returns the hard maximum payload tokens a worker can accept
// without violating prompt + system + contract + output_reservation <= NCtx.
func RawUsablePayload(w Worker, oh BudgetOverhead) int {
	sys := oh.SystemTokens
	if sys < 0 {
		sys = 0
	}
	contract := oh.ContractTokens
	if contract < 0 {
		contract = 0
	}
	usable := w.NCtx - w.OutputReservation - sys - contract
	if usable < 0 {
		return 0
	}
	return usable
}

// TargetPayloadBudget applies a utilization ratio (clamped to safe bounds) to
// the worker's hard usable payload budget. The returned value never exceeds
// RawUsablePayload(w, oh).
func TargetPayloadBudget(w Worker, oh BudgetOverhead, utilization float64) int {
	raw := RawUsablePayload(w, oh)
	if raw == 0 {
		return 0
	}
	if utilization <= 0 || math.IsNaN(utilization) {
		utilization = DefaultWholeJobUtilization
	}
	if utilization > 1.0 {
		utilization = 1.0
	}
	scaled := int(math.Floor(float64(w.NCtx)*utilization)) - w.OutputReservation - maxInt(oh.SystemTokens, 0) - maxInt(oh.ContractTokens, 0)
	if scaled < 0 {
		scaled = 0
	}
	if scaled > raw {
		return raw
	}
	return scaled
}

// CheckUnitFit strictly enforces the standing context-window invariant:
// system + contract + payload + output_reservation <= worker.NCtx.
func CheckUnitFit(w Worker, systemTokens, contractTokens, payloadTokens int) error {
	if systemTokens < 0 || contractTokens < 0 || payloadTokens < 0 {
		return errors.New("negative token counts are invalid")
	}
	total := systemTokens + contractTokens + payloadTokens + w.OutputReservation
	if total > w.NCtx {
		return fmt.Errorf("context_overflow: worker %q needs %d tokens (sys=%d contract=%d payload=%d out=%d) > n_ctx=%d",
			w.ID, total, systemTokens, contractTokens, payloadTokens, w.OutputReservation, w.NCtx)
	}
	return nil
}

// ComputeSwarmTiers computes swarm-relative routing tiers from the awake
// workers that match roleFilter (empty roleFilter includes all awake workers).
func ComputeSwarmTiers(ws []Worker, roleFilter WorkerRole, oh BudgetOverhead, utilization float64) (SwarmTiers, error) {
	usable := make([]int, 0, len(ws))
	for _, w := range ws {
		if !w.Awake {
			continue
		}
		if roleFilter != "" && w.Role != roleFilter && w.Role != RoleGeneral {
			continue
		}
		u := TargetPayloadBudget(w, oh, utilization)
		if u > 0 {
			usable = append(usable, u)
		}
	}
	if len(usable) == 0 {
		return SwarmTiers{}, errors.New("no_worker: no awake eligible worker with positive usable context")
	}
	sort.Ints(usable)
	minU := usable[0]
	maxU := usable[len(usable)-1]
	mid := len(usable) / 2
	medU := usable[mid]
	if len(usable)%2 == 0 {
		medU = (usable[mid-1] + usable[mid]) / 2
	}
	smallCut := int(math.Floor(float64(minU) * 0.50))
	if smallCut < 1 {
		smallCut = 1
	}
	return SwarmTiers{
		AwakeCount:   len(usable),
		MinUsable:    minU,
		MedianUsable: medU,
		MaxUsable:    maxU,
		SmallCutoff:  smallCut,
		MediumCutoff: medU,
		LargeCutoff:  maxU,
	}, nil
}

// ClassifyTier classifies a payload token need against swarm-relative tiers.
func ClassifyTier(needTokens int, tiers SwarmTiers) RoutingTier {
	switch {
	case needTokens <= tiers.SmallCutoff:
		return TierSmall
	case needTokens <= tiers.MediumCutoff:
		return TierMedium
	case needTokens <= tiers.LargeCutoff:
		return TierLarge
	default:
		return TierOverflow
	}
}

// PickWorker chooses the best awake eligible worker for a payload token need
// using swarm-relative tiers (keeping large-context workers free when smaller
// workers fit, and passing whole jobs straight through when they fit).
func PickWorker(ws []Worker, roleFilter WorkerRole, payloadNeed int, oh BudgetOverhead, utilization float64) (RouteDecision, error) {
	if payloadNeed < 0 {
		return RouteDecision{}, errors.New("payloadNeed must be non-negative")
	}
	tiers, err := ComputeSwarmTiers(ws, roleFilter, oh, utilization)
	if err != nil {
		return RouteDecision{}, err
	}
	tier := ClassifyTier(payloadNeed, tiers)
	if tier == TierOverflow {
		return RouteDecision{
			Tier:      TierOverflow,
			FitsWhole: false,
			Tiers:     tiers,
		}, fmt.Errorf("no_worker: payload %d exceeds swarm max usable budget %d (decomposition required)", payloadNeed, tiers.MaxUsable)
	}

	type candidate struct {
		w      Worker
		usable int
	}
	cands := make([]candidate, 0, len(ws))
	for _, w := range ws {
		if !w.Awake {
			continue
		}
		if roleFilter != "" && w.Role != roleFilter && w.Role != RoleGeneral {
			continue
		}
		u := TargetPayloadBudget(w, oh, utilization)
		if u >= payloadNeed {
			cands = append(cands, candidate{w: w, usable: u})
		}
	}
	if len(cands) == 0 {
		return RouteDecision{Tier: TierOverflow, FitsWhole: false, Tiers: tiers}, errors.New("no_worker")
	}
	// Prefer smallest usable worker that fits (preserves big-context capacity),
	// tie-breaking by higher capability score, then deterministic ID order.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].usable != cands[j].usable {
			return cands[i].usable < cands[j].usable
		}
		if cands[i].w.CapabilityScore != cands[j].w.CapabilityScore {
			return cands[i].w.CapabilityScore > cands[j].w.CapabilityScore
		}
		return cands[i].w.ID < cands[j].w.ID
	})
	chosen := cands[0]
	return RouteDecision{
		WorkerID:      chosen.w.ID,
		Tier:          tier,
		UsablePayload: chosen.usable,
		FitsWhole:     true,
		Tiers:         tiers,
	}, nil
}

// PickStrongestPlanner selects the strongest awake worker in the pool to plan
// project/job decomposition at job start.
func PickStrongestPlanner(ws []Worker) (Worker, error) {
	awake := make([]Worker, 0, len(ws))
	for _, w := range ws {
		if w.Awake {
			awake = append(awake, w)
		}
	}
	if len(awake) == 0 {
		return Worker{}, errors.New("no_planner: no awake worker available")
	}
	sort.Slice(awake, func(i, j int) bool {
		if awake[i].CapabilityScore != awake[j].CapabilityScore {
			return awake[i].CapabilityScore > awake[j].CapabilityScore
		}
		if awake[i].NCtx != awake[j].NCtx {
			return awake[i].NCtx > awake[j].NCtx
		}
		return awake[i].ID < awake[j].ID
	})
	return awake[0], nil
}

// SwarmProfileKey returns a stable coarse profile identifier for a worker pool
// so self-refining tuning adapts per swarm capacity tier (e.g., "small-32k",
// "mid-128k", "large-1m", "xl-2m+").
func SwarmProfileKey(ws []Worker) string {
	maxCtx := 0
	awake := 0
	for _, w := range ws {
		if w.Awake {
			awake++
			if w.NCtx > maxCtx {
				maxCtx = w.NCtx
			}
		}
	}
	if awake == 0 {
		return "empty"
	}
	var band string
	switch {
	case maxCtx >= 2_000_000:
		band = "xl-2m+"
	case maxCtx >= 900_000:
		band = "large-1m"
	case maxCtx >= 120_000:
		band = "mid-128k"
	default:
		band = "small-32k"
	}
	return fmt.Sprintf("%s-w%d", band, awake)
}

// EstimateTokens estimates token count for text using character-class
// heuristics so non-ASCII/CJK text and minified JSON/Base64 do not undercount
// and blow out worker context windows (zero-LLM, deterministic).
// EffectiveBytesPerToken returns the conservative bytes-per-token ratio for
// text using character-class heuristics (handling CJK/non-ASCII and minified
// JSON/CSV/Base64). Both EstimateTokens and fallback splitters share this so
// split chunks always satisfy fail-closed CheckUnitFit.
func EffectiveBytesPerToken(text string, tc TaskClass) float64 {
	n := len(text)
	if n == 0 {
		return BytesPerToken(tc)
	}
	var nonASCII, whitespace, punctuation int
	for i := 0; i < n; i++ {
		c := text[i]
		if c > 127 {
			nonASCII++
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			whitespace++
		case '{', '}', '[', ']', ':', ',', ';', '"', '\'':
			punctuation++
		}
	}
	switch {
	case float64(nonASCII)/float64(n) > 0.15:
		return 1.1
	case n >= 64 && (whitespace == 0 || float64(punctuation)/float64(whitespace) > 4.0):
		return 2.0
	default:
		return BytesPerToken(tc)
	}
}

// EstimateTokens estimates token count for text using EffectiveBytesPerToken.
func EstimateTokens(text string, tc TaskClass) int {
	n := len(text)
	if n == 0 {
		return 0
	}
	bpt := EffectiveBytesPerToken(text, tc)
	est := int(math.Ceil(float64(n) / bpt))
	if est < 1 {
		return 1
	}
	return est
}

// BytesPerToken returns a conservative bytes-per-token estimate per task class
// (proposed defaults).
func BytesPerToken(tc TaskClass) float64 {
	switch tc {
	case TaskTable:
		return 2.5
	case TaskCode:
		return 3.5
	case TaskProse, TaskResearch:
		return 4.0
	default:
		return 3.5
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func stringsTrimNonEmpty(s string) bool {
	return strings.TrimSpace(s) != ""
}

// PickWorkerWithCapabilities chooses the best awake worker whose hardware is
// available and that satisfies both roleFilter and every required capability.
func PickWorkerWithCapabilities(
	ws []Worker,
	roleFilter WorkerRole,
	requiredCaps []string,
	payloadNeed int,
	oh BudgetOverhead,
	utilization float64,
) (RouteDecision, error) {
	if len(requiredCaps) == 0 {
		return PickWorker(ws, roleFilter, payloadNeed, oh, utilization)
	}
	normCaps, err := NormalizeCapabilities(requiredCaps)
	if err != nil {
		return RouteDecision{}, err
	}
	filtered := make([]Worker, 0, len(ws))
	for _, w := range ws {
		if w.HardwareOffline {
			continue
		}
		if WorkerSatisfiesCapabilities(w, normCaps) {
			filtered = append(filtered, w)
		}
	}
	if len(filtered) == 0 {
		return RouteDecision{Tier: TierOverflow, FitsWhole: false}, fmt.Errorf("no_capable_worker: none satisfies %v", normCaps)
	}
	return PickWorker(filtered, roleFilter, payloadNeed, oh, utilization)
}
