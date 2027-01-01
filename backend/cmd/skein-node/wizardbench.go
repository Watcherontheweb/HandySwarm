package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/node/results"
	"skeinworks/shim/internal/node/suite"
)

// ---------------------------------------------------------------------------
// Setup Wizard Final Benchmarking Step (/v1/bench/wizard/*)
//
// Framing: "Let's figure out exactly which models to use on your computers."
// Inspects local hardware (CPU/RAM/GPU/VRAM tier), discovers local models,
// runs a bounded head-to-head quick benchmark pass (gracefully handling 0
// installed models or busy slots), surfaces hardware-tier recommendations
// (marking community tips unproven until locally verified by the scout), and
// lets the user defer cleanly ("Do this later") without blocking setup.
// ---------------------------------------------------------------------------

// WizardHardwareSummary describes local hardware capabilities using only
// non-identifying metrics (never hostnames, serial numbers, or LAN IPs).
type WizardHardwareSummary struct {
	OSClass      string `json:"os_class"`
	Arch         string `json:"arch"`
	CPUCores     int    `json:"cpu_cores"`
	RAMGB        int    `json:"ram_gb"`
	GPUClass     string `json:"gpu_class"`
	GPUCount     int    `json:"gpu_count"`
	VRAMGB       int    `json:"vram_gb"`
	HardwareTier string `json:"hardware_tier"`
}

// WizardDiscoveredModel is one locally reachable model candidate for the wizard.
type WizardDiscoveredModel struct {
	ModelID  string `json:"model_id"`
	Endpoint string `json:"endpoint,omitempty"`
	Source   string `json:"source"`
	Ready    bool   `json:"ready"`
}

// WizardModelResult records one model's outcome in the wizard head-to-head pass.
type WizardModelResult struct {
	ModelID      string  `json:"model_id"`
	Endpoint     string  `json:"endpoint,omitempty"`
	PromptsRun   int     `json:"prompts_run"`
	Passed       int     `json:"passed"`
	PassRate     float64 `json:"pass_rate"`
	AvgLatencyMs int64   `json:"avg_latency_ms"`
	Status       string  `json:"status"`
	Message      string  `json:"message,omitempty"`
}

// WizardRecommendation is a hardware-tier model or tuning recommendation.
// Community tips always remain unproven until verified locally by the scout.
type WizardRecommendation struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	ModelClass    string `json:"model_class"`
	TuningNote    string `json:"tuning_note"`
	HardwareTier  string `json:"hardware_tier"`
	Source        string `json:"source"`
	ProvenLocally bool   `json:"proven_locally"`
}

// WizardBenchState persists the setup wizard's final benchmarking step outcome.
type WizardBenchState struct {
	Status       string              `json:"status"` // not_started | running | completed | skipped | no_models | slot_busy | error
	CompletedAt  string              `json:"completed_at,omitempty"`
	SkippedAt    string              `json:"skipped_at,omitempty"`
	LastRunAt    string              `json:"last_run_at,omitempty"`
	LastError    string              `json:"last_error,omitempty"`
	ModelsTested []WizardModelResult `json:"models_tested,omitempty"`
}

type wizardBenchRunRequest struct {
	Models            []WizardDiscoveredModel `json:"models,omitempty"`
	MaxPrompts        int                     `json:"max_prompts,omitempty"`
	MaxTokensPerReply int                     `json:"max_tokens_per_reply,omitempty"`
	CommunityOptIn    *bool                   `json:"community_share_opt_in,omitempty"`
	Override          bool                    `json:"override,omitempty"`
}

func defaultWizardBenchState() WizardBenchState {
	return WizardBenchState{
		Status:       "not_started",
		ModelsTested: []WizardModelResult{},
	}
}

func classifyHardwareTier(vramGB, ramGB, gpuCount int) string {
	switch {
	case vramGB >= 40 || (gpuCount >= 2 && vramGB >= 24):
		return "multi_gpu_48gb_plus"
	case vramGB >= 20:
		return "high_24gb_plus"
	case vramGB >= 12:
		return "mid_16gb"
	case vramGB >= 6:
		return "entry_8gb"
	case ramGB >= 32:
		return "cpu_high_ram"
	case ramGB > 0:
		return "cpu_only"
	default:
		return "unknown"
	}
}

// probeLocalHardware inspects local CPU, RAM, and optional NVIDIA GPU VRAM
// safely without collecting hostnames, serials, or network identifiers.
func probeLocalHardware() WizardHardwareSummary {
	hw := WizardHardwareSummary{
		OSClass:  runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
		RAMGB:    systemMemGB(),
		GPUClass: "cpu_only",
	}
	gpuClass, gpuCount, vramGB := probeNvidiaGPUs()
	if gpuCount > 0 {
		hw.GPUClass = gpuClass
		hw.GPUCount = gpuCount
		hw.VRAMGB = vramGB
	}
	hw.HardwareTier = classifyHardwareTier(hw.VRAMGB, hw.RAMGB, hw.GPUCount)
	return hw
}

func readLinuxMemGB() int {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil && kb > 0 {
					return int((kb + (1 << 20) - 1) / (1 << 20))
				}
			}
			break
		}
	}
	return 0
}

func probeNvidiaGPUs() (gpuClass string, count int, totalVRAMGB int) {
	path, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return "cpu_only", 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits").Output()
	if err != nil {
		return "cpu_only", 0, 0
	}
	var totalMiB int64
	firstClass := ""
	for _, rawLine := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		mib, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || mib <= 0 {
			continue
		}
		if firstClass == "" {
			firstClass = sanitizeGPUClass(name)
		}
		count++
		totalMiB += mib
	}
	if count == 0 {
		return "cpu_only", 0, 0
	}
	return firstClass, count, int((totalMiB + 512) / 1024)
}

func sanitizeGPUClass(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 48 {
		s = s[:48]
	}
	if s == "" {
		return "gpu"
	}
	return s
}

func (b *benchWiring) wizardHardware() WizardHardwareSummary {
	if b.hwProbe != nil {
		return b.hwProbe()
	}
	return probeLocalHardware()
}

func (b *benchWiring) wizardDiscoveredModels() []WizardDiscoveredModel {
	return b.mergeEngineModels(b.baseDiscoveredModels())
}

// mergeEngineModels adds models listed by reachable local inference engines
// (llama.cpp, Magnitude) that are not already discovered under the same id.
func (b *benchWiring) mergeEngineModels(base []WizardDiscoveredModel) []WizardDiscoveredModel {
	if b.engineModels == nil {
		return base
	}
	extra := b.engineModels()
	if len(extra) == 0 {
		return base
	}
	seen := map[string]bool{}
	for _, m := range base {
		seen[m.ModelID] = true
	}
	out := append([]WizardDiscoveredModel(nil), base...)
	for _, m := range extra {
		if !seen[m.ModelID] {
			seen[m.ModelID] = true
			out = append(out, m)
		}
	}
	return out
}

func (b *benchWiring) baseDiscoveredModels() []WizardDiscoveredModel {
	if b.modelDiscovery != nil {
		return b.modelDiscovery()
	}
	seen := map[string]WizardDiscoveredModel{}
	b.mu.Lock()
	for _, row := range b.store.Rows() {
		if row.Key.Model == "" {
			continue
		}
		if _, ok := seen[row.Key.Model]; !ok {
			seen[row.Key.Model] = WizardDiscoveredModel{
				ModelID: row.Key.Model,
				Source:  "bench_history",
				Ready:   false,
			}
		}
	}
	b.mu.Unlock()
	out := make([]WizardDiscoveredModel, 0, len(seen))
	for _, m := range seen {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModelID < out[j].ModelID })
	return out
}

func (b *benchWiring) wizardRecommendations(tier string) []WizardRecommendation {
	out := []WizardRecommendation{}

	// 1. Include any community optimization options loaded from the opt-in feed
	//    (marked unproven until verified locally by the scout).
	b.mu.Lock()
	for _, opt := range b.optFile.Items {
		if strings.TrimSpace(opt.Widens) != "" {
			continue
		}
		out = append(out, WizardRecommendation{
			ID:            "opt-" + opt.ID,
			Title:         opt.Label,
			ModelClass:    opt.Kind,
			TuningNote:    opt.Kind,
			HardwareTier:  tier,
			Source:        "community_unverified",
			ProvenLocally: false,
		})
	}
	// 2. Include locally scout-tested tips (explicitly marked with proven_locally).
	tipIDs := make([]string, 0, len(b.scoutTips))
	for id := range b.scoutTips {
		tipIDs = append(tipIDs, id)
	}
	sort.Strings(tipIDs)
	for _, id := range tipIDs {
		tip := b.scoutTips[id]
		src := "community_unverified"
		proven := tip.Status == "accepted" || tip.Status == "verified"
		if proven {
			src = "community_verified"
		}
		out = append(out, WizardRecommendation{
			ID:            "scout-" + tip.ID,
			Title:         tip.Text,
			ModelClass:    "local_scout",
			TuningNote:    "Scout status: " + tip.Status,
			HardwareTier:  tier,
			Source:        src,
			ProvenLocally: proven,
		})
	}
	b.mu.Unlock()

	// 3. Hardware-tier baseline guidance when no community feed is loaded yet.
	switch tier {
	case "multi_gpu_48gb_plus":
		out = append(out, WizardRecommendation{
			ID:            "tier-multi-gpu-coder",
			Title:         "24B-32B Q4/Q5 coding & reasoning models across dual GPUs",
			ModelClass:    "large_local_coder",
			TuningNote:    "Enable flash attention, KV cache quantization, and balanced tensor split.",
			HardwareTier:  tier,
			Source:        "tier_baseline",
			ProvenLocally: false,
		})
	case "high_24gb_plus":
		out = append(out, WizardRecommendation{
			ID:            "tier-24gb-general",
			Title:         "14B-27B Q4_K_M models with full GPU offload",
			ModelClass:    "mid_large_local",
			TuningNote:    "Keep full layers on GPU and benchmark 32k-64k context windows head-to-head.",
			HardwareTier:  tier,
			Source:        "tier_baseline",
			ProvenLocally: false,
		})
	case "mid_16gb":
		out = append(out, WizardRecommendation{
			ID:            "tier-16gb-balanced",
			Title:         "8B-14B Q4_K_M models for fast local tool-use and chat",
			ModelClass:    "mid_local",
			TuningNote:    "Use Q4_K_M with KV cache quantization to keep room for longer context.",
			HardwareTier:  tier,
			Source:        "tier_baseline",
			ProvenLocally: false,
		})
	case "entry_8gb":
		out = append(out, WizardRecommendation{
			ID:            "tier-8gb-compact",
			Title:         "4B-8B Q4_K_M compact local models",
			ModelClass:    "compact_local",
			TuningNote:    "Keep context moderate (8k-16k) to avoid spilling layers onto system RAM.",
			HardwareTier:  tier,
			Source:        "tier_baseline",
			ProvenLocally: false,
		})
	case "unknown":
		// Hardware memory could not be detected; do not guess recommendations from a 0 value.
	default:
		out = append(out, WizardRecommendation{
			ID:            "tier-cpu-fast",
			Title:         "3B-7B Q4_K_M CPU-friendly models",
			ModelClass:    "cpu_local",
			TuningNote:    "Match thread count to physical CPU cores and benchmark prompt prefill speed.",
			HardwareTier:  tier,
			Source:        "tier_baseline",
			ProvenLocally: false,
		})
	}
	return out
}

func (b *benchWiring) wizardStatusPayload() map[string]any {
	hw := b.wizardHardware()
	discovered := b.wizardDiscoveredModels()
	recs := b.wizardRecommendations(hw.HardwareTier)

	b.mu.Lock()
	wiz := b.wizard
	if wiz.Status == "" {
		wiz = defaultWizardBenchState()
	}
	if wiz.ModelsTested == nil {
		wiz.ModelsTested = []WizardModelResult{}
	}
	optIn := b.policy.CommunityShareOpt
	running := b.running
	b.mu.Unlock()

	return map[string]any{
		"framing":                "Let's figure out exactly which models to use on your computers.",
		"wizard":                 wiz,
		"hardware":               hw,
		"discovered_models":      discovered,
		"recommendations":        recs,
		"community_share_opt_in": optIn,
		"run_in_progress":        running,
		"privacy_guarantee":      "Community sharing is strictly opt-in under zero-IP-logging collector rules. Raw prompts and skill text are never transmitted, and community recommendations remain unproven until verified locally by the scout.",
	}
}

func (b *benchWiring) handleWizardStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if !b.readRoute(w, r) {
		return
	}
	writeBenchJSON(w, http.StatusOK, b.wizardStatusPayload())
}

func (b *benchWiring) handleWizardSkip(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	now := b.now().UTC().Format(time.RFC3339)
	b.mu.Lock()
	b.wizard.Status = "skipped"
	b.wizard.SkippedAt = now
	b.wizard.LastError = ""
	_ = b.saveJSON("wizard.json", b.wizard)
	b.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, b.wizardStatusPayload())
}

func (b *benchWiring) handleWizardComplete(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	now := b.now().UTC().Format(time.RFC3339)
	b.mu.Lock()
	b.wizard.Status = "completed"
	b.wizard.CompletedAt = now
	b.wizard.LastError = ""
	_ = b.saveJSON("wizard.json", b.wizard)
	b.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, b.wizardStatusPayload())
}

func (b *benchWiring) handleWizardRun(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req wizardBenchRunRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}

	// Update opt-in community share setting if explicitly toggled in the wizard.
	if req.CommunityOptIn != nil {
		b.mu.Lock()
		b.policy.CommunityShareOpt = *req.CommunityOptIn
		_ = b.saveJSON("policy.json", b.policy)
		b.mu.Unlock()
	}

	candidates := req.Models
	if len(candidates) == 0 {
		for _, m := range b.wizardDiscoveredModels() {
			if m.Endpoint != "" {
				candidates = append(candidates, m)
			}
		}
	}

	nowStr := b.now().UTC().Format(time.RFC3339)

	// Gracefully handle 0 installed/reachable local models without erroring out.
	if len(candidates) == 0 {
		b.mu.Lock()
		b.wizard.Status = "no_models"
		b.wizard.LastRunAt = nowStr
		b.wizard.LastError = ""
		b.wizard.ModelsTested = []WizardModelResult{}
		_ = b.saveJSON("wizard.json", b.wizard)
		b.mu.Unlock()
		writeBenchJSON(w, http.StatusOK, b.wizardStatusPayload())
		return
	}

	// Validate every candidate endpoint is strictly loopback before locking/running.
	normalized := make([]WizardDiscoveredModel, 0, len(candidates))
	for _, c := range candidates {
		if strings.TrimSpace(c.ModelID) == "" {
			writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
			return
		}
		u, err := benchLoopbackURL(c.Endpoint)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		ep := strings.TrimRight(u.String(), "/")
		if !strings.HasSuffix(ep, "/chat/completions") {
			if strings.HasSuffix(ep, "/v1") {
				ep += "/chat/completions"
			} else {
				ep += "/v1/chat/completions"
			}
		}
		c.Endpoint = ep
		normalized = append(normalized, c)
	}

	b.mu.Lock()
	if b.running {
		b.wizard.Status = "slot_busy"
		b.wizard.LastError = "another benchmark run is already in progress"
		_ = b.saveJSON("wizard.json", b.wizard)
		b.mu.Unlock()
		writeBenchJSON(w, http.StatusConflict, b.wizardStatusPayload())
		return
	}
	policy := b.policy
	b.running = true
	b.wizard.Status = "running"
	b.wizard.LastRunAt = nowStr
	b.wizard.LastError = ""
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()

	maxPrompts := req.MaxPrompts
	if maxPrompts <= 0 || maxPrompts > 4 {
		maxPrompts = 4
	}
	if policy.MaxPromptsPerRun > 0 && maxPrompts > policy.MaxPromptsPerRun {
		maxPrompts = policy.MaxPromptsPerRun
	}
	items := builtinBenchItems
	if len(items) > maxPrompts {
		items = items[:maxPrompts]
	}
	perReply := req.MaxTokensPerReply
	if perReply <= 0 || perReply > 256 {
		perReply = 128
	}

	budget := time.Duration(policy.MaxDurationSec) * time.Second
	if budget <= 0 || budget > 90*time.Second {
		budget = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()

	tested := make([]WizardModelResult, 0, len(normalized))
	for _, cand := range normalized {
		var passed, runCount int
		var totalMs int64
		status := "completed"
		msg := ""
		for _, it := range items {
			if ctx.Err() != nil {
				status = "partial"
				msg = "time budget reached"
				break
			}
			t0 := time.Now()
			reply, _, err := b.askModel(ctx, cand.Endpoint, cand.ModelID, it.Prompt, perReply)
			elapsed := time.Since(t0).Milliseconds()
			if err != nil {
				status = "error"
				msg = "model endpoint unavailable or busy"
				break
			}
			runCount++
			totalMs += elapsed
			okAns := strings.Contains(strings.ToLower(reply), strings.ToLower(it.Expected))
			if okAns {
				passed++
			}
			score := 0.0
			if okAns {
				score = 1.0
			}
			b.mu.Lock()
			_ = b.store.Put(results.Row{
				Key: results.Key{
					Model:               cand.ModelID,
					Settings:            "wizard-quick",
					Category:            it.Category,
					Subtype:             it.Subtype,
					SuiteVersion:        benchLocalSuiteVersion,
					CategoryListVersion: benchLocalListVersion,
				},
				SuiteCorrectness: results.Score{Value: score, Samples: 1},
			})
			b.mu.Unlock()
		}
		var passRate float64
		var avgMs int64
		if runCount > 0 {
			passRate = float64(passed) / float64(runCount)
			avgMs = totalMs / int64(runCount)
		}
		tested = append(tested, WizardModelResult{
			ModelID:      cand.ModelID,
			Endpoint:     cand.Endpoint,
			PromptsRun:   runCount,
			Passed:       passed,
			PassRate:     passRate,
			AvgLatencyMs: avgMs,
			Status:       status,
			Message:      msg,
		})
	}

	// Sort head-to-head results: highest pass rate first, then lowest latency.
	sort.Slice(tested, func(i, j int) bool {
		if tested[i].PassRate != tested[j].PassRate {
			return tested[i].PassRate > tested[j].PassRate
		}
		return tested[i].AvgLatencyMs < tested[j].AvgLatencyMs
	})

	finalStatus := "completed"
	allFailed := len(tested) > 0
	for _, r := range tested {
		if r.PromptsRun > 0 {
			allFailed = false
			break
		}
	}
	if allFailed {
		finalStatus = "slot_busy"
	}

	b.mu.Lock()
	b.wizard.Status = finalStatus
	b.wizard.ModelsTested = tested
	if finalStatus == "completed" {
		b.wizard.CompletedAt = b.now().UTC().Format(time.RFC3339)
	}
	_ = b.saveResults()
	_ = b.saveJSON("wizard.json", b.wizard)
	b.mu.Unlock()

	// Ensure suite package stays referenced for future schedule checks.
	_ = suite.StateIdle

	writeBenchJSON(w, http.StatusOK, b.wizardStatusPayload())
}
