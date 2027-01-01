package swarmdecomp

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// DefaultPrefilterBypassMargin is the proposed default fraction of a worker's
// target payload budget below which a job bypasses the chunker and planner
// completely (zero-LLM fast path).
const DefaultPrefilterBypassMargin = 0.80

// PrefilterConfig configures the fast, zero-LLM front-door prefilter so small
// and normal jobs never invoke the chunker or planner.
type PrefilterConfig struct {
	// BypassMargin scales the worker's TargetPayloadBudget (proposed default 0.80).
	// Jobs at or below BypassMargin * TargetPayloadBudget bypass chunking.
	BypassMargin float64
	// MaxBypassFiles optionally routes jobs with more than N files to the
	// planner/chunker even when total tokens fit (0 = no file-count cap).
	MaxBypassFiles int
}

func (c PrefilterConfig) normalized() PrefilterConfig {
	if c.BypassMargin <= 0 || math.IsNaN(c.BypassMargin) || c.BypassMargin > 1.0 {
		c.BypassMargin = DefaultPrefilterBypassMargin
	}
	if c.MaxBypassFiles < 0 {
		c.MaxBypassFiles = 0
	}
	return c
}

// PrefilterDecision records whether a job took the zero-LLM fast path or was
// escalated to the chunker/planner.
type PrefilterDecision struct {
	BypassChunker        bool        `json:"bypass_chunker"`
	MultiPhase           bool        `json:"multi_phase,omitempty"`
	DetectedCapabilities []string    `json:"detected_capabilities,omitempty"`
	Reason               string      `json:"reason"`
	WorkerID             string      `json:"worker_id,omitempty"`
	Tier                 RoutingTier `json:"tier,omitempty"`
	EstimatedTokens      int         `json:"estimated_tokens"`
	UsableBudget         int         `json:"usable_budget"`
}

type objectiveSpecialtyRule struct {
	capability string
	pattern    *regexp.Regexp
}

// Conservative zero-LLM specialty detectors ordered in typical pipeline sequence.
// A single match never triggers multi-phase decomposition; at least two distinct
// specialty domains must appear in the objective.
var objectiveSpecialtyRules = []objectiveSpecialtyRule{
	{
		capability: "research",
		pattern:    regexp.MustCompile(`(?i)\b(research|find sources|literature review|gather references|survey existing)\b`),
	},
	{
		capability: "media_harvest",
		pattern:    regexp.MustCompile(`(?i)\b(harvest|scrape|youtube|download videos?|extract audio|collect clips?|crawl)\b`),
	},
	{
		capability: "audio_cleanup",
		pattern:    regexp.MustCompile(`(?i)\b(clean(?:ing)?(?: up)? (?:the )?(?:audio|dataset|data)|data clean[- ]?up|denoise|diarize|segment audio|preprocess audio|transcribe)\b`),
	},
	{
		capability: "voice_train",
		pattern:    regexp.MustCompile(`(?i)\b(voice model|train(?:ing)? (?:a )?(?:local |private )?(?:voice |tts )?model|fine[- ]?tune|voice clon(?:e|ing)|synthesi[sz](?:e|ing) voice|model building)\b`),
	},
	{
		capability: "code",
		pattern:    regexp.MustCompile(`(?i)\b(wire it into|integrate(?: it)? into|integration phase|implement (?:the )?(?:endpoint|api|module|service)|write code|refactor|unit tests?)\b`),
	},
	{
		capability: "image_gen",
		pattern:    regexp.MustCompile(`(?i)\b(generate images?|render illustrations?|diffusion model)\b`),
	},
	{
		capability: "data_analysis",
		pattern:    regexp.MustCompile(`(?i)\b(statistical analysis|benchmark dataset|aggregate metrics)\b`),
	},
}

// DetectObjectiveCapabilities conservatively identifies distinct specialty
// domains requested in a free-text job objective without calling any LLM.
func DetectObjectiveCapabilities(objective string) []string {
	text := strings.TrimSpace(objective)
	if text == "" {
		return nil
	}
	var found []string
	for _, rule := range objectiveSpecialtyRules {
		if rule.pattern.MatchString(text) {
			found = append(found, rule.capability)
		}
	}
	return found
}

// CollectJobCapabilities returns the deterministic, deduplicated union of
// capabilities requested explicitly via JobInput.Phases / RequiredCapabilities
// or conservatively detected in JobInput.Objective.
func CollectJobCapabilities(job JobInput) (caps []string, multiPhase bool, reason string) {
	seen := make(map[string]struct{})
	add := func(raw []string) {
		for _, r := range raw {
			if norm, err := NormalizeCapability(r); err == nil {
				if _, dup := seen[norm]; !dup {
					seen[norm] = struct{}{}
					caps = append(caps, norm)
				}
			}
		}
	}

	for _, ph := range job.Phases {
		add(ph.RequiredCapabilities)
	}
	add(job.RequiredCapabilities)

	if len(job.Phases) > 1 {
		return caps, true, fmt.Sprintf("multi_phase_explicit(%d_phases)", len(job.Phases))
	}
	if len(caps) > 1 {
		return caps, true, fmt.Sprintf("multi_specialty_explicit(%d_capabilities)", len(caps))
	}

	detected := DetectObjectiveCapabilities(job.Objective)
	if len(detected) > 1 {
		add(detected)
		return caps, true, fmt.Sprintf("multi_phase_detected(%s)", strings.Join(detected, ","))
	}
	return caps, false, ""
}

// EvaluatePrefilter runs a fast, deterministic, zero-LLM check at the front
// door of the pipeline. Normal single-specialty jobs that comfortably fit an
// awake eligible worker bypass the chunker and planner completely; genuinely
// large jobs, ForceDecompose jobs, and multi-phase / multi-specialty jobs enter
// Switchboard capability resolution and decomposition.
func EvaluatePrefilter(
	job JobInput,
	ws []Worker,
	tuning TuningParams,
	pf PrefilterConfig,
) PrefilterDecision {
	pf = pf.normalized()
	tc := DetectTaskClass(job)
	totalPayload := joinAllItems(job.Items)
	totalTokens := EstimateTokens(totalPayload, tc)
	baseContract := buildSharedContract(job, tc)
	baseContractTokens := EstimateTokens(baseContract, tc)
	oh := BudgetOverhead{
		SystemTokens:   job.SystemTokens,
		ContractTokens: baseContractTokens,
	}

	reqCaps, isMultiPhase, mpReason := CollectJobCapabilities(job)
	if isMultiPhase {
		return PrefilterDecision{
			BypassChunker:        false,
			MultiPhase:           true,
			DetectedCapabilities: reqCaps,
			Reason:               mpReason,
			EstimatedTokens:      totalTokens,
		}
	}

	if job.ForceDecompose {
		return PrefilterDecision{
			BypassChunker:        false,
			DetectedCapabilities: reqCaps,
			Reason:               "force_decompose_requested",
			EstimatedTokens:      totalTokens,
		}
	}
	if pf.MaxBypassFiles > 0 && len(job.Items) > pf.MaxBypassFiles {
		return PrefilterDecision{
			BypassChunker:        false,
			DetectedCapabilities: reqCaps,
			Reason:               fmt.Sprintf("exceeds_max_bypass_files(%d>%d)", len(job.Items), pf.MaxBypassFiles),
			EstimatedTokens:      totalTokens,
		}
	}

	// Account for high output-expansion tasks (e.g., translation, test generation,
	// deobfuscation where output tokens >= input tokens).
	adjustedWS := ws
	if job.ExpansionRatio > 0 {
		needOut := int(math.Ceil(float64(totalTokens) * job.ExpansionRatio))
		adjustedWS = make([]Worker, len(ws))
		for i, w := range ws {
			if needOut > w.OutputReservation {
				w.OutputReservation = needOut
			}
			adjustedWS[i] = w
		}
	}
	effectiveUtil := tuning.WholeJobUtilization * pf.BypassMargin
	dec, err := PickWorkerWithCapabilities(adjustedWS, job.RoleFilter, reqCaps, totalTokens, oh, effectiveUtil)
	if err != nil || !dec.FitsWhole {
		reason := "exceeds_prefilter_budget"
		if len(reqCaps) > 0 && err != nil && strings.Contains(err.Error(), "no_capable_worker") {
			reason = "missing_awake_specialist_for_capability"
		}
		return PrefilterDecision{
			BypassChunker:        false,
			DetectedCapabilities: reqCaps,
			Reason:               reason,
			Tier:                 dec.Tier,
			EstimatedTokens:      totalTokens,
			UsableBudget:         dec.Tiers.MaxUsable,
		}
	}

	return PrefilterDecision{
		BypassChunker:        true,
		DetectedCapabilities: reqCaps,
		Reason:               "fits_comfortably_within_worker_window",
		WorkerID:             dec.WorkerID,
		Tier:                 dec.Tier,
		EstimatedTokens:      totalTokens,
		UsableBudget:         dec.UsablePayload,
	}
}
