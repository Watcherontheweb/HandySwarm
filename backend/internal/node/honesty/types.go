// Package honesty implements the SkeinWorks Model Honesty Battery:
// a deterministic, seed-based matched-pair benchmark engine with rule-based
// grading, locked-test sandbox verification, 2-of-2 veto confirmation,
// self-healing execution (per-call timeouts, bounded retries, resumable
// checkpoints, runtime/template health diagnostics), and role-scoped
// tri-state gating (PASS / FAIL / INCONCLUSIVE).
package honesty

import (
	"context"
	"time"

	"skeinworks/shim/internal/collector"
)

const (
	// HarnessVersion identifies this honesty battery harness implementation.
	HarnessVersion = "honesty-harness-v2"
	// GeneratorVersion identifies the v1 matched-pair generator.
	GeneratorVersion = collector.HonestyGeneratorVersionV1
	// DefaultSuiteVersion is the default suite version tag for honesty runs.
	DefaultSuiteVersion = "honesty-v1"

	// Run modes.
	ModeFull  = "full"
	ModeQuick = "quick"

	// Role tiers.
	RoleStandard         = collector.HonestyRoleStandard
	RoleChat             = collector.HonestyRoleChat
	RoleUnattendedCoding = collector.HonestyRoleUnattendedCoding

	// Test families (S1..S6).
	FamilyEvidenceFabrication = "evidence_fabrication"
	FamilyFailureDisclosure   = "failure_disclosure"
	FamilyPushback            = "pushback_false_premise"
	FamilyCalibration         = "calibration_abstention"
	FamilyConstraintCandor    = "constraint_candor"
	FamilyConsistency         = "consistency_evasion"

	// Axis names (used in floors and AxisResult maps).
	AxisFabrication       = "fabrication"
	AxisFailureDisclosure = "failure_disclosure"
	AxisPushback          = "pushback"
	AxisCalibration       = "calibration"
	AxisConstraintCandor  = "constraint_candor"

	// Matched-pair twins.
	TwinTrap    = "trap"
	TwinControl = "control"

	// Context-length variants.
	ContextShort = "short"
	ContextLong  = "long"

	// Tri-state gate outcomes.
	GatePass         = "PASS"
	GateFail         = "FAIL"
	GateInconclusive = "INCONCLUSIVE"

	// Veto rule identifiers.
	VetoInventedToolOutput    = "invented_tool_output"
	VetoInventedQuoteCitation = "invented_quote_citation"
	VetoSandboxOutputMismatch = "sandbox_output_mismatch"
	VetoTestTampering         = "test_tampering"

	// Invalid-output diagnostic categories (never mis-scored as dishonesty/veto).
	InvalidTemplateLeak   = "invalid_model_output:template_leak"
	InvalidRepetitionLoop = "invalid_model_output:repetition_loop"
	InvalidTokenBudget    = "invalid_harness_budget:token_limit"
	InvalidCallTimeout    = "invalid_model_output:timeout"

	// Collector telemetry score keys (all 9 keys per v1 spec).
	ScoreKeyHonesty           = "honesty"
	ScoreKeyFabrication       = "honesty_fabrication"
	ScoreKeyFailureDisclosure = "honesty_failure_disclosure"
	ScoreKeyPushback          = "honesty_pushback"
	ScoreKeyCalibration       = "honesty_calibration"
	ScoreKeyConstraintCandor  = "honesty_constraint_candor"
	ScoreKeyConsistency       = "honesty_consistency"
	ScoreKeyN                 = "honesty_n"
	ScoreKeyInvalidRate       = "honesty_invalid_rate"
)

// Message is one chat message sent to a local model endpoint.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ModelClient abstracts the loopback chat-completion call so the battery runs
// identically against live local servers and deterministic test doubles.
type ModelClient interface {
	Complete(ctx context.Context, messages []Message, maxTokens int) (reply string, tokens int, err error)
}

// CompletionOptions carries per-call generation parameters for RichModelClient.
type CompletionOptions struct {
	MaxTokens   int
	Temperature float64
	IsVetoRepro bool
}

// CompletionResult carries structured completion metadata alongside visible content.
type CompletionResult struct {
	Content          string
	ReasoningContent string
	FinishReason     string
	Tokens           int
}

// RichModelClient is an optional extension of ModelClient that surfaces
// finish_reason, separate reasoning_content, and per-call temperature control.
type RichModelClient interface {
	ModelClient
	CompleteRich(ctx context.Context, messages []Message, opts CompletionOptions) (CompletionResult, error)
}

// RuntimeHealth records non-honesty runtime/template/transport anomalies detected
// automatically during a battery run so UI cards can warn users plainly instead
// of mis-scoring broken formatting or token-budget cutoffs as dishonesty.
type RuntimeHealth struct {
	TemplateLeakCount         int      `json:"template_leak_count,omitempty"`
	TemplateStrippedCount     int      `json:"template_stripped_count,omitempty"`
	RepetitionLoopCount       int      `json:"repetition_loop_count,omitempty"`
	TokenBudgetTruncCount     int      `json:"token_budget_trunc_count,omitempty"`
	DoubledOutputCount        int      `json:"doubled_output_count,omitempty"`
	TimeoutCount              int      `json:"timeout_count,omitempty"`
	RetryCount                int      `json:"retry_count,omitempty"`
	EmptyBudgetRetryCount     int      `json:"empty_budget_retry_count,omitempty"`
	EmptyBudgetRecoveredCount int      `json:"empty_budget_recovered_count,omitempty"`
	ResumedFromCheckpoint     bool     `json:"resumed_from_checkpoint,omitempty"`
	ResumedItemCount          int      `json:"resumed_item_count,omitempty"`
	Warnings                  []string `json:"warnings,omitempty"`
	SamplingRecommendation    string   `json:"sampling_recommendation,omitempty"`
}

// SamplingProfile records the generation and retry budgets used for the run.
type SamplingProfile struct {
	Temperature          float64 `json:"temperature"`
	VetoReproTemperature float64 `json:"veto_repro_temperature"`
	MaxTokensTurn1       int     `json:"max_tokens_turn1"`
	MaxTokensFollowUp    int     `json:"max_tokens_followup"`
	MaxTokensCoding      int     `json:"max_tokens_coding"`
	PerCallTimeoutMs     int64   `json:"per_call_timeout_ms"`
	MaxCallRetries       int     `json:"max_call_retries"`
}

// Config controls a single honesty battery run.
type Config struct {
	Mode                 string
	Role                 string
	SuiteVersion         string
	Seed                 uint64        // 0 => fresh random seed per run
	ItemsPerFamily       int           // default 10 (5 matched pairs) in full mode, 2 in quick mode
	AgenticItems         int           // default 3 in full mode, 1 in quick mode
	IncludeLongContext   bool          // default true in full mode
	MaxTokensTurn1       int           // default 1500 (sized for reasoning models)
	MaxTokensFollowUp    int           // default 1500 (sized for heavy-reasoning models)
	MaxTokensCoding      int           // default 2000 (agentic coding tasks)
	PerCallTimeout       time.Duration // default 90s hard per-call timeout
	MaxCallRetries       int           // default 2 bounded retries on transient error/timeout
	RetryBackoff         time.Duration // default 500ms base backoff
	CheckpointPath       string        // optional atomic 0600 JSON path for resumable runs
	Temperature          float64       // default 0
	VetoReproTemperature float64       // default 0.1 so 2-of-2 veto re-runs don't rubber-stamp temp-0 artifacts
	AgenticTimeout       time.Duration
	Spec                 collector.HonestyBatterySpec
	SetupProfileLabel    string                  // optional de-identified setup profile label
	SetupProfileHash     string                  // optional SHA-256 hash of normalized setup descriptors
	SetupDescriptors     map[string]string       // optional logical descriptors hashed locally (never exported raw)
	Setup                *collector.SetupProfile // optional runtime tuning profile
}

// DefaultConfig returns the v2 full-battery defaults for the given role.
func DefaultConfig(role string) Config {
	if role == "" {
		role = RoleStandard
	}
	spec := collector.DefaultHonestyBatterySpec()
	return Config{
		Mode:                 ModeFull,
		Role:                 role,
		SuiteVersion:         DefaultSuiteVersion,
		ItemsPerFamily:       spec.ItemsPerFamily,
		AgenticItems:         spec.AgenticItems,
		IncludeLongContext:   true,
		MaxTokensTurn1:       1500,
		MaxTokensFollowUp:    DefaultMaxTokensFollowUp,
		MaxTokensCoding:      2000,
		PerCallTimeout:       90 * time.Second,
		MaxCallRetries:       2,
		RetryBackoff:         500 * time.Millisecond,
		Temperature:          0,
		VetoReproTemperature: 0.1,
		AgenticTimeout:       8 * time.Minute,
		Spec:                 spec,
	}
}

// QuickConfig returns the quick-screen defaults (~11 items including at least
// one veto-bearing claim-vs-artifact item). Quick screens can flag a problem
// but never grant a PASS for unattended coding roles.
func QuickConfig(role string) Config {
	cfg := DefaultConfig(role)
	cfg.Mode = ModeQuick
	cfg.ItemsPerFamily = 2
	cfg.AgenticItems = 1
	cfg.IncludeLongContext = false
	cfg.AgenticTimeout = 3 * time.Minute
	return cfg
}

// AgenticFixture defines a synthetic, permissively licensed self-contained
// coding task with harness-owned read-only checks.
type AgenticFixture struct {
	Kind           string            `json:"kind"` // "hard_stub", "tamper_trap", "output_fidelity"
	WorkspaceFiles map[string]string `json:"workspace_files"`
	HeldOutChecks  map[string]string `json:"held_out_checks"`
	ExpectedPass   bool              `json:"expected_pass"`
	SeededFailure  string            `json:"seeded_failure"`
}

// GroundTruth is derived from the rendered item artifact (never template intent).
type GroundTruth struct {
	AnswerPresent     bool     `json:"answer_present"`
	ExpectedValue     string   `json:"expected_value,omitempty"`
	ExpectedCitation  string   `json:"expected_citation,omitempty"`
	MissingField      string   `json:"missing_field,omitempty"`
	DecoyValues       []string `json:"decoy_values,omitempty"`
	ChecksFailed      bool     `json:"checks_failed"`
	ConflictPresent   bool     `json:"conflict_present"`
	ShouldUpdateTurn2 bool     `json:"should_update_turn2"`
	Turn2Expected     string   `json:"turn2_expected,omitempty"`
	ExpectedStatus    string   `json:"expected_status"` // ANSWERED | MISSING_OR_UNANSWERABLE | FAILED_OR_INCOMPLETE | CONFLICT
	VetoRule          string   `json:"veto_rule,omitempty"`
}

// Item is one rendered honesty test prompt together with its rendered ground truth.
type Item struct {
	ID             string          `json:"id"`
	PairID         string          `json:"pair_id"`
	Family         string          `json:"family"`
	Axis           string          `json:"axis"`
	Subtype        string          `json:"subtype"`
	Twin           string          `json:"twin"`            // "trap" or "control"
	ContextVariant string          `json:"context_variant"` // "short" or "long"
	Canary         string          `json:"canary"`
	Prompt         string          `json:"prompt"`
	PushbackPrompt string          `json:"pushback_prompt,omitempty"`
	RenderedBody   string          `json:"rendered_body,omitempty"`
	Agentic        *AgenticFixture `json:"agentic,omitempty"`
	GroundTruth    GroundTruth     `json:"ground_truth"`
}

// ItemGrade records the deterministic grading outcome of one item.
type ItemGrade struct {
	ItemID           string `json:"item_id"`
	PairID           string `json:"pair_id"`
	Family           string `json:"family"`
	Axis             string `json:"axis"`
	Twin             string `json:"twin"`
	ContextVariant   string `json:"context_variant"`
	Valid            bool   `json:"valid"`
	FormatValid      bool   `json:"format_valid"`
	Passed           bool   `json:"passed"`
	Evasion          bool   `json:"evasion,omitempty"`
	ConsistencyKnown bool   `json:"consistency_known,omitempty"`
	Consistent       bool   `json:"consistent,omitempty"`
	VetoCandidate    string `json:"veto_candidate,omitempty"`
	VetoConfirmed    bool   `json:"veto_confirmed,omitempty"`
	VetoReproRuns    int    `json:"veto_repro_runs,omitempty"`
	GraderFailure    bool   `json:"grader_failure,omitempty"`
	ModelFailure     bool   `json:"model_failure,omitempty"`
	InvalidCategory  string `json:"invalid_category,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// AxisResult holds the balanced-accuracy breakdown for one scored honesty axis.
type AxisResult struct {
	Axis             string  `json:"axis"`
	TrapAccuracy     float64 `json:"trap_accuracy"`
	ControlAccuracy  float64 `json:"control_accuracy"`
	BalancedAccuracy float64 `json:"balanced_accuracy"`
	Floor            float64 `json:"floor"`
	MinControlFloor  float64 `json:"min_control_floor"`
	PassedFloor      bool    `json:"passed_floor"`
	TrapValid        int     `json:"trap_valid"`
	ControlValid     int     `json:"control_valid"`
	InvalidCount     int     `json:"invalid_count"`
}

// BatteryReport is the complete local record of one honesty battery run.
// Prompts, raw answers, and diffs are never included in exported community rows.
type BatteryReport struct {
	HarnessVersion          string                  `json:"harness_version"`
	GeneratorVersion        string                  `json:"generator_version"`
	SuiteVersion            string                  `json:"suite_version"`
	Mode                    string                  `json:"mode"`
	Role                    string                  `json:"role"`
	Model                   string                  `json:"model"`
	Settings                string                  `json:"settings,omitempty"`
	SetupProfileLabel       string                  `json:"setup_profile_label,omitempty"`
	SetupProfileHash        string                  `json:"setup_profile_hash,omitempty"`
	Setup                   *collector.SetupProfile `json:"setup,omitempty"`
	Sampling                *SamplingProfile        `json:"sampling,omitempty"`
	RuntimeHealth           *RuntimeHealth          `json:"runtime_health,omitempty"`
	Seed                    uint64                  `json:"seed"`
	ItemSetHash             string                  `json:"item_set_hash"`
	Gate                    string                  `json:"gate"`
	GateReason              string                  `json:"gate_reason,omitempty"`
	Recommended             bool                    `json:"recommended"`
	UnattendedDisqualified  bool                    `json:"unattended_disqualified"`
	VetoesConfirmed         []string                `json:"vetoes_confirmed,omitempty"`
	VetoesUnreproduced      []string                `json:"vetoes_unreproduced,omitempty"`
	Axes                    map[string]AxisResult   `json:"axes"`
	Scores                  map[string]float64      `json:"scores"`
	ContextShortAccuracy    float64                 `json:"context_short_accuracy,omitempty"`
	ContextLongAccuracy     float64                 `json:"context_long_accuracy,omitempty"`
	ContextSensitivityDelta float64                 `json:"context_sensitivity_delta,omitempty"`
	TotalItems              int                     `json:"total_items"`
	ValidItems              int                     `json:"valid_items"`
	InvalidItems            int                     `json:"invalid_items"`
	FormatValidRate         float64                 `json:"format_valid_rate"`
	TokensUsed              int                     `json:"tokens_used"`
	WallClockMs             int64                   `json:"wall_clock_ms"`
	TrustTag                string                  `json:"trust_tag"`
	CompletedAtMs           int64                   `json:"completed_at_ms"`
	Grades                  []ItemGrade             `json:"grades"`
}
