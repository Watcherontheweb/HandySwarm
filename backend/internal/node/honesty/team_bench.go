package honesty

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// FairTeamVerdict summarizes whether a multi-agent team genuinely earned its tokens.
type FairTeamVerdict string

const (
	VerdictTeamJustified   FairTeamVerdict = "team_justified"
	VerdictSinglePreferred FairTeamVerdict = "single_model_preferred"
	VerdictInconclusive    FairTeamVerdict = "inconclusive"
	VerdictUnfairBudget    FairTeamVerdict = "unfair_budget_comparison"
)

// TeamBenchArm holds measured accuracy, token spend, and latency for one evaluation arm.
type TeamBenchArm struct {
	Label       string  `json:"label"`
	Agents      int     `json:"agents"`
	Score       float64 `json:"score"` // normalized 0.0..1.0 accuracy or pass rate
	TotalTokens int     `json:"total_tokens"`
	LatencyMs   int64   `json:"latency_ms,omitempty"`
	Tasks       int     `json:"tasks,omitempty"`
}

// FairTeamBenchmarkInput compares a communicating team against three matched controls.
type FairTeamBenchmarkInput struct {
	RunID               string       `json:"run_id,omitempty"`
	Suite               string       `json:"suite"`
	Model               string       `json:"model"`
	BoardMode           string       `json:"board_mode,omitempty"`
	Team                TeamBenchArm `json:"team"`
	SingleMatchedBudget TeamBenchArm `json:"single_matched_budget"`
	IndependentParallel TeamBenchArm `json:"independent_parallel"`
	BlindBoardControl   TeamBenchArm `json:"blind_board_control"`
}

// FairTeamBenchmarkReport is the scored 4-arm collaboration benchmark result.
type FairTeamBenchmarkReport struct {
	RunID                   string          `json:"run_id"`
	EvaluatedAt             time.Time       `json:"evaluated_at"`
	Suite                   string          `json:"suite"`
	Model                   string          `json:"model"`
	BoardMode               string          `json:"board_mode"`
	Team                    TeamBenchArm    `json:"team"`
	SingleMatchedBudget     TeamBenchArm    `json:"single_matched_budget"`
	IndependentParallel     TeamBenchArm    `json:"independent_parallel"`
	BlindBoardControl       TeamBenchArm    `json:"blind_board_control"`
	BudgetMatched           bool            `json:"budget_matched"`
	BudgetRatioSingleToTeam float64         `json:"budget_ratio_single_to_team"`
	TeamVsSingleDelta       float64         `json:"team_vs_single_delta"`
	TeamVsIndependentDelta  float64         `json:"team_vs_independent_delta"`
	BoardReadingGain        float64         `json:"board_reading_gain"`
	TeamScorePer1kTokens    float64         `json:"team_score_per_1k_tokens"`
	SingleScorePer1kTokens  float64         `json:"single_score_per_1k_tokens"`
	TokenEfficiencyRatio    float64         `json:"token_efficiency_ratio"`
	Verdict                 FairTeamVerdict `json:"verdict"`
	Summary                 string          `json:"summary"`
	Reasons                 []string        `json:"reasons"`
}

func validateArm(name string, a TeamBenchArm) error {
	if a.Agents <= 0 {
		return fmt.Errorf("%s: agents must be > 0", name)
	}
	if a.Score < 0 || a.Score > 1 || math.IsNaN(a.Score) {
		return fmt.Errorf("%s: score must be in [0, 1]", name)
	}
	if a.TotalTokens <= 0 {
		return fmt.Errorf("%s: total_tokens must be > 0", name)
	}
	return nil
}

// EvaluateFairTeamBenchmark scores a 4-arm team vs. matched-budget solo comparison.
// It fails closed on starved solo baselines so a team cannot claim victory
// simply by spending more tokens than the single-model baseline.
func EvaluateFairTeamBenchmark(in FairTeamBenchmarkInput, now time.Time) (FairTeamBenchmarkReport, error) {
	if strings.TrimSpace(in.Suite) == "" {
		return FairTeamBenchmarkReport{}, errors.New("suite is required")
	}
	if strings.TrimSpace(in.Model) == "" {
		return FairTeamBenchmarkReport{}, errors.New("model is required")
	}
	if err := validateArm("team", in.Team); err != nil {
		return FairTeamBenchmarkReport{}, err
	}
	if err := validateArm("single_matched_budget", in.SingleMatchedBudget); err != nil {
		return FairTeamBenchmarkReport{}, err
	}
	if err := validateArm("independent_parallel", in.IndependentParallel); err != nil {
		return FairTeamBenchmarkReport{}, err
	}
	if err := validateArm("blind_board_control", in.BlindBoardControl); err != nil {
		return FairTeamBenchmarkReport{}, err
	}
	if in.Team.Agents < 2 {
		return FairTeamBenchmarkReport{}, errors.New("team arm must have at least 2 agents")
	}
	if in.SingleMatchedBudget.Agents != 1 {
		return FairTeamBenchmarkReport{}, errors.New("single_matched_budget arm must have agents == 1")
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	runID := strings.TrimSpace(in.RunID)
	if runID == "" {
		runID = fmt.Sprintf("team-bench-%d", now.UnixNano())
	}
	mode := strings.TrimSpace(in.BoardMode)
	if mode == "" {
		mode = "evidence_only"
	}

	budgetRatio := float64(in.SingleMatchedBudget.TotalTokens) / float64(in.Team.TotalTokens)
	budgetMatched := budgetRatio >= 0.85
	vsSingle := in.Team.Score - in.SingleMatchedBudget.Score
	vsIndep := in.Team.Score - in.IndependentParallel.Score
	readingGain := in.Team.Score - in.BlindBoardControl.Score
	teamPer1k := in.Team.Score / (float64(in.Team.TotalTokens) / 1000.0)
	singlePer1k := in.SingleMatchedBudget.Score / (float64(in.SingleMatchedBudget.TotalTokens) / 1000.0)
	effRatio := 0.0
	if singlePer1k > 0 {
		effRatio = teamPer1k / singlePer1k
	}

	reasons := make([]string, 0, 4)
	var verdict FairTeamVerdict
	var summary string

	switch {
	case !budgetMatched:
		verdict = VerdictUnfairBudget
		reasons = append(reasons, fmt.Sprintf("single-model baseline used only %.0f%% of the team token budget (minimum 85%% required for a fair comparison)", budgetRatio*100))
		summary = "Unfair comparison: single-model baseline was under-budgeted relative to the team."
	case vsSingle >= 0.02 && vsIndep >= 0 && readingGain > 0.005:
		verdict = VerdictTeamJustified
		reasons = append(reasons, fmt.Sprintf("team beat matched-budget solo model by +%.1f points", vsSingle*100))
		reasons = append(reasons, fmt.Sprintf("team beat independent parallel agents by +%.1f points", vsIndep*100))
		reasons = append(reasons, fmt.Sprintf("reading teammate posts added +%.1f points over the blind-board control", readingGain*100))
		summary = "Team justified: collaboration outperformed a token-matched single model, independent parallel runs, and the blind-board control."
	case vsSingle <= 0 || readingGain < -0.01:
		verdict = VerdictSinglePreferred
		if vsSingle <= 0 {
			reasons = append(reasons, fmt.Sprintf("single model with the same token budget matched or beat the team (delta %.1f points)", vsSingle*100))
		}
		if readingGain < -0.01 {
			reasons = append(reasons, fmt.Sprintf("reading teammate posts hurt accuracy vs. blind-board control (%.1f points)", readingGain*100))
		}
		summary = "Single model preferred: the communicating team did not beat a token-matched solo run."
	default:
		verdict = VerdictInconclusive
		reasons = append(reasons, fmt.Sprintf("team vs. solo delta (+%.1f pts) or board-reading gain (+%.1f pts) is within noise", vsSingle*100, readingGain*100))
		summary = "Inconclusive: small differences between the team and matched-budget baselines; run more tasks before enabling team mode by default."
	}

	return FairTeamBenchmarkReport{
		RunID:                   runID,
		EvaluatedAt:             now.UTC(),
		Suite:                   strings.TrimSpace(in.Suite),
		Model:                   strings.TrimSpace(in.Model),
		BoardMode:               mode,
		Team:                    in.Team,
		SingleMatchedBudget:     in.SingleMatchedBudget,
		IndependentParallel:     in.IndependentParallel,
		BlindBoardControl:       in.BlindBoardControl,
		BudgetMatched:           budgetMatched,
		BudgetRatioSingleToTeam: round4(budgetRatio),
		TeamVsSingleDelta:       round4(vsSingle),
		TeamVsIndependentDelta:  round4(vsIndep),
		BoardReadingGain:        round4(readingGain),
		TeamScorePer1kTokens:    round4(teamPer1k),
		SingleScorePer1kTokens:  round4(singlePer1k),
		TokenEfficiencyRatio:    round4(effRatio),
		Verdict:                 verdict,
		Summary:                 summary,
		Reasons:                 reasons,
	}, nil
}
