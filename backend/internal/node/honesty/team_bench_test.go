package honesty

import (
	"testing"
	"time"
)

func TestEvaluateFairTeamBenchmark(t *testing.T) {
	now := time.Date(2026, 12, 18, 17, 30, 0, 0, time.UTC)

	// 1. Team beats matched-budget solo, independent parallel, and blind-board control.
	rep, err := EvaluateFairTeamBenchmark(FairTeamBenchmarkInput{
		Suite:               "coding-verification-v1",
		Model:               "local-9b-q4",
		BoardMode:           "evidence_only",
		Team:                TeamBenchArm{Label: "team-4", Agents: 4, Score: 0.84, TotalTokens: 16000, LatencyMs: 42000, Tasks: 40},
		SingleMatchedBudget: TeamBenchArm{Label: "solo-16k", Agents: 1, Score: 0.73, TotalTokens: 15800, LatencyMs: 95000, Tasks: 40},
		IndependentParallel: TeamBenchArm{Label: "indep-4", Agents: 4, Score: 0.76, TotalTokens: 16000, LatencyMs: 40000, Tasks: 40},
		BlindBoardControl:   TeamBenchArm{Label: "blind-4", Agents: 4, Score: 0.75, TotalTokens: 16100, LatencyMs: 41000, Tasks: 40},
	}, now)
	if err != nil {
		t.Fatalf("EvaluateFairTeamBenchmark: %v", err)
	}
	if rep.Verdict != VerdictTeamJustified || !rep.BudgetMatched {
		t.Fatalf("expected team_justified + budget_matched, got %s (matched=%v)", rep.Verdict, rep.BudgetMatched)
	}
	if rep.BoardReadingGain <= 0.08 {
		t.Fatalf("expected positive board reading gain ~0.09, got %v", rep.BoardReadingGain)
	}

	// 2. Under-budgeted solo baseline must be flagged as unfair_budget_comparison.
	unfair, err := EvaluateFairTeamBenchmark(FairTeamBenchmarkInput{
		Suite:               "coding-verification-v1",
		Model:               "local-9b-q4",
		Team:                TeamBenchArm{Label: "team-4", Agents: 4, Score: 0.84, TotalTokens: 16000},
		SingleMatchedBudget: TeamBenchArm{Label: "solo-4k", Agents: 1, Score: 0.65, TotalTokens: 4000},
		IndependentParallel: TeamBenchArm{Label: "indep-4", Agents: 4, Score: 0.76, TotalTokens: 16000},
		BlindBoardControl:   TeamBenchArm{Label: "blind-4", Agents: 4, Score: 0.75, TotalTokens: 16000},
	}, now)
	if err != nil || unfair.Verdict != VerdictUnfairBudget || unfair.BudgetMatched {
		t.Fatalf("expected unfair_budget_comparison, got verdict=%s matched=%v err=%v", unfair.Verdict, unfair.BudgetMatched, err)
	}

	// 3. Reading teammates hurts accuracy -> single_model_preferred.
	solo, err := EvaluateFairTeamBenchmark(FairTeamBenchmarkInput{
		Suite:               "coding-verification-v1",
		Model:               "local-9b-q4",
		Team:                TeamBenchArm{Label: "team-4", Agents: 4, Score: 0.68, TotalTokens: 16000},
		SingleMatchedBudget: TeamBenchArm{Label: "solo-16k", Agents: 1, Score: 0.72, TotalTokens: 16000},
		IndependentParallel: TeamBenchArm{Label: "indep-4", Agents: 4, Score: 0.71, TotalTokens: 16000},
		BlindBoardControl:   TeamBenchArm{Label: "blind-4", Agents: 4, Score: 0.73, TotalTokens: 16000},
	}, now)
	if err != nil || solo.Verdict != VerdictSinglePreferred {
		t.Fatalf("expected single_model_preferred, got verdict=%s err=%v", solo.Verdict, err)
	}
}
