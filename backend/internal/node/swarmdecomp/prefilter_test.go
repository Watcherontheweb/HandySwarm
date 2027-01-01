package swarmdecomp

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPrefilter_BypassesChunkerAndPlannerForNormalJobs(t *testing.T) {
	ws := []Worker{
		{ID: "w-1m", Role: RoleCoder, NCtx: 1_048_576, OutputReservation: 16_384, CapabilityScore: 0.92, Awake: true},
	}
	job := JobInput{
		JobID:        "job-normal",
		Objective:    "Small refactor",
		SystemTokens: 1000,
		Items:        []InputItem{{Path: "main.go", Content: "package main\nfunc main() {}\n"}},
	}
	called := false
	planner := &stubPlanner{fn: func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
		called = true
		return DecompositionPlan{}, errors.New("should never be called")
	}}

	pf := EvaluatePrefilter(job, ws, DefaultTuningParams(), PrefilterConfig{})
	if !pf.BypassChunker {
		t.Fatalf("expected normal job to bypass chunker, got %+v", pf)
	}

	plan, err := Decompose(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), planner)
	if err != nil {
		t.Fatalf("Decompose failed: %v", err)
	}
	if called {
		t.Fatalf("planner was invoked despite prefilter bypass")
	}
	if !plan.PrefilterBypassed {
		t.Fatalf("expected PrefilterBypassed=true, got false")
	}
	if len(plan.Units) != 1 || plan.CoordinationMode != CoordWhole {
		t.Fatalf("expected 1 whole unit, got %d units mode=%s", len(plan.Units), plan.CoordinationMode)
	}
}

func TestPrefilter_EscalatesBigJobAndForceDecompose(t *testing.T) {
	ws := []Worker{
		{ID: "w-small", Role: RoleCoder, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.85, Awake: true},
	}
	big := JobInput{
		JobID:        "job-big",
		Objective:    "Large codebase pass",
		SystemTokens: 200,
		Items:        []InputItem{{Path: "big.go", Content: strings.Repeat("func f() { return }\n", 800)}},
	}
	pfBig := EvaluatePrefilter(big, ws, DefaultTuningParams(), PrefilterConfig{})
	if pfBig.BypassChunker {
		t.Fatalf("expected big job to escalate to chunker, got %+v", pfBig)
	}

	forced := JobInput{
		JobID:          "job-forced",
		Objective:      "Explicit multi-part split",
		SystemTokens:   200,
		ForceDecompose: true,
		Items:          []InputItem{{Path: "a.go", Content: "package a\n"}},
	}
	pfForced := EvaluatePrefilter(forced, ws, DefaultTuningParams(), PrefilterConfig{})
	if pfForced.BypassChunker || pfForced.Reason != "force_decompose_requested" {
		t.Fatalf("expected force_decompose_requested, got %+v", pfForced)
	}
}
