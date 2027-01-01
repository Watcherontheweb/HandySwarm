package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type stubPlanner struct {
	fn     func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error)
	called bool
	lastID string
}

func (s *stubPlanner) PlanDecomposition(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
	s.called = true
	s.lastID = req.Planner.ID
	return s.fn(ctx, req)
}

func TestDecompose_WholeJobPassThroughOnBigContext(t *testing.T) {
	ws := []Worker{
		{ID: "w-1m", Role: RoleCoder, NCtx: 1_048_576, OutputReservation: 16_384, CapabilityScore: 0.95, Awake: true},
	}
	// ~45K tokens of code: must pass through whole on 1M worker without calling splitter.
	bigCode := strings.Repeat("func compute(x int) int {\n\treturn x * 2\n}\n\n", 4000)
	job := JobInput{
		JobID:        "job-whole-1m",
		Objective:    "Refactor compute helpers",
		SystemTokens: 1500,
		Items:        []InputItem{{Path: "pkg/compute.go", Content: bigCode}},
	}
	planner := &stubPlanner{fn: func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
		return DecompositionPlan{}, errors.New("planner should not be invoked when job fits whole")
	}}

	plan, err := Decompose(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), planner)
	if err != nil {
		t.Fatalf("Decompose failed: %v", err)
	}
	if planner.called {
		t.Fatalf("planner should not be called for whole-job pass-through")
	}
	if len(plan.Units) != 1 || plan.CoordinationMode != CoordWhole {
		t.Fatalf("expected 1 whole unit, got %d units mode=%s", len(plan.Units), plan.CoordinationMode)
	}
}

func TestDecompose_StrongestPlannerAcceptedAndValidated(t *testing.T) {
	ws := []Worker{
		{ID: "small-coder", Role: RoleCoder, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.70, Awake: true},
		{ID: "strong-planner", Role: RoleGeneral, NCtx: 8192, OutputReservation: 1024, CapabilityScore: 0.99, Awake: true},
	}
	partA := strings.Repeat("def alpha():\n    return 1\n\n", 500)
	partB := strings.Repeat("def beta():\n    return 2\n\n", 500)
	job := JobInput{
		JobID:        "job-planned",
		Objective:    "Review Python modules",
		SystemTokens: 300,
		Items: []InputItem{
			{Path: "alpha.py", Content: partA},
			{Path: "beta.py", Content: partB},
		},
	}
	planner := &stubPlanner{fn: func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
		contract := "Preserve alpha/beta signatures"
		return DecompositionPlan{
			TaskClass:        TaskCode,
			CoordinationMode: CoordStaged,
			StitchRule:       StitchStrictBoundary,
			SharedContract:   contract,
			Units: []WorkUnit{
				{
					ID: "u1", Title: "alpha", TargetWorkerID: "strong-planner",
					ItemPaths: []string{"alpha.py"}, Payload: partA,
					SharedContract: contract,
				},
				{
					ID: "u2", Title: "beta", TargetWorkerID: "strong-planner",
					ItemPaths: []string{"beta.py"}, Payload: partB,
					SharedContract: contract, DependsOn: []string{"u1"},
				},
			},
		}, nil
	}}

	plan, err := Decompose(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), planner)
	if err != nil {
		t.Fatalf("Decompose failed: %v", err)
	}
	if !planner.called || planner.lastID != "strong-planner" {
		t.Fatalf("expected strongest planner strong-planner, called=%v last=%q", planner.called, planner.lastID)
	}
	if plan.UsedFallback {
		t.Fatalf("expected planner plan accepted without fallback, got fallback: %s", plan.FallbackReason)
	}
	if len(plan.Units) != 2 {
		t.Fatalf("expected 2 planned units, got %d", len(plan.Units))
	}
}

func TestDecompose_FailClosedGuardrailsTriggerFallback(t *testing.T) {
	ws := []Worker{
		{ID: "w1", Role: RoleGeneral, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.90, Awake: true},
	}
	bigText := strings.Repeat("# Section\nParagraph content with details and analysis.\n\n", 450)
	job := JobInput{
		JobID:        "job-guardrail",
		Objective:    "Summarize document",
		SystemTokens: 200,
		Items:        []InputItem{{Path: "doc.md", Content: bigText}},
	}

	badPlans := []struct {
		name string
		plan DecompositionPlan
		want string
	}{
		{
			name: "context overflow spoofed token count",
			plan: DecompositionPlan{
				CoordinationMode: CoordParallel,
				StitchRule:       StitchStrictBoundary,
				SharedContract:   "c",
				Units: []WorkUnit{{
					ID: "u1", TargetWorkerID: "w1", ItemPaths: []string{"doc.md"},
					Payload: bigText, PayloadTokens: 10, SharedContract: "c",
				}},
			},
			want: "context_overflow",
		},
		{
			name: "cyclic dependency DAG",
			plan: DecompositionPlan{
				CoordinationMode: CoordStaged,
				StitchRule:       StitchStrictBoundary,
				SharedContract:   "c",
				Units: []WorkUnit{
					{ID: "u1", TargetWorkerID: "w1", ItemPaths: []string{"doc.md"}, Payload: "part 1", SharedContract: "c", DependsOn: []string{"u2"}},
					{ID: "u2", TargetWorkerID: "w1", ItemPaths: []string{"doc.md"}, Payload: "part 2", SharedContract: "c", DependsOn: []string{"u1"}},
				},
			},
			want: "dependency_cycle",
		},
		{
			name: "missing shared contract on multi-unit",
			plan: DecompositionPlan{
				CoordinationMode: CoordParallel,
				StitchRule:       StitchStrictBoundary,
				Units: []WorkUnit{
					{ID: "u1", TargetWorkerID: "w1", ItemPaths: []string{"doc.md"}, Payload: "part 1"},
					{ID: "u2", TargetWorkerID: "w1", ItemPaths: []string{"doc.md"}, Payload: "part 2"},
				},
			},
			want: "shared_contract",
		},
	}

	for _, tc := range badPlans {
		t.Run(tc.name, func(t *testing.T) {
			planner := &stubPlanner{fn: func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
				return tc.plan, nil
			}}
			plan, err := Decompose(context.Background(), job, ws, PoolConfig{}, DefaultTuningParams(), planner)
			if err != nil {
				t.Fatalf("expected clean fallback, got error: %v", err)
			}
			if !plan.UsedFallback {
				t.Fatalf("expected fallback when planner returned invalid plan")
			}
			if !strings.Contains(plan.FallbackReason, tc.want) {
				t.Fatalf("expected fallback reason containing %q, got %q", tc.want, plan.FallbackReason)
			}
			if len(plan.Units) < 2 {
				t.Fatalf("expected multi-unit fallback, got %d units", len(plan.Units))
			}
		})
	}
}

func TestFallbackSplitter_AllTaskTypesAndTableHeaderPreservation(t *testing.T) {
	ws := []Worker{
		{ID: "w1", Role: RoleGeneral, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.90, Awake: true},
	}

	// 1. Table (CSV): verify header repeated in every chunk and deduplicated on Recombine.
	var csvBuilder strings.Builder
	csvBuilder.WriteString("id,region,amount,status\n")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&csvBuilder, "%d,west,%d.50,settled\n", i, i*10)
	}
	csvJob := JobInput{
		JobID:        "job-csv",
		Objective:    "Audit ledger rows",
		SystemTokens: 200,
		Items:        []InputItem{{Path: "ledger.csv", Content: csvBuilder.String()}},
	}
	csvPlan, err := Decompose(context.Background(), csvJob, ws, PoolConfig{}, DefaultTuningParams(), nil)
	if err != nil {
		t.Fatalf("CSV Decompose failed: %v", err)
	}
	if csvPlan.TaskClass != TaskTable || csvPlan.StitchRule != StitchTableUnion {
		t.Fatalf("expected TaskTable + StitchTableUnion, got %s / %s", csvPlan.TaskClass, csvPlan.StitchRule)
	}
	if len(csvPlan.Units) < 2 {
		t.Fatalf("expected CSV split into multiple units, got %d", len(csvPlan.Units))
	}
	outs := make(map[string]string, len(csvPlan.Units))
	for _, u := range csvPlan.Units {
		if !strings.HasPrefix(u.Payload, "id,region,amount,status\n") {
			t.Fatalf("unit %s lost CSV header row", u.ID)
		}
		outs[u.ID] = u.Payload
	}
	merged, err := Recombine(csvPlan, outs)
	if err != nil {
		t.Fatalf("Recombine CSV failed: %v", err)
	}
	if strings.Count(merged, "id,region,amount,status") != 1 {
		t.Fatalf("expected exactly 1 header after table union, got %d", strings.Count(merged, "id,region,amount,status"))
	}

	// 2. Mixed multi-file job (Rust + Python + Research notes + CSV).
	mixedJob := JobInput{
		JobID:        "job-mixed",
		Objective:    "Cross-reference implementation with research notes and data",
		SystemTokens: 200,
		Items: []InputItem{
			{Path: "src/lib.rs", Content: strings.Repeat("pub fn step(n: u64) -> u64 {\n    n + 1\n}\n\n", 180)},
			{Path: "scripts/eval.py", Content: strings.Repeat("def evaluate(rows):\n    return len(rows)\n\n", 180)},
			{Path: "notes/research-summary.md", Content: strings.Repeat("## Finding\nObserved consistent throughput across runs.\n\n", 180)},
			{Path: "data/metrics.csv", Content: csvBuilder.String()},
		},
	}
	mixedPlan, err := Decompose(context.Background(), mixedJob, ws, PoolConfig{}, DefaultTuningParams(), nil)
	if err != nil {
		t.Fatalf("Mixed Decompose failed: %v", err)
	}
	if mixedPlan.TaskClass != TaskMixed {
		t.Fatalf("expected TaskMixed, got %s", mixedPlan.TaskClass)
	}
	if err := ValidatePlan(mixedPlan, mixedJob, ws); err != nil {
		t.Fatalf("ValidatePlan on mixed job failed: %v", err)
	}
}
