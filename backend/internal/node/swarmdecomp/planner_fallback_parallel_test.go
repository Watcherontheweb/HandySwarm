package swarmdecomp

import (
	"context"
	"encoding/json"
	"testing"
)

type capturePlannerDispatcher struct {
	reqs []UnitDispatchRequest
	resp string
}

func (c *capturePlannerDispatcher) Submit(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	c.reqs = append(c.reqs, req)
	return UnitDispatchResult{
		DispatchID: req.DispatchID,
		Content:    c.resp,
	}, nil
}

func (c *capturePlannerDispatcher) Cancel(_ context.Context, _ string) error {
	return nil
}

func TestDispatcherPlannerClient_SchemaAndDisableThinking(t *testing.T) {
	wireBytes, _ := json.Marshal(plannerWirePlan{
		CoordinationMode: CoordParallel,
		StitchRule:       StitchContractVerify,
		SharedContract:   "Keep tests self-contained.",
		Units: []plannerWireUnit{
			{ID: "u1", Title: "Test a", TargetWorkerID: "w1", ItemPaths: []string{"a.go"}, MergeHint: "a"},
			{ID: "u2", Title: "Test b", TargetWorkerID: "w2", ItemPaths: []string{"b.go"}, MergeHint: "b"},
		},
	})
	disp := &capturePlannerDispatcher{
		resp: string(wireBytes),
	}
	client := NewDispatcherPlannerClient(disp, nil)
	plan, err := client.PlanDecomposition(context.Background(), PlannerRequest{
		Job: JobInput{
			JobID:     "job-schema-test",
			Objective: "Write two independent test files",
			TaskClass: TaskClass("coding"),
			Items: []InputItem{
				{Path: "a.go", Content: "package p; func A() int { return 1 }"},
				{Path: "b.go", Content: "package p; func B() int { return 2 }"},
			},
		},
		Planner: Worker{ID: "planner-1", Role: RolePlanner, Awake: true, NCtx: 32768, OutputReservation: 4096},
		Workers: []Worker{
			{ID: "w1", Role: RoleCoder, Awake: true, NCtx: 32768, OutputReservation: 4096},
			{ID: "w2", Role: RoleCoder, Awake: true, NCtx: 32768, OutputReservation: 4096},
		},
		Tuning: DefaultTuningParams(),
	})
	if err != nil {
		t.Fatalf("PlanDecomposition failed: %v", err)
	}
	if len(disp.reqs) != 1 {
		t.Fatalf("expected 1 dispatch attempt, got %d", len(disp.reqs))
	}
	if !disp.reqs[0].DisableThinking {
		t.Fatalf("expected primary planner attempt to set DisableThinking=true")
	}
	if len(disp.reqs[0].ResponseSchema) == 0 {
		t.Fatalf("expected primary planner attempt to set ResponseSchema")
	}
	if plan.UsedFallback {
		t.Fatalf("expected UsedFallback=false")
	}
	if len(plan.Units) != 2 || plan.Units[0].TargetWorkerID != "w1" || plan.Units[1].TargetWorkerID != "w2" {
		t.Fatalf("unexpected units: %+v", plan.Units)
	}
	if plan.Units[0].Payload == "" || plan.Units[1].Payload == "" {
		t.Fatalf("expected payloads to be materialized from Job.Items without echoing in planner JSON")
	}
}

func TestFallbackDecompose_SpreadsIndependentItemsInParallel(t *testing.T) {
	job := JobInput{
		JobID:          "job-fb-parallel",
		Objective:      "Test two independent files",
		TaskClass:      TaskClass("coding"),
		ForceDecompose: true,
		Items: []InputItem{
			{Path: "pkg/a.go", Content: "package p; func A() int { return 1 }"},
			{Path: "pkg/b.go", Content: "package p; func B() int { return 2 }"},
		},
	}
	workers := []Worker{
		{ID: "planner-a", Role: RolePlanner, Awake: true, NCtx: 32768, OutputReservation: 4096},
		{ID: "coder-1", Role: RoleCoder, Awake: true, NCtx: 32768, OutputReservation: 4096},
		{ID: "coder-2", Role: RoleCoder, Awake: true, NCtx: 32768, OutputReservation: 4096},
	}
	tuning := DefaultTuningParams()
	tuning.CoordinationMode = CoordStaged

	plan, err := Decompose(context.Background(), job, workers, PoolConfig{}, tuning, nil)
	if err != nil {
		t.Fatalf("Decompose fallback failed: %v", err)
	}
	if !plan.UsedFallback {
		t.Fatalf("expected UsedFallback=true when planner client is nil")
	}
	if len(plan.Units) != 2 {
		t.Fatalf("expected 2 units, got %d", len(plan.Units))
	}
	if plan.Units[0].TargetWorkerID == plan.Units[1].TargetWorkerID {
		t.Fatalf("expected distinct target workers for independent items, both got %q", plan.Units[0].TargetWorkerID)
	}
	if len(plan.Units[0].DependsOn) != 0 || len(plan.Units[1].DependsOn) != 0 {
		t.Fatalf("expected empty DependsOn for independent items, got u0=%v u1=%v", plan.Units[0].DependsOn, plan.Units[1].DependsOn)
	}
	if plan.CoordinationMode != CoordParallel {
		t.Fatalf("expected CoordinationMode=parallel, got %q", plan.CoordinationMode)
	}
}
