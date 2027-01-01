package swarmdecomp

import (
	"testing"
)

func TestInspectOutputs_DetectsTruncationsSeamsAndContradictions(t *testing.T) {
	plan := DecompositionPlan{
		JobID:          "job-det-1",
		TaskClass:      TaskCode,
		StitchRule:     StitchStrictBoundary,
		SharedContract: "Preserve `SharedContractSym` across chunks",
		Units: []WorkUnit{
			{ID: "u1", ItemPaths: []string{"app.go"}},
			{ID: "u2", ItemPaths: []string{"app.go"}},
		},
	}

	results := []UnitResult{
		{
			UnitID:       "u1",
			Content:      "func Alpha() {\n\treturn\n",
			FinishReason: "length",
			Retries:      1,
		},
		{
			UnitID:  "u2",
			Content: "}\nfunc Alpha() {}\n",
		},
	}

	rep, sig := InspectOutputs(plan, "large-1m-w2", results, 0, 0.1)
	if rep.Truncations < 1 {
		t.Fatalf("expected truncation detected, got %+v", rep)
	}
	if rep.SeamMismatches < 2 {
		t.Fatalf("expected >=2 seam mismatches (dangling brace + missing contract sym), got %+v", rep)
	}
	if rep.Contradictions < 1 {
		t.Fatalf("expected duplicate declaration contradiction, got %+v", rep)
	}
	if sig.CompletedCleanly {
		t.Fatalf("expected CompletedCleanly=false on defective outputs")
	}
}

func TestInspectOutputs_TableSchemaDriftAndCleanPass(t *testing.T) {
	plan := DecompositionPlan{
		JobID:      "job-table-det",
		TaskClass:  TaskTable,
		StitchRule: StitchTableUnion,
		Units: []WorkUnit{
			{ID: "u1", ItemPaths: []string{"data.csv"}},
			{ID: "u2", ItemPaths: []string{"data.csv"}},
		},
	}
	drifted := []UnitResult{
		{UnitID: "u1", Content: "a,b,c\n1,2,3"},
		{UnitID: "u2", Content: "a,b\n4,5"},
	}
	rep, sig := InspectOutputs(plan, "small-32k-w1", drifted, 0, 0)
	if rep.Contradictions != 1 || sig.CompletedCleanly {
		t.Fatalf("expected table schema drift contradiction, got rep=%+v sig=%+v", rep, sig)
	}

	clean := []UnitResult{
		{UnitID: "u1", Content: "a,b,c\n1,2,3", FinishReason: "stop"},
		{UnitID: "u2", Content: "a,b,c\n4,5,6", FinishReason: "stop"},
	}
	repClean, sigClean := InspectOutputs(plan, "small-32k-w1", clean, 0, 0)
	if !sigClean.CompletedCleanly || len(repClean.Findings) != 0 {
		t.Fatalf("expected clean table pass, got rep=%+v sig=%+v", repClean, sigClean)
	}
}

func TestRefiner_AntiOscillationCooldownPreventsThrashing(t *testing.T) {
	r, err := OpenRefiner("")
	if err != nil {
		t.Fatalf("OpenRefiner failed: %v", err)
	}
	pTight, _, err := r.RecordOutcome(OutcomeSignal{
		TaskClass: TaskCode, SwarmProfile: "large-1m-w2", Truncations: 1, CompletedCleanly: false,
	})
	if err != nil {
		t.Fatalf("RecordOutcome failed: %v", err)
	}
	for i := 0; i < 2; i++ {
		p, _, _ := r.RecordOutcome(OutcomeSignal{
			TaskClass: TaskCode, SwarmProfile: "large-1m-w2", CompletedCleanly: true,
		})
		if p.WholeJobUtilization != pTight.WholeJobUtilization {
			t.Fatalf("relaxed prematurely during cooldown at run %d", i+1)
		}
	}
}
