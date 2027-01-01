package swarmdecomp

import (
	"context"
	"strings"
	"testing"
)

// TestCompactHandoffCheckerFallbackReadsPlain checks that a checker model on
// the normal-English fallback list receives the plain-English rendering, while
// the raw compact replies stay in the job record.
func TestCompactHandoffCheckerFallbackReadsPlain(t *testing.T) {
	var checkerPrompt string
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			checkerPrompt = req.Prompt
			return UnitDispatchResult{Content: `{"verdict": "approved", "reason": "ok"}`}, nil
		}
		return UnitDispatchResult{Content: "RESULT: done " + req.UnitID + "\nEVIDENCE: a.md\nRISKS: none\nOPEN QUESTIONS: none", FinishReason: "stop"}, nil
	}}
	jr, ws := proseJobFixture(t, disp)
	req := proseRequest("job-checker-fallback", "compact")
	req.HandoffNormalModels = []string{ws[2].Model}
	st, err := jr.StartJob(context.Background(), req)
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, _ := jr.WaitJob(context.Background(), st.JobID)
	if fin.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s: %s", fin.Status, fin.Error)
	}
	if strings.Contains(checkerPrompt, "RESULT:") || !strings.Contains(checkerPrompt, "Result: done") {
		t.Fatalf("fallback checker should read plain English:\n%s", checkerPrompt)
	}
	if !strings.Contains(fin.Recombine.MergedText, "RESULT:") {
		t.Fatalf("raw merged text should be kept")
	}
	checkerRaw := false
	for _, h := range fin.Handoffs {
		if h.Stage == "checker" && strings.Contains(h.Raw, "verdict") {
			checkerRaw = true
		}
	}
	if !checkerRaw {
		t.Fatalf("raw checker reply should be kept: %+v", fin.Handoffs)
	}
}

// TestCompactHandoffCodingPromptsUnchanged checks that coding units keep the
// exact file-block format even when compact handoffs are requested.
func TestCompactHandoffCodingPromptsUnchanged(t *testing.T) {
	req := ChunkedJobRequest{Objective: "o", PassCondition: "p"}
	plan := DecompositionPlan{SharedContract: "c"}
	unit := WorkUnit{ID: "unit-1", Title: "t", Payload: "code payload"}
	sys, usr := buildUnitPrompts(req, plan, unit, []string{"a.go"}, true, "")
	if strings.Contains(sys, "Handoff style: compact") {
		t.Fatalf("coding prompt must not change")
	}
	if !strings.Contains(usr, "code payload") || !strings.Contains(sys, "<<<FILE:") {
		t.Fatalf("coding prompt lost its format")
	}
}
