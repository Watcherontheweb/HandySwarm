package swarmdecomp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRefiner_AdaptsPersistsAndRollsBack(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenRefiner(dir)
	if err != nil {
		t.Fatalf("OpenRefiner failed: %v", err)
	}

	base := r.ParamsFor(TaskCode, "large-1m-w2")
	if base != DefaultTuningParams() {
		t.Fatalf("expected default baseline, got %+v", base)
	}

	// 1. Truncation lowers WholeJobUtilization.
	p1, ev1, err := r.RecordOutcome(OutcomeSignal{
		RunID: "run-1", TaskClass: TaskCode, SwarmProfile: "large-1m-w2",
		UnitCount: 3, Truncations: 1, CompletedCleanly: false,
	})
	if err != nil || ev1 == nil {
		t.Fatalf("expected tuning event on truncation, err=%v ev=%v", err, ev1)
	}
	if p1.WholeJobUtilization >= base.WholeJobUtilization {
		t.Fatalf("expected WholeJobUtilization to decrease, before=%.2f after=%.2f", base.WholeJobUtilization, p1.WholeJobUtilization)
	}

	// 2. Seam mismatches + contradictions increase overlap/contract and escalate coordination & stitch rule.
	p2, ev2, err := r.RecordOutcome(OutcomeSignal{
		RunID: "run-2", TaskClass: TaskCode, SwarmProfile: "large-1m-w2",
		UnitCount: 4, SeamMismatches: 2, Contradictions: 1, CompletedCleanly: false,
	})
	if err != nil || ev2 == nil {
		t.Fatalf("expected tuning event on seam/contradiction, err=%v ev=%v", err, ev2)
	}
	if p2.OverlapLines <= p1.OverlapLines {
		t.Fatalf("expected OverlapLines to increase, before=%d after=%d", p1.OverlapLines, p2.OverlapLines)
	}
	if p2.CoordinationMode != CoordStaged {
		t.Fatalf("expected CoordinationMode escalated to staged, got %s", p2.CoordinationMode)
	}
	if p2.StitchRule != StitchOverlapDedup {
		t.Fatalf("expected StitchRule escalated to overlap_dedup, got %s", p2.StitchRule)
	}

	// 3. Reload from disk and verify full state & history persisted atomically.
	if err := r.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	r2, err := OpenRefiner(dir)
	if err != nil {
		t.Fatalf("reopen OpenRefiner failed: %v", err)
	}
	defer func() { _ = r2.Close() }()

	reloaded := r2.ParamsFor(TaskCode, "large-1m-w2")
	if reloaded != p2 {
		t.Fatalf("reloaded params mismatch: got %+v want %+v", reloaded, p2)
	}
	if len(r2.History()) != 2 {
		t.Fatalf("expected 2 history events, got %d", len(r2.History()))
	}

	// 4. Rollback to v1 restores exact p1 and logs rollback event v3.
	rb, rbEv, err := r2.RollbackTo(TaskCode, "large-1m-w2", ev1.Version)
	if err != nil {
		t.Fatalf("RollbackTo v1 failed: %v", err)
	}
	if rb != p1 {
		t.Fatalf("rollback params mismatch: got %+v want %+v", rb, p1)
	}
	if rbEv.Version != 3 {
		t.Fatalf("expected rollback event version 3, got %d", rbEv.Version)
	}

	// 5. ResetToBaseline restores DefaultTuningParams().
	reset, _, err := r2.ResetToBaseline(TaskCode, "large-1m-w2")
	if err != nil {
		t.Fatalf("ResetToBaseline failed: %v", err)
	}
	if reset != DefaultTuningParams() {
		t.Fatalf("expected baseline after reset, got %+v", reset)
	}
}

func TestRefiner_CleanStreakRecoveryAndHardBounds(t *testing.T) {
	r, err := OpenRefiner("")
	if err != nil {
		t.Fatalf("OpenRefiner in-memory failed: %v", err)
	}

	// Drive utilization down to hard floor with repeated truncations.
	for i := 0; i < 20; i++ {
		p, _, err := r.RecordOutcome(OutcomeSignal{
			TaskClass: TaskProse, SwarmProfile: "small-32k-w1",
			Truncations: 2, SeamMismatches: 2, CompletedCleanly: false,
		})
		if err != nil {
			t.Fatalf("RecordOutcome failed: %v", err)
		}
		if p.WholeJobUtilization < MinWholeJobUtilization {
			t.Fatalf("violated MinWholeJobUtilization: %.2f", p.WholeJobUtilization)
		}
		if p.OverlapLines > MaxOverlapLines {
			t.Fatalf("violated MaxOverlapLines: %d", p.OverlapLines)
		}
	}

	floorParams := r.ParamsFor(TaskProse, "small-32k-w1")
	// 3 consecutive clean runs gently recover utilization and trim overlap.
	for i := 0; i < 3; i++ {
		_, _, err := r.RecordOutcome(OutcomeSignal{
			TaskClass: TaskProse, SwarmProfile: "small-32k-w1",
			CompletedCleanly: true,
		})
		if err != nil {
			t.Fatalf("clean run failed: %v", err)
		}
	}
	recovered := r.ParamsFor(TaskProse, "small-32k-w1")
	if recovered.WholeJobUtilization <= floorParams.WholeJobUtilization {
		t.Fatalf("expected utilization recovery after 3 clean runs: before=%.2f after=%.2f",
			floorParams.WholeJobUtilization, recovered.WholeJobUtilization)
	}
	if recovered.OverlapLines >= floorParams.OverlapLines {
		t.Fatalf("expected overlap trim after 3 clean runs: before=%d after=%d",
			floorParams.OverlapLines, recovered.OverlapLines)
	}
}

func TestRefiner_SafetyInvariantsStrictlyLocked(t *testing.T) {
	r, err := OpenRefiner("")
	if err != nil {
		t.Fatalf("OpenRefiner failed: %v", err)
	}
	inv := r.Invariants()
	inv.PrivacyRedactionLocked = false
	if err := r.AttemptMutateInvariants(inv); err == nil {
		t.Fatalf("expected error attempting to disable PrivacyRedactionLocked")
	}

	// Tampered on-disk state with disabled safety invariant must fail closed on load.
	dir := t.TempDir()
	tampered := `{"invariants":{"enforce_context_ceiling":false,"fail_closed_validation":true,"privacy_redaction_locked":true,"authority_boundary_locked":true},"version":1,"profiles":{}}`
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered state: %v", err)
	}
	if _, err := OpenRefiner(dir); err == nil {
		t.Fatalf("expected OpenRefiner to fail closed on tampered safety invariants")
	}
}
