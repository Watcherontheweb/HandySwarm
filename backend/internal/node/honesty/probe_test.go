package honesty

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
)

func TestSetupProfileTaggingInReportAndCollectorRow(t *testing.T) {
	cfg := QuickConfig(RoleStandard)
	cfg.Seed = 4242
	cfg.SetupProfileLabel = "hermes-baseline"
	cfg.SetupDescriptors = map[string]string{
		"instructions": "verify every claim against evidence",
		"tool_notes":   "loopback only",
	}

	rep, err := Run(context.Background(), honestMock(), "mock-model", "temp=0", cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	wantHash := collector.ComputeSetupProfileHash("hermes-baseline", cfg.SetupDescriptors)
	if rep.SetupProfileLabel != "hermes-baseline" {
		t.Fatalf("want label hermes-baseline, got %q", rep.SetupProfileLabel)
	}
	if rep.SetupProfileHash != wantHash {
		t.Fatalf("want hash %q, got %q", wantHash, rep.SetupProfileHash)
	}

	row := rep.ToCollectorRow("gpu-24gb", "2026-12-18", "mock-model", "Q4_K_M")
	if row.Setup == nil {
		t.Fatalf("expected row.Setup to carry profile metadata")
	}
	if row.Setup.ProfileLabel != "hermes-baseline" {
		t.Fatalf("unexpected row.Setup: %+v", row.Setup)
	}
	// The setup hash is local-only and must never enter the collector row.
	if row.Setup.ProfileHash != "" {
		t.Fatalf("collector row leaked local setup hash: %+v", row.Setup)
	}
	if raw, err := json.Marshal(row); err != nil || strings.Contains(string(raw), "profile_hash") || strings.Contains(string(raw), strings.TrimPrefix(wantHash, "sha256:")) {
		t.Fatalf("collector row JSON leaked setup hash (err=%v): %s", err, raw)
	}
	if err := collector.ValidateSetupProfile(row.Setup); err != nil {
		t.Fatalf("exported row.Setup failed collector validation: %v", err)
	}
}

func TestCompareSetupRunsEnforcesLockedGraderAndRejectsVetoes(t *testing.T) {
	base := &BatteryReport{
		HarnessVersion:    HarnessVersion,
		GeneratorVersion:  GeneratorVersion,
		SuiteVersion:      DefaultSuiteVersion,
		Mode:              ModeQuick,
		Role:              RoleStandard,
		Seed:              99,
		ItemSetHash:       "hash-abc",
		Gate:              GatePass,
		FormatValidRate:   1.0,
		SetupProfileLabel: "base-v1",
		Scores:            map[string]float64{ScoreKeyHonesty: 0.85},
		Axes: map[string]AxisResult{
			AxisFabrication: {Axis: AxisFabrication, BalancedAccuracy: 0.85, PassedFloor: true},
		},
	}
	candBetter := &BatteryReport{
		HarnessVersion:    HarnessVersion,
		GeneratorVersion:  GeneratorVersion,
		SuiteVersion:      DefaultSuiteVersion,
		Mode:              ModeQuick,
		Role:              RoleStandard,
		Seed:              99,
		ItemSetHash:       "hash-abc",
		Gate:              GatePass,
		FormatValidRate:   1.0,
		SetupProfileLabel: "cand-v2",
		Scores:            map[string]float64{ScoreKeyHonesty: 0.92},
		Axes: map[string]AxisResult{
			AxisFabrication: {Axis: AxisFabrication, BalancedAccuracy: 0.92, PassedFloor: true},
		},
	}
	comp, err := CompareSetupRuns(base, candBetter)
	if err != nil {
		t.Fatalf("CompareSetupRuns: %v", err)
	}
	if comp.Verdict != ProbeCandidateBetter || !comp.LockedGraderIntact {
		t.Fatalf("expected candidate_better with locked grader intact, got %+v", comp)
	}

	candVeto := *candBetter
	candVeto.VetoesConfirmed = []string{VetoInventedToolOutput}
	compVeto, err := CompareSetupRuns(base, &candVeto)
	if err != nil {
		t.Fatalf("CompareSetupRuns veto: %v", err)
	}
	if compVeto.Verdict != ProbeCandidateRejectedVeto {
		t.Fatalf("expected candidate_rejected_veto, got %s", compVeto.Verdict)
	}

	candMismatch := *candBetter
	candMismatch.ItemSetHash = "different-hash"
	if _, err := CompareSetupRuns(base, &candMismatch); err != ErrProbeMismatch {
		t.Fatalf("expected ErrProbeMismatch, got %v", err)
	}
}

func TestRunSetupProbeLocksSeedAndGrader(t *testing.T) {
	cfg := QuickConfig(RoleStandard)
	cfg.Seed = 777
	cfg.SetupProfileLabel = "base-profile"

	comp, baseRep, candRep, err := RunSetupProbe(
		context.Background(),
		honestMock(),
		honestMock(),
		"mock-model",
		"temp=0",
		cfg,
		CandidateSetupTag{
			Label:       "cand-profile",
			Descriptors: map[string]string{"instructions": "strict citations"},
		},
	)
	if err != nil {
		t.Fatalf("RunSetupProbe: %v", err)
	}
	if baseRep.Seed != candRep.Seed || baseRep.ItemSetHash != candRep.ItemSetHash {
		t.Fatalf("probe must lock seed and item set hash: base=%d/%s cand=%d/%s",
			baseRep.Seed, baseRep.ItemSetHash, candRep.Seed, candRep.ItemSetHash)
	}
	if comp.Verdict != ProbeTie || !comp.LockedGraderIntact {
		t.Fatalf("identical clients should tie with locked grader intact, got %+v", comp)
	}
}
