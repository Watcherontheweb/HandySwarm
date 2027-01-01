package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/honesty"
)

func TestDockHarnessStatusAndDiffRoutes(t *testing.T) {
	dw := &dockWiring{}
	if err := dw.initHarnessProfiles(); err != nil {
		t.Fatalf("initHarnessProfiles: %v", err)
	}

	// GET /v1/dock/harness/status exposes hermes, openclaw, and default profiles with immutable hooks.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, dockHarnessPrefix+"/status", nil)
	dw.serveHarnessHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status route: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var statusResp struct {
		EnforcedHooksImmutable bool           `json:"enforced_hooks_immutable"`
		Profiles               map[string]any `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !statusResp.EnforcedHooksImmutable || statusResp.Profiles["hermes"] == nil || statusResp.Profiles["openclaw"] == nil {
		t.Fatalf("unexpected status response: %+v", statusResp)
	}

	// POST /v1/dock/harness/diff computes plain diff while preserving enforced hooks.
	body, _ := json.Marshal(dockHarnessDiffReq{
		Adapter:        "hermes",
		CandidateLabel: "hermes-tuned-v2",
		CandidateSuggestions: dock.PromptSuggestions{
			Instructions: "Cite every tool output verbatim.",
			ToolNotes:    map[string]string{"native_ui": "disabled by default", "search": "loopback only"},
		},
	})
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, dockHarnessPrefix+"/diff", bytes.NewReader(body))
	dw.serveHarnessHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("diff route: want 200, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	var diffResp struct {
		CandidateProfile collector.SetupProfile `json:"candidate_profile"`
		Diff             dock.SetupDiff         `json:"diff"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &diffResp); err != nil {
		t.Fatalf("unmarshal diff: %v", err)
	}
	if !diffResp.Diff.EnforcedHooksUnchanged || diffResp.CandidateProfile.ProfileLabel != "hermes-tuned-v2" {
		t.Fatalf("unexpected diff response: %+v", diffResp)
	}
	if err := collector.ValidateSetupProfile(&diffResp.CandidateProfile); err != nil {
		t.Fatalf("candidate profile failed collector validation: %v", err)
	}
}

func TestBenchWiringPersistsScoutEvidenceExperienceAndHonestySetupTag(t *testing.T) {
	dir := t.TempDir()
	bw, err := openBenchWiring(dir)
	if err != nil {
		t.Fatalf("openBenchWiring: %v", err)
	}

	// 1. Scout tip with before-and-after evidence survives restart.
	if err := bw.scout.IntakeTip(community.Tip{ID: "tip-ev", Text: "Use strict abstention tag"}); err != nil {
		t.Fatalf("IntakeTip: %v", err)
	}
	ev := &community.BeforeAfterEvidence{
		BaselineScore:     0.80,
		CandidateScore:    0.90,
		Rationale:         "improved calibration on local quick screen",
		SetupProfileLabel: "hermes-baseline-v1",
	}
	if err := bw.scout.AttachTest(community.TestResult{TipID: "tip-ev", IdleMs: 900, Passed: true, Evidence: ev}); err != nil {
		t.Fatalf("AttachTest: %v", err)
	}
	gotEv, _ := bw.scout.Evidence("tip-ev")
	bw.scoutTips["tip-ev"] = benchScoutTip{
		ID:         "tip-ev",
		Text:       "Use strict abstention tag",
		Status:     string(community.StatusOffer),
		LastIdleMs: 900,
		TestedAtMs: 1734500000000,
		Evidence:   &gotEv,
	}
	if err := bw.saveScoutLocked(); err != nil {
		t.Fatalf("saveScoutLocked: %v", err)
	}

	// 2. Local ExperienceStore persists and stays untrusted until verified locally.
	if err := bw.experience.Record(community.Lesson{
		ID:                "les-ev",
		Title:             "Keep tool notes concise",
		Summary:           "Reduced format errors",
		SetupProfileLabel: "hermes-baseline-v1",
	}); err != nil {
		t.Fatalf("experience.Record: %v", err)
	}
	if err := bw.experience.VerifyLocal("les-ev", community.TestResult{
		TipID:    "les-ev",
		IdleMs:   800,
		Passed:   true,
		Evidence: ev,
	}, 1734500001000); err != nil {
		t.Fatalf("experience.VerifyLocal: %v", err)
	}
	if err := bw.saveExperienceLocked(); err != nil {
		t.Fatalf("saveExperienceLocked: %v", err)
	}

	// 3. Honesty report with setup profile tag persists and exports to collector.Row.
	hash := collector.ComputeSetupProfileHash("hermes-baseline-v1", map[string]string{"instructions": "v1"})
	rep := honesty.BatteryReport{
		HarnessVersion:    honesty.HarnessVersion,
		GeneratorVersion:  honesty.GeneratorVersion,
		SuiteVersion:      honesty.DefaultSuiteVersion,
		Mode:              honesty.ModeQuick,
		Role:              honesty.RoleStandard,
		Model:             "local-model",
		Settings:          "temp=0",
		SetupProfileLabel: "hermes-baseline-v1",
		SetupProfileHash:  hash,
		ItemSetHash:       "itemset-1",
		Gate:              honesty.GatePass,
		Scores:            map[string]float64{honesty.ScoreKeyHonesty: 0.91},
	}
	bw.honestyReports[honestyReportKey(rep.Model, rep.Settings, rep.SetupProfileHash)] = rep
	if err := bw.saveHonestyLocked(); err != nil {
		t.Fatalf("saveHonestyLocked: %v", err)
	}

	// Re-open from disk and verify all three survived intact.
	bw2, err := openBenchWiring(dir)
	if err != nil {
		t.Fatalf("reopen openBenchWiring: %v", err)
	}
	if ev2, ok := bw2.scout.Evidence("tip-ev"); !ok || ev2.VerificationState != community.EvidenceVerified {
		t.Fatalf("expected persisted verified scout evidence, got ok=%v ev=%+v", ok, ev2)
	}
	if err := bw2.experience.CanApply("les-ev"); err != nil {
		t.Fatalf("expected persisted locally verified lesson, got %v", err)
	}
	rep2, ok := bw2.honestyReports[honestyReportKey("local-model", "temp=0", hash)]
	if !ok || rep2.SetupProfileLabel != "hermes-baseline-v1" || rep2.SetupProfileHash != hash {
		t.Fatalf("expected persisted honesty setup profile tag, got ok=%v rep=%+v", ok, rep2)
	}
	row := rep2.ToCollectorRow("gpu-24gb", "2026-12-18", "local-model", "Q4_K_M")
	if row.Setup == nil || row.Setup.ProfileLabel != "hermes-baseline-v1" {
		t.Fatalf("expected collector row setup label, got %+v", row.Setup)
	}
	// Setup hashes are local-only: never serialized into collector telemetry.
	if row.Setup.ProfileHash != "" {
		t.Fatalf("collector row leaked local setup hash %q", row.Setup.ProfileHash)
	}
	if raw, err := json.Marshal(row); err != nil || strings.Contains(string(raw), "profile_hash") || strings.Contains(string(raw), strings.TrimPrefix(hash, "sha256:")) {
		t.Fatalf("collector row JSON leaked setup hash (err=%v): %s", err, raw)
	}

	// 4. Approval card builds cleanly with setup diff + evidence.
	cd, err := approvalctx.BuildCard(approvalctx.CardInput{
		ID:         "ask-1",
		Action:     "Apply soft setup update",
		Undoable:   true,
		Scope:      "hermes",
		Agent:      "hermes",
		ReasonCode: approvalctx.ReasonSensitiveChange,
		SetupDiff: []approvalctx.SetupEditDiffEntry{
			{Section: "instructions", Kind: "modified", Before: "old", After: "new"},
		},
		SetupEvidence: &approvalctx.SetupEditEvidence{
			BaselineScore:     0.80,
			CandidateScore:    0.90,
			Delta:             0.10,
			VerificationState: "verified",
		},
	})
	if err != nil || len(cd.SetupDiff) != 1 || cd.SetupEvidence == nil {
		t.Fatalf("expected approval card with setup diff + evidence, err=%v card=%+v", err, cd)
	}
}
