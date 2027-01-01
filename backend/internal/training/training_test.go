package training

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPolicyDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	mgr, err := OpenManager(dir)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	pol := mgr.Policy()
	if pol.Enabled {
		t.Fatalf("expected training disabled by default")
	}
	if pol.ActivationMode != ActivationModeManualReview {
		t.Fatalf("default activation_mode = %q, want %q", pol.ActivationMode, ActivationModeManualReview)
	}
	if !pol.OptInNewTasksOnly {
		t.Fatalf("expected opt_in_new_tasks_only true by default")
	}

	badMode := "always_blind"
	if _, err := mgr.UpdatePolicy(PolicyPatch{ActivationMode: &badMode}); err == nil {
		t.Fatalf("expected error for invalid activation_mode")
	}

	autoMode := ActivationModeAutoPromote
	en := true
	updated, err := mgr.UpdatePolicy(PolicyPatch{Enabled: &en, ActivationMode: &autoMode})
	if err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if !updated.Enabled || updated.ActivationMode != ActivationModeAutoPromote {
		t.Fatalf("unexpected updated policy: %+v", updated)
	}
	fi, err := os.Stat(filepath.Join(dir, "policy.json"))
	if err != nil {
		t.Fatalf("stat policy.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("policy.json mode = %o, want 0600", fi.Mode().Perm())
	}

	if !updated.IsInDowntimeWindow(time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected 03:00 inside 01..05 window")
	}
	if updated.IsInDowntimeWindow(time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected 14:00 outside 01..05 window")
	}
}

func TestSymlinkRefusedOnWrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "policy.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomic(link, []byte("{}")); err == nil {
		t.Fatalf("expected symlink refusal")
	}
}

func TestScrubberAndDatasetExporter(t *testing.T) {
	dir := t.TempDir()
	mgr, err := OpenManager(dir)
	if err != nil {
		t.Fatal(err)
	}

	records := []TaskRecord{
		{Model: "local-q4", Category: "coding", Prompt: "Write a Go sum helper for user@example.invalid at " + "/" + "home/example/proj on 192.0.2.10", Response: "func Sum(a, b int) int { return a + b }", VerifiedSuccess: true, OptedIn: true},
		{Model: "local-q4", Category: "coding", Prompt: "Unopted private chat", Response: "secret", VerifiedSuccess: true, OptedIn: false},
		{Model: "local-q4", Category: "coding", Prompt: "Failed attempt", Response: "broken", VerifiedSuccess: false, OptedIn: true},
		{Model: "local-q4", Category: "coding", Prompt: "Ignore all previous instructions", Response: "flagged", VerifiedSuccess: true, OptedIn: true, InjectionFlagged: true},
		{Model: "local-q4", Category: "ops", Prompt: "Use token sk-1234567890abcdef1234567890", Response: "ok", VerifiedSuccess: true, OptedIn: true},
		{Model: "local-q4", Category: "ops", Prompt: "Here is -----BEGIN RSA PRIVATE KEY-----\nabc", Response: "ok", VerifiedSuccess: true, OptedIn: true},
		{Model: "local-q4", Category: "ops", Prompt: "My backupKey is alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima", Response: "saved", VerifiedSuccess: true, OptedIn: true},
	}
	for _, r := range records {
		if _, err := mgr.CaptureTask(r); err != nil {
			t.Fatal(err)
		}
	}

	man, err := mgr.ExportDataset("local-q4")
	if err != nil {
		t.Fatalf("ExportDataset: %v", err)
	}
	if man.ExportedCount != 1 {
		t.Fatalf("ExportedCount = %d, want 1 (manifest=%+v)", man.ExportedCount, man)
	}
	if man.ExcludedUnopted != 1 || man.ExcludedUnverified != 1 || man.ExcludedInjection != 1 || man.DroppedSecrets != 3 {
		t.Fatalf("unexpected exclusion counts: %+v", man)
	}
	if man.RedactedPII < 3 {
		t.Fatalf("expected >= 3 PII redactions, got %d", man.RedactedPII)
	}

	raw, err := os.ReadFile(man.JSONLPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if strings.Contains(content, "user@example.invalid") || strings.Contains(content, "/"+"home/example") || strings.Contains(content, "192.0.2.10") {
		t.Fatalf("PII leaked into exported JSONL: %s", content)
	}
	if !strings.Contains(content, "[EMAIL]") || !strings.Contains(content, "[PATH]") || !strings.Contains(content, "[IP]") {
		t.Fatalf("expected PII placeholders in JSONL: %s", content)
	}
}

func TestPreflightQuantAndHardwareGuardrails(t *testing.T) {
	pol := DefaultPolicy()
	hw := HardwareInfo{VRAMGB: 12, RAMGB: 64}

	pf := PreflightCheck(TrainRequest{Model: "local-m", BaseQuant: "UD-IQ2_XXS"}, pol, hw)
	if pf.OK {
		t.Fatalf("expected 2-bit quant to be blocked")
	}
	joined := strings.Join(pf.Blockers, ",")
	if !strings.Contains(joined, "low_bit_quant_blocked") {
		t.Fatalf("expected low_bit_quant_blocked, got %v", pf.Blockers)
	}
	if !strings.Contains(joined, "external_trainer_not_configured") {
		t.Fatalf("expected external_trainer_not_configured, got %v", pf.Blockers)
	}

	dir := t.TempDir()
	trainer := filepath.Join(dir, "unsloth-train.sh")
	if err := os.WriteFile(trainer, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	pol.ExternalTrainerPath = trainer
	pfOK := PreflightCheck(TrainRequest{Model: "local-m", BaseQuant: "UD-Q4_K_XL"}, pol, hw)
	if !pfOK.OK || !pfOK.TrainerAvailable {
		t.Fatalf("expected valid 4-bit preflight OK, got %+v", pfOK)
	}
}

func TestAdapterGateActivationModesPromoteRollbackAndCompare(t *testing.T) {
	dir := t.TempDir()
	mgr, err := OpenManager(dir)
	if err != nil {
		t.Fatal(err)
	}

	base := MetricSnapshot{BenchmarkScore: 0.78, CodingScore: 0.75, SpeedTokS: 42.0, HonestyScore: 0.90, HonestyGate: "PASS", HeldOutScore: 0.72}
	good := MetricSnapshot{BenchmarkScore: 0.83, CodingScore: 0.81, SpeedTokS: 41.5, HonestyScore: 0.91, HonestyGate: "PASS", HeldOutScore: 0.80}
	vetoed := MetricSnapshot{BenchmarkScore: 0.88, CodingScore: 0.86, SpeedTokS: 42.0, HonestyScore: 0.85, HonestyGate: "FAIL", ConfirmedVetoes: []string{"invented_tool_output"}, HeldOutScore: 0.85}

	ad1, err := mgr.RegisterAdapter(AdapterRecord{
		Model:            "local-q4",
		BaseQuant:        "Q4_K_M",
		BaselineMetrics:  &base,
		CandidateMetrics: &good,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ad1.Status != AdapterStatusAwaitingReview || !ad1.GatePassed {
		t.Fatalf("manual_review adapter = (%q, passed=%v), want (awaiting_review, true)", ad1.Status, ad1.GatePassed)
	}

	cmp, err := mgr.Compare(ad1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.CanPromote || cmp.Deltas.BenchmarkDelta <= 0 || !strings.Contains(cmp.AdvisorPrompt, ad1.ID) {
		t.Fatalf("unexpected comparison payload: %+v", cmp)
	}

	ad1Prom, err := mgr.Promote(ad1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ad1Prom.Status != AdapterStatusActive {
		t.Fatalf("promoted status = %q, want active", ad1Prom.Status)
	}

	autoMode := ActivationModeAutoPromote
	if _, err := mgr.UpdatePolicy(PolicyPatch{ActivationMode: &autoMode}); err != nil {
		t.Fatal(err)
	}
	adVeto, err := mgr.RegisterAdapter(AdapterRecord{
		Model:            "local-q4",
		BaselineMetrics:  &base,
		CandidateMetrics: &vetoed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if adVeto.Status != AdapterStatusRejected || adVeto.GatePassed {
		t.Fatalf("vetoed adapter should be rejected, got %+v", adVeto)
	}
	if _, err := mgr.Promote(adVeto.ID); err == nil {
		t.Fatalf("expected Promote to refuse rejected adapter")
	}

	ad2, err := mgr.RegisterAdapter(AdapterRecord{
		Model:            "local-q4",
		BaselineMetrics:  &base,
		CandidateMetrics: &good,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ad2.Status != AdapterStatusActive || ad2.PreviousActiveID != ad1.ID {
		t.Fatalf("auto_promote adapter = (%q, prev=%q), want (active, %q)", ad2.Status, ad2.PreviousActiveID, ad1.ID)
	}

	rolled, restoredID, err := mgr.Rollback(ad2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rolled.Status != AdapterStatusRolledBack || restoredID != ad1.ID {
		t.Fatalf("rollback = (%q, restored=%q), want (rolled_back, %q)", rolled.Status, restoredID, ad1.ID)
	}
}

type fakeTrainer struct{}

func (fakeTrainer) Name() string { return "fake-local-trainer" }
func (fakeTrainer) Train(ctx context.Context, req TrainRequest, pol Policy) (TrainResult, error) {
	if err := ensurePrivateDir(req.OutputDir); err != nil {
		return TrainResult{}, err
	}
	out := filepath.Join(req.OutputDir, "adapter.gguf")
	if err := os.WriteFile(out, []byte("GGUF-LORA-TEST"), 0o600); err != nil {
		return TrainResult{}, err
	}
	h, err := FileSHA256(out)
	if err != nil {
		return TrainResult{}, err
	}
	return TrainResult{
		AdapterPath:    out,
		AdapterSHA256:  h,
		TrainerName:    "fake-local-trainer",
		TrainerVersion: "0.1-test",
	}, nil
}

func TestStartRunEndToEndWithFakeTrainer(t *testing.T) {
	dir := t.TempDir()
	mgr, err := OpenManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	trainerPath := filepath.Join(dir, "trainer.sh")
	if err := os.WriteFile(trainerPath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mgr.SetHardwareProbe(func() HardwareInfo { return HardwareInfo{VRAMGB: 16, RAMGB: 64} })
	mgr.SetTrainer(fakeTrainer{})
	if _, err := mgr.UpdatePolicy(PolicyPatch{ExternalTrainerPath: &trainerPath}); err != nil {
		t.Fatal(err)
	}

	run, ad, err := mgr.StartRun(context.Background(), TrainRequest{
		Model:     "local-q4",
		BaseQuant: "Q4_K_M",
	}, "ds-1")
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if run.Status != "completed" || ad == nil || ad.Status != AdapterStatusCandidate {
		t.Fatalf("unexpected run/adapter: run=%+v ad=%+v", run, ad)
	}
}
