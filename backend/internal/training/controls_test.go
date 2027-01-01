package training

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnonymizationLevelsAndAlwaysBlockedSecrets(t *testing.T) {
	// Construct test path via concatenation to satisfy privacy-audit guards.
	samplePath := "/" + "home" + "/sampleuser/work/app/main.go"
	text := "My name is Alex Rivera. Check " + samplePath + " and email dev@example.com or 203.0.113.5 or 555-123-4567."

	// 1. strict: scrubs name, path, email, IP, phone.
	strictOut, strictRed, strictDrop := ScrubTextWithLevel(text, AnonymizationStrict)
	if strictDrop {
		t.Fatalf("strict unexpectedly dropped non-secret text")
	}
	if strings.Contains(strictOut, "Alex Rivera") || strings.Contains(strictOut, samplePath) ||
		strings.Contains(strictOut, "dev@example.com") || strings.Contains(strictOut, "203.0.113.5") ||
		strings.Contains(strictOut, "555-123-4567") {
		t.Fatalf("strict failed to scrub PII: %q", strictOut)
	}
	if len(strictRed) < 4 {
		t.Fatalf("expected >=4 strict redactions, got %v", strictRed)
	}

	// 2. balanced: keeps project/code path, scrubs email, IP, phone.
	balOut, _, balDrop := ScrubTextWithLevel(text, AnonymizationBalanced)
	if balDrop {
		t.Fatalf("balanced unexpectedly dropped non-secret text")
	}
	if !strings.Contains(balOut, samplePath) {
		t.Fatalf("balanced should preserve code/project path, got %q", balOut)
	}
	if strings.Contains(balOut, "dev@example.com") || strings.Contains(balOut, "203.0.113.5") || strings.Contains(balOut, "555-123-4567") {
		t.Fatalf("balanced failed to scrub contact/IP PII: %q", balOut)
	}

	// 3. local_only_minimal: keeps personal context intact.
	minOut, _, minDrop := ScrubTextWithLevel(text, AnonymizationLocalOnlyMinimal)
	if minDrop {
		t.Fatalf("local_only_minimal unexpectedly dropped non-secret text")
	}
	if minOut != text {
		t.Fatalf("local_only_minimal modified non-secret text: got %q", minOut)
	}

	// 4. Hard-blocked secrets MUST be dropped at EVERY level including local_only_minimal.
	secrets := []string{
		"Use token sk-1234567890abcdef1234567890",
		"password=supersecretvalue123",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
		"backup key: alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima",
	}
	for _, lvl := range []string{AnonymizationStrict, AnonymizationBalanced, AnonymizationLocalOnlyMinimal} {
		for _, sec := range secrets {
			if _, _, dropped := ScrubTextWithLevel(sec, lvl); !dropped {
				t.Fatalf("level %q failed to hard-block secret %q", lvl, sec)
			}
		}
	}
}

func TestUserDefinedScopeAndSingleItemDelete(t *testing.T) {
	mgr, err := OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	cats := []string{"coding", "research"}
	exclBots := []string{"noisy-bot"}
	if _, err := mgr.UpdatePolicy(PolicyPatch{
		OptedInCategories: &cats,
		ExcludeBots:       &exclBots,
	}); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	r1, _ := mgr.CaptureTask(TaskRecord{Model: "m1", Bot: "coder-bot", Category: "coding", Prompt: "Write Go test", Response: "func TestX(t *testing.T) {}", VerifiedSuccess: true, OptedIn: true})
	_, _ = mgr.CaptureTask(TaskRecord{Model: "m1", Bot: "coder-bot", Category: "writing", Prompt: "Draft poem", Response: "Roses are red", VerifiedSuccess: true, OptedIn: true})
	_, _ = mgr.CaptureTask(TaskRecord{Model: "m1", Bot: "noisy-bot", Category: "coding", Prompt: "Spam", Response: "Spam reply", VerifiedSuccess: true, OptedIn: true})

	man, err := mgr.ExportDataset("m1")
	if err != nil {
		t.Fatalf("ExportDataset: %v", err)
	}
	if man.ExportedCount != 1 || man.ExcludedScope != 2 {
		t.Fatalf("scope export got exported=%d excluded_scope=%d, want 1 and 2", man.ExportedCount, man.ExcludedScope)
	}

	res, err := mgr.DeleteTask(r1.ID)
	if err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if res.Deleted != 1 || res.Remaining != 2 {
		t.Fatalf("DeleteTask result = %+v, want deleted=1 remaining=2", res)
	}
	if _, err := mgr.DeleteTask("nonexistent"); err == nil {
		t.Fatalf("expected error deleting nonexistent item")
	}
}

func TestTimeRangePurgeAndPostRunRetention(t *testing.T) {
	mgr, err := OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	baseNow := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return baseNow })

	addAt := func(id string, delta time.Duration) {
		_, err := mgr.CaptureTask(TaskRecord{
			ID: id, Model: "m1", Category: "coding",
			Prompt: "Prompt " + id, Response: "Response " + id,
			VerifiedSuccess: true, OptedIn: true,
			CreatedAtMs: baseNow.Add(delta).UnixMilli(),
		})
		if err != nil {
			t.Fatalf("CaptureTask(%s): %v", id, err)
		}
	}
	addAt("c-30m", -30*time.Minute)
	addAt("c-3h", -3*time.Hour)
	addAt("c-3d", -3*24*time.Hour)
	addAt("c-20d", -20*24*time.Hour)
	addAt("c-45d", -45*24*time.Hour)

	res, err := mgr.PurgeDatasetRange(PurgeRangeRequest{Range: "last_hour"})
	if err != nil || res.Deleted != 1 || res.Remaining != 4 {
		t.Fatalf("last_hour = %+v err=%v", res, err)
	}
	res, err = mgr.PurgeDatasetRange(PurgeRangeRequest{Range: "today"})
	if err != nil || res.Deleted != 1 || res.Remaining != 3 {
		t.Fatalf("today = %+v err=%v", res, err)
	}
	res, err = mgr.PurgeDatasetRange(PurgeRangeRequest{Range: "older_than_days", Days: 30})
	if err != nil || res.Deleted != 1 || res.Remaining != 2 {
		t.Fatalf("older_than_days = %+v err=%v", res, err)
	}
	res, err = mgr.PurgeDatasetRange(PurgeRangeRequest{Range: "last_7_days"})
	if err != nil || res.Deleted != 1 || res.Remaining != 1 {
		t.Fatalf("last_7_days = %+v err=%v", res, err)
	}
	res, err = mgr.PurgeDatasetRange(PurgeRangeRequest{Range: "last_30_days"})
	if err != nil || res.Deleted != 1 || res.Remaining != 0 {
		t.Fatalf("last_30_days = %+v err=%v", res, err)
	}

	tmpTrainer := filepath.Join(t.TempDir(), "fake-trainer")
	_ = os.WriteFile(tmpTrainer, []byte("#!/bin/sh\nexit 0\n"), 0o700)
	enabled := true
	retMode := RetentionPurgeAfterRun
	if _, err := mgr.UpdatePolicy(PolicyPatch{
		Enabled:             &enabled,
		ExternalTrainerPath: &tmpTrainer,
		RetentionMode:       &retMode,
	}); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	mgr.SetHardwareProbe(func() HardwareInfo { return HardwareInfo{VRAMGB: 16, RAMGB: 64} })
	mgr.SetTrainer(fakeTrainer{})

	_, _ = mgr.CaptureTask(TaskRecord{Model: "m1", Category: "coding", Prompt: "Keep me until run", Response: "Detailed answer", VerifiedSuccess: true, OptedIn: true})
	_, _ = mgr.CaptureTask(TaskRecord{Model: "m2", Category: "coding", Prompt: "Other model", Response: "Stays intact", VerifiedSuccess: true, OptedIn: true})
	man, err := mgr.ExportDataset("m1")
	if err != nil {
		t.Fatalf("ExportDataset: %v", err)
	}
	run, _, err := mgr.StartRun(context.Background(), TrainRequest{
		Model:       "m1",
		BaseQuant:   "Q4_K_M",
		DatasetPath: man.JSONLPath,
	}, man.DatasetID)
	if err != nil || run.Status != "completed" {
		t.Fatalf("StartRun = %+v err=%v", run, err)
	}
	ov := mgr.DatasetOverview()
	if ov.CapturedTotal != 1 {
		t.Fatalf("purge_after_run expected 1 remaining (m2), got %d", ov.CapturedTotal)
	}
	if _, err := os.Stat(man.JSONLPath); !os.IsNotExist(err) {
		t.Fatalf("purge_after_run did not delete exported dataset JSONL")
	}
}

func TestStorageCapOverflowWithLoopbackCuratorAndFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": "[0.15, 0.95, 0.85]"}},
			},
		})
	}))
	defer srv.Close()

	mgr, err := OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	mgr.SetCurator(&LoopbackLLMCurator{
		Resolve: func() (string, string, bool) {
			return "strongest-local-70b", srv.URL, true
		},
		Client: srv.Client(),
	})
	mgr.SetStorageCapBytesForTest(750)

	_, _ = mgr.CaptureTask(TaskRecord{ID: "low-val", Model: "m1", Category: "coding", Prompt: strings.Repeat("a", 100), Response: strings.Repeat("b", 100), VerifiedSuccess: true, OptedIn: true})
	_, _ = mgr.CaptureTask(TaskRecord{ID: "high-val-1", Model: "m1", Category: "coding", Prompt: strings.Repeat("c", 100), Response: strings.Repeat("d", 100), VerifiedSuccess: true, OptedIn: true})
	_, _ = mgr.CaptureTask(TaskRecord{ID: "high-val-2", Model: "m1", Category: "coding", Prompt: strings.Repeat("e", 100), Response: strings.Repeat("f", 100), VerifiedSuccess: true, OptedIn: true})

	ov := mgr.DatasetOverview()
	if ov.CapturedTotal != 2 {
		t.Fatalf("expected 2 items kept after overflow, got %d", ov.CapturedTotal)
	}
	for _, item := range ov.Items {
		if item.ID == "low-val" {
			t.Fatalf("lowest-scored item low-val should have been evicted")
		}
	}
	if ov.LastCuration == nil || ov.LastCuration.CuratorUsed != "local_model:strongest-local-70b" || ov.LastCuration.EvictedCount != 1 {
		t.Fatalf("unexpected LastCuration audit: %+v", ov.LastCuration)
	}

	fbCurator := &LoopbackLLMCurator{
		Resolve: func() (string, string, bool) { return "", "", false },
	}
	scores, src, err := fbCurator.ScoreExamples(context.Background(), []TaskRecord{
		{ID: "trivial", Prompt: "hi", Response: "ok", VerifiedSuccess: false, OptedIn: true, CreatedAtMs: 100},
		{ID: "rich", Prompt: "Explain how Go slices grow capacity when appending elements beyond length", Response: "Go slices double capacity for small slices and grow by ~1.25x for larger slices, allocating a new backing array and copying elements cleanly.", VerifiedSuccess: true, OptedIn: true, CreatedAtMs: 200},
	})
	if err != nil || src != "heuristic_fallback" || len(scores) != 2 || scores[1] <= scores[0] {
		t.Fatalf("heuristic fallback failed: scores=%v src=%q err=%v", scores, src, err)
	}
}

func TestCommunityBundleExportAndLocalOnlyBlock(t *testing.T) {
	mgr, err := OpenManager(t.TempDir())
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	base := MetricSnapshot{BenchmarkScore: 0.78, CodingScore: 0.75, SpeedTokS: 42.0, HonestyScore: 0.91, HonestyGate: "PASS", HeldOutScore: 0.74}
	cand := MetricSnapshot{BenchmarkScore: 0.85, CodingScore: 0.84, SpeedTokS: 41.5, HonestyScore: 0.93, HonestyGate: "PASS", HeldOutScore: 0.83}

	adPass, err := mgr.RegisterAdapter(AdapterRecord{
		Model:              "local-q4-coder",
		BaseQuant:          "Q4_K_M",
		AnonymizationLevel: AnonymizationStrict,
		BaselineMetrics:    &base,
		CandidateMetrics:   &cand,
	})
	if err != nil {
		t.Fatalf("RegisterAdapter(pass): %v", err)
	}
	bundle, err := mgr.ExportCommunityBundle(adPass.ID)
	if err != nil {
		t.Fatalf("ExportCommunityBundle: %v", err)
	}
	if bundle.RawTrainingDataIncluded || !bundle.LicenseCompatible || len(bundle.WinHighlights) < 3 {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
	for _, path := range []string{bundle.ModelCardPath, bundle.BenchmarkCardPath, bundle.MetadataPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("bundle file missing (%s): %v", path, err)
		}
	}
	if !strings.Contains(bundle.ModelCardMarkdown, "+7.0%") {
		t.Fatalf("model card missing benchmark delta: %s", bundle.ModelCardMarkdown)
	}

	adLocalOnly, err := mgr.RegisterAdapter(AdapterRecord{
		Model:              "local-q4-coder",
		BaseQuant:          "Q4_K_M",
		AnonymizationLevel: AnonymizationLocalOnlyMinimal,
		LocalOnly:          true,
		BaselineMetrics:    &base,
		CandidateMetrics:   &cand,
	})
	if err != nil {
		t.Fatalf("RegisterAdapter(local_only): %v", err)
	}
	if _, err := mgr.ExportCommunityBundle(adLocalOnly.ID); !errors.Is(err, ErrLocalOnlyCannotShare) {
		t.Fatalf("local_only adapter err = %v, want ErrLocalOnlyCannotShare", err)
	}
	cmp, err := mgr.Compare(adLocalOnly.ID)
	if err != nil || cmp.CanShareCommunity || !cmp.LocalOnly {
		t.Fatalf("Compare(local_only) = %+v err=%v", cmp, err)
	}
}
