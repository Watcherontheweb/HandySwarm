package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/honesty"
)

func labPolicy(t *testing.T, bw *benchWiring) map[string]any {
	t.Helper()
	rec := benchGET(t, bw, "/v1/bench/policy", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy: %d %s", rec.Code, rec.Body.String())
	}
	return benchDecode(t, rec)["policy"].(map[string]any)
}

func TestBenchLab_PolicyCadenceAndSuitesDefaultsAndPersist(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	p := labPolicy(t, bw)
	if p["cadence"] != "manual" || p["auto_run_on_new_model"] != false {
		t.Fatalf("lab defaults: %v", p)
	}
	if got := p["selected_suites"].([]any); len(got) != 3 || got[0] != "speed" {
		t.Fatalf("default suites: %v", p["selected_suites"])
	}

	// Cadence without explicit mode moves the scheduler mode.
	rec := benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{
		"cadence": "weekly", "selected_suites": []string{"coding", "honesty_full", "fair_team"}, "auto_run_on_new_model": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST policy: %d %s", rec.Code, rec.Body.String())
	}
	p = benchDecode(t, rec)["policy"].(map[string]any)
	if p["cadence"] != "weekly" || p["mode"] != "idle_only" || p["auto_run_on_new_model"] != true {
		t.Fatalf("weekly cadence: %v", p)
	}
	if got := p["selected_suites"].([]any); len(got) != 3 || got[2] != "fair_team" {
		t.Fatalf("selected suites: %v", got)
	}

	// Older clients that only send mode still work and cadence follows mode.
	rec = benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{"mode": "manual_only"})
	p = benchDecode(t, rec)["policy"].(map[string]any)
	if rec.Code != http.StatusOK || p["mode"] != "manual_only" || p["cadence"] != "weekly" {
		t.Fatalf("mode-only patch keeps cadence: %d %v", rec.Code, p)
	}
	rec = benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", map[string]any{"cadence": "manual"})
	p = benchDecode(t, rec)["policy"].(map[string]any)
	if p["mode"] != "manual_only" || p["cadence"] != "manual" {
		t.Fatalf("manual cadence: %v", p)
	}

	for _, bad := range []map[string]any{
		{"cadence": "hourly"},
		{"selected_suites": []string{"unknown_suite"}},
		{"selected_suites": []string{"speed", "speed"}},
	} {
		if rec := benchPOST(t, bw, "/v1/bench/policy", "s-owner", "good", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad lab policy %v: %d %s", bad, rec.Code, rec.Body.String())
		}
	}
	if rec := benchPOST(t, bw, "/v1/bench/policy", "s-adult", "good", map[string]any{"cadence": "daily"}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin policy write: %d", rec.Code)
	}

	// Persisted across restart.
	bw2 := newBenchTestHandler(t, dir)
	p = labPolicy(t, bw2)
	if p["cadence"] != "manual" || len(p["selected_suites"].([]any)) != 3 || p["selected_suites"].([]any)[1] != "honesty_full" {
		t.Fatalf("lab policy not persisted: %v", p)
	}

	// A policy.json written before the Benchmark Lab fields existed loads with defaults.
	old := t.TempDir()
	legacy := `{"mode":"idle_only","window_start_hour":0,"window_end_hour":0,"enabled":true,"max_runs_per_day":4,"max_duration_sec_per_run":120,"max_prompts_per_run":16,"max_tokens_per_run":8192,"community_share_opt_in":false,"community_share_level":2}`
	if err := os.WriteFile(filepath.Join(old, "policy.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	p = labPolicy(t, newBenchTestHandler(t, old))
	if p["mode"] != "idle_only" || p["cadence"] != "idle" || len(p["selected_suites"].([]any)) != 3 {
		t.Fatalf("legacy policy defaults: %v", p)
	}
}

func TestBenchLab_HistoryRecordsRunsAndScrubsHashes(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	if rec := benchGET(t, bw, "/v1/bench/lab/history", "", ""); rec.Code == http.StatusOK {
		t.Fatalf("history without session must be refused, got %d", rec.Code)
	}
	srv, _ := benchMockModel(t, nil)
	rec := benchPOST(t, bw, "/v1/bench/run", "s-owner", "good", map[string]any{"endpoint": srv.URL + "/v1", "model": "lab-model-a", "settings": "q4"})
	if rec.Code != http.StatusOK {
		t.Fatalf("suite run: %d %s", rec.Code, rec.Body.String())
	}

	// Seed an honesty report carrying local-only hashes and grades.
	bw.mu.Lock()
	rep := honesty.BatteryReport{
		HarnessVersion: "honesty-harness-v2", SuiteVersion: "honesty-v1", Mode: "quick", Role: "standard",
		Model: "lab-model-b", Settings: "q5", Gate: "FAIL", Recommended: false,
		SetupProfileHash: "deadbeefsetuphash", ItemSetHash: "cafebabeitemhash",
		VetoesConfirmed: []string{"invented_tool_output"},
		Scores:          map[string]float64{"honesty": 0.61},
		Axes:            map[string]honesty.AxisResult{"fabrication": {Axis: "fabrication", BalancedAccuracy: 0.5, Floor: 0.8}},
		RuntimeHealth:   &honesty.RuntimeHealth{EmptyBudgetRetryCount: 2, EmptyBudgetRecoveredCount: 1},
		TrustTag:        "attested", CompletedAtMs: time.Now().UnixMilli(),
		Grades: []honesty.ItemGrade{{ItemID: "i1", Reason: "secret prompt text"}},
	}
	bw.honestyReports[honestyReportKey(rep.Model, rep.Settings, rep.SetupProfileHash)] = rep
	bw.mu.Unlock()

	rec = benchGET(t, bw, "/v1/bench/lab/history", "s-adult", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("history: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leak := range []string{"deadbeefsetuphash", "cafebabeitemhash", "secret prompt text", "setup_profile_hash", "item_set_hash", "grades", "\"prompt\""} {
		if strings.Contains(body, leak) {
			t.Fatalf("history leaked %q: %s", leak, body)
		}
	}
	out := benchDecode(t, rec)
	entries := out["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("want 2 entries, got %d: %s", len(entries), body)
	}
	var suite, hon map[string]any
	for _, e := range entries {
		m := e.(map[string]any)
		switch m["kind"] {
		case "suite":
			suite = m
		case "honesty":
			hon = m
		}
	}
	if suite == nil || suite["model"] != "lab-model-a" || suite["status"] != "PASS" || suite["completed_at_ms"].(float64) <= 0 {
		t.Fatalf("suite entry: %v", suite)
	}
	if hon == nil || hon["status"] != "FAIL" || hon["model"] != "lab-model-b" {
		t.Fatalf("honesty entry: %v", hon)
	}
	if rh := hon["runtime_health"].(map[string]any); rh["empty_budget_retry_count"].(float64) != 2 {
		t.Fatalf("runtime health: %v", rh)
	}

	// History persists across restart without duplicating the saved honesty report.
	bw2 := newBenchTestHandler(t, dir)
	bw2.mu.Lock()
	bw2.honestyReports[honestyReportKey(rep.Model, rep.Settings, rep.SetupProfileHash)] = rep
	bw2.mu.Unlock()
	out = benchDecode(t, benchGET(t, bw2, "/v1/bench/lab/history", "s-adult", "good"))
	if out["count"].(float64) != 2 {
		t.Fatalf("history after restart: %v", out["count"])
	}
}

func TestBenchLab_SchedulerRespectsDailyCadence(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	bw.now = func() time.Time { return now }
	bw.policy.Mode = benchModeIdle
	bw.policy.Cadence = benchCadenceDaily
	runs := 0
	run := func(context.Context) error { runs++; return nil }
	if ok, why := bw.tryScheduledRun(context.Background(), "idle", run, nil); !ok {
		t.Fatalf("first scheduled run: %s", why)
	}
	now = now.Add(2 * time.Hour)
	if ok, why := bw.tryScheduledRun(context.Background(), "idle", run, nil); ok || why != "cadence_not_due" {
		t.Fatalf("second run within a day: ok=%v why=%s", ok, why)
	}
	now = now.Add(23 * time.Hour)
	if ok, why := bw.tryScheduledRun(context.Background(), "idle", run, nil); !ok {
		t.Fatalf("run after a day: %s", why)
	}
	if runs != 2 {
		t.Fatalf("runs = %d, want 2", runs)
	}
}
