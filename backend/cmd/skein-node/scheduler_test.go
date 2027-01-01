package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/suite"
)

func TestScheduler_ManualOnlyStaysSilent(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	var runs atomic.Int32
	var catalogChecks atomic.Int32
	var wdTicks atomic.Int32

	sc := newNodeScheduler(schedulerConfig{
		Bench:        bw,
		Interval:     5 * time.Millisecond,
		MachineState: func() string { return suite.StateIdle },
		BenchRun: func(ctx context.Context) error {
			runs.Add(1)
			return nil
		},
		CatalogCheck: func(ctx context.Context) error {
			catalogChecks.Add(1)
			return nil
		},
		WatchdogTick: func(ctx context.Context) {
			wdTicks.Add(1)
		},
	})

	ran, reason := sc.Step(context.Background())
	if ran || reason != "manual_only" {
		t.Fatalf("manual_only step = (%v, %q), want (false, manual_only)", ran, reason)
	}
	if runs.Load() != 0 || catalogChecks.Load() != 0 {
		t.Fatalf("manual_only should not run work: runs=%d catalog=%d", runs.Load(), catalogChecks.Load())
	}
	if wdTicks.Load() != 1 {
		t.Fatalf("expected watchdog tick to run, got %d", wdTicks.Load())
	}
}

func TestScheduler_IdleOnlyAndDailyCap(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	rec := benchPOST(t, bw, benchPrefix+"/policy", "s-owner", "good", map[string]any{
		"mode":             benchModeIdle,
		"enabled":          true,
		"max_runs_per_day": 2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set policy = %d: %s", rec.Code, rec.Body.String())
	}

	var busy atomic.Bool
	busy.Store(true)
	var runs atomic.Int32

	sc := newNodeScheduler(schedulerConfig{
		Bench: bw,
		MachineState: func() string {
			if busy.Load() {
				return "busy"
			}
			return suite.StateIdle
		},
		BenchRun: func(ctx context.Context) error {
			runs.Add(1)
			return nil
		},
	})

	// Busy machine -> refused
	if ran, _ := sc.Step(context.Background()); ran {
		t.Fatalf("idle_only should not run while busy")
	}

	// Idle machine -> runs up to daily cap (2), then stops
	busy.Store(false)
	for i := 0; i < 4; i++ {
		sc.Step(context.Background())
	}
	if runs.Load() != 2 {
		t.Fatalf("expected exactly 2 runs (daily cap), got %d", runs.Load())
	}
}

func TestScheduler_WindowModeAndCleanShutdownRace(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	fixedHour := 3
	bw.now = func() time.Time {
		return time.Date(2026, 12, 18, fixedHour, 0, 0, 0, time.UTC)
	}
	rec := benchPOST(t, bw, benchPrefix+"/policy", "s-owner", "good", map[string]any{
		"mode":              benchModeWindow,
		"window_start_hour": 2,
		"window_end_hour":   5,
		"enabled":           true,
		"max_runs_per_day":  2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set window policy = %d: %s", rec.Code, rec.Body.String())
	}

	var runs atomic.Int32
	var wdTicks atomic.Int32
	sc := newNodeScheduler(schedulerConfig{
		Bench:    bw,
		Interval: 5 * time.Millisecond,
		BenchRun: func(ctx context.Context) error {
			runs.Add(1)
			return nil
		},
		WatchdogTick: func(ctx context.Context) {
			wdTicks.Add(1)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	sc.Start(ctx)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && (runs.Load() < 2 || wdTicks.Load() < 2) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	sc.Close()

	if runs.Load() != 2 {
		t.Fatalf("expected 2 bounded window runs, got %d", runs.Load())
	}
	if wdTicks.Load() < 2 {
		t.Fatalf("expected >= 2 watchdog ticks, got %d", wdTicks.Load())
	}
}

func newMockLoopbackLLMServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": "42 ok true"}},
			},
			"usage": map[string]any{"total_tokens": 12},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestScheduler_LiveBenchRunCallbackTriggersOnDueSchedule(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	var hits atomic.Int32
	srv := newMockLoopbackLLMServer(t, &hits)

	bw.modelDiscovery = func() []WizardDiscoveredModel {
		return []WizardDiscoveredModel{
			{ModelID: "local-q4-test", Endpoint: srv.URL, Source: "swarm_running", Ready: true},
		}
	}
	rec := benchPOST(t, bw, benchPrefix+"/policy", "s-owner", "good", map[string]any{
		"mode":                benchModeIdle,
		"cadence":             benchCadenceDaily,
		"enabled":             true,
		"max_runs_per_day":    4,
		"max_prompts_per_run": 2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set policy = %d: %s", rec.Code, rec.Body.String())
	}

	sc := newNodeScheduler(schedulerConfig{
		Bench:        bw,
		MachineState: func() string { return suite.StateIdle },
		BenchRun:     bw.runScheduledBench,
		CatalogCheck: bw.checkNewModelsCatalog,
	})

	ran, reason := sc.Step(context.Background())
	if !ran || reason != "ok" {
		t.Fatalf("first scheduled step = (%v, %q), want (true, ok)", ran, reason)
	}
	if hits.Load() == 0 {
		t.Fatalf("expected live BenchRun callback to query loopback model server")
	}
	if len(bw.store.Rows()) == 0 {
		t.Fatalf("expected benchmark results to be persisted in store")
	}
	bw.mu.Lock()
	histCount := len(bw.labHistory.Entries)
	bw.mu.Unlock()
	if histCount == 0 {
		t.Fatalf("expected Benchmark Lab history entry to be recorded")
	}

	// Second immediate step before 24h daily cadence elapses should wait.
	ran2, reason2 := sc.Step(context.Background())
	if ran2 || reason2 != "cadence_not_due" {
		t.Fatalf("second immediate step = (%v, %q), want (false, cadence_not_due)", ran2, reason2)
	}
}

func TestScheduler_AutoRunOnNewModelTriggersOnDiscovery(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	var hits atomic.Int32
	srv := newMockLoopbackLLMServer(t, &hits)

	discovered := []WizardDiscoveredModel{
		{ModelID: "local-base-a", Endpoint: srv.URL, Source: "swarm_running", Ready: true},
	}
	bw.modelDiscovery = func() []WizardDiscoveredModel { return discovered }

	rec := benchPOST(t, bw, benchPrefix+"/policy", "s-owner", "good", map[string]any{
		"mode":                  benchModeIdle,
		"cadence":               benchCadenceWeekly,
		"auto_run_on_new_model": true,
		"enabled":               true,
		"max_runs_per_day":      4,
		"max_prompts_per_run":   2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set policy = %d: %s", rec.Code, rec.Body.String())
	}

	sc := newNodeScheduler(schedulerConfig{
		Bench:        bw,
		MachineState: func() string { return suite.StateIdle },
		BenchRun:     bw.runScheduledBench,
		CatalogCheck: bw.checkNewModelsCatalog,
	})

	// First run benchmarks local-base-a.
	if ran, reason := sc.Step(context.Background()); !ran || reason != "ok" {
		t.Fatalf("initial run = (%v, %q), want (true, ok)", ran, reason)
	}

	// Weekly cadence is not due yet, and no new model exists -> cadence_not_due.
	if ran, reason := sc.Step(context.Background()); ran || reason != "cadence_not_due" {
		t.Fatalf("no new model step = (%v, %q), want (false, cadence_not_due)", ran, reason)
	}

	// Discover a brand-new unbenchmarked model -> auto_run_on_new_model triggers immediately.
	discovered = append(discovered, WizardDiscoveredModel{
		ModelID: "local-new-b", Endpoint: srv.URL, Source: "swarm_running", Ready: true,
	})
	if ran, reason := sc.Step(context.Background()); !ran || reason != "ok" {
		t.Fatalf("new-model discovery step = (%v, %q), want (true, ok)", ran, reason)
	}

	foundNew := false
	for _, row := range bw.store.Rows() {
		if row.Key.Model == "local-new-b" {
			foundNew = true
			break
		}
	}
	if !foundNew {
		t.Fatalf("expected newly discovered model local-new-b to be benchmarked")
	}
}
