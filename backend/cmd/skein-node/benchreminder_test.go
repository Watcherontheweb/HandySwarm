package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skeinworks/shim/internal/node/results"
)

func decodeReminder(t *testing.T, raw []byte) benchReminderStatus {
	t.Helper()
	var st benchReminderStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode reminder: %v (%s)", err, raw)
	}
	return st
}

func TestBenchReminder_ProposedDefaultsSnoozeMuteAndSuppression(t *testing.T) {
	dir := t.TempDir()
	bw := newBenchTestHandler(t, dir)
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	bw.now = func() time.Time { return clock }
	bw.modelDiscovery = func() []WizardDiscoveredModel { return []WizardDiscoveredModel{} }

	// Unauthenticated GET is refused.
	if rec := benchGET(t, bw, "/v1/bench/reminder", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth reminder = %d, want 401", rec.Code)
	}

	// Nothing pending: not due.
	st := decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if st.Due || st.Reason != "nothing_pending" {
		t.Fatalf("initial reminder = %+v, want not due/nothing_pending", st)
	}

	// Skip the wizard benchmark; 3 days later still not due, 8 days later due.
	if rec := benchPOST(t, bw, "/v1/bench/wizard/skip", "s-owner", "good", nil); rec.Code != http.StatusOK {
		t.Fatalf("wizard skip = %d", rec.Code)
	}
	clock = clock.Add(3 * 24 * time.Hour)
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if st.Due || st.Reason != "not_yet_due" {
		t.Fatalf("3 days after skip = %+v, want not_yet_due", st)
	}
	clock = clock.Add(5 * 24 * time.Hour)
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if !st.Due || st.Reason != "wizard_benchmark_skipped" {
		t.Fatalf("8 days after skip = %+v, want due/wizard_benchmark_skipped", st)
	}

	// Non-admin cannot snooze.
	if rec := benchPOST(t, bw, "/v1/bench/reminder", "s-adult", "good", map[string]any{"action": "snooze", "snooze_days": 7}); rec.Code != http.StatusForbidden {
		t.Fatalf("adult snooze = %d, want 403", rec.Code)
	}

	// Snooze 7 days hides it; invalid snooze rejected.
	if rec := benchPOST(t, bw, "/v1/bench/reminder", "s-owner", "good", map[string]any{"action": "snooze", "snooze_days": 3}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad snooze = %d, want 400", rec.Code)
	}
	rec := benchPOST(t, bw, "/v1/bench/reminder", "s-owner", "good", map[string]any{"action": "snooze", "snooze_days": 7})
	st = decodeReminder(t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || st.Due || st.Reason != "snoozed" {
		t.Fatalf("after snooze = %d %+v, want snoozed", rec.Code, st)
	}

	// Reload keeps snooze.
	reloaded := newBenchTestHandler(t, dir)
	reloaded.now = func() time.Time { return clock }
	reloaded.modelDiscovery = bw.modelDiscovery
	st = decodeReminder(t, benchGET(t, reloaded, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if st.Due || st.SnoozedUntil == "" {
		t.Fatalf("reloaded reminder = %+v, want snoozed persisted", st)
	}

	clock = clock.Add(8 * 24 * time.Hour)
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if !st.Due {
		t.Fatalf("after snooze expiry = %+v, want due", st)
	}

	// Running benchmark suppresses.
	bw.mu.Lock()
	bw.running = true
	bw.mu.Unlock()
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	bw.mu.Lock()
	bw.running = false
	bw.mu.Unlock()
	if st.Due || st.Reason != "benchmark_running" {
		t.Fatalf("while running = %+v, want benchmark_running", st)
	}

	// start_now applies 24h cooldown.
	st = decodeReminder(t, benchPOST(t, bw, "/v1/bench/reminder", "s-owner", "good", map[string]any{"action": "start_now"}).Body.Bytes())
	if st.Due {
		t.Fatalf("after start_now = %+v, want cooldown", st)
	}
	clock = clock.Add(25 * time.Hour)
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if !st.Due {
		t.Fatalf("after cooldown = %+v, want due", st)
	}

	// Mute persists across reload; unmute restores.
	st = decodeReminder(t, benchPOST(t, bw, "/v1/bench/reminder", "s-owner", "good", map[string]any{"action": "mute"}).Body.Bytes())
	if st.Due || !st.Muted || st.Reason != "muted" {
		t.Fatalf("after mute = %+v, want muted", st)
	}
	reloaded2 := newBenchTestHandler(t, dir)
	if !reloaded2.reminder.Muted {
		t.Fatal("mute must persist in reminder.json")
	}
	if fi, err := os.Stat(filepath.Join(dir, "reminder.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("reminder.json must be 0600: fi=%v err=%v", fi, err)
	}
	st = decodeReminder(t, benchPOST(t, bw, "/v1/bench/reminder", "s-owner", "good", map[string]any{"action": "unmute"}).Body.Bytes())
	if !st.Due || st.Muted {
		t.Fatalf("after unmute = %+v, want due", st)
	}
}

func TestBenchReminder_UnbenchmarkedModelTrigger(t *testing.T) {
	bw := newBenchTestHandler(t, t.TempDir())
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	bw.now = func() time.Time { return clock }
	bw.modelDiscovery = func() []WizardDiscoveredModel {
		return []WizardDiscoveredModel{{ModelID: "new-model", Source: "swarm_profile"}}
	}

	st := decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if st.Due || len(st.UnbenchmarkedModels) != 1 {
		t.Fatalf("first sighting = %+v, want tracked and not due", st)
	}
	clock = clock.Add(8 * 24 * time.Hour)
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if !st.Due || st.Reason != "unbenchmarked_model_added" {
		t.Fatalf("8 days after unbenchmarked model = %+v, want due", st)
	}

	// Once the model has a benchmark result it stops being unbenchmarked.
	bw.mu.Lock()
	_ = bw.store.Put(results.Row{Key: results.Key{Model: "new-model", Settings: "wizard-quick", Category: "general", SuiteVersion: benchLocalSuiteVersion, CategoryListVersion: benchLocalListVersion}})
	bw.mu.Unlock()
	st = decodeReminder(t, benchGET(t, bw, "/v1/bench/reminder", "s-owner", "good").Body.Bytes())
	if st.Due || len(st.UnbenchmarkedModels) != 0 {
		t.Fatalf("after benchmarking model = %+v, want not due", st)
	}
}
