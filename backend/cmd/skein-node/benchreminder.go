package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Unscheduled Benchmark Reminder Popup (/v1/bench/reminder)
//
// Proposed defaults (labelled as such; tune later without code changes to the
// due-ness rules' shape):
//   - First reminder: 7 days after the setup wizard benchmark was skipped
//     ("Do this later"), or 7 days after a local model was first seen without
//     any benchmark result (proposed default).
//   - Re-remind: 7 days after the last completed benchmark run when
//     benchmarking is not on a recurring schedule (policy mode manual_only or
//     benchmarking disabled) (proposed default).
//   - Snooze options: 7 days or 30 days (proposed default).
//   - Never due while benchmarking runs on a recurring schedule (policy
//     enabled with mode idle_only or window), per the design note (proposed default).
//   - "Don't remind me again" mutes the popup until explicitly unmuted.
//   - Never due while a benchmark run is in progress, and never within the
//     24-hour cooldown after "Run Benchmark Now" (proposed default).
//
// Due-ness is computed on demand from stored timestamps whenever the status is
// requested; no timer or ticker is started.
// ---------------------------------------------------------------------------

const (
	reminderFirstDelay     = 7 * 24 * time.Hour  // proposed default
	reminderRerunDelay     = 7 * 24 * time.Hour  // proposed default
	reminderSnoozeShort    = 7 * 24 * time.Hour  // proposed default
	reminderSnoozeLong     = 30 * 24 * time.Hour // proposed default
	reminderStartNowCoolDn = 24 * time.Hour      // proposed default
)

// BenchReminderState is the persisted reminder state (reminder.json, 0600).
type BenchReminderState struct {
	Muted             bool              `json:"muted"`
	SnoozedUntil      string            `json:"snoozed_until,omitempty"`
	LastStartNowAt    string            `json:"last_start_now_at,omitempty"`
	UnbenchmarkedSeen map[string]string `json:"unbenchmarked_seen,omitempty"`
	LastAction        string            `json:"last_action,omitempty"`
	UpdatedAt         string            `json:"updated_at,omitempty"`
}

type benchReminderRequest struct {
	Action    string `json:"action"` // snooze | mute | unmute | start_now
	SnoozeDay int    `json:"snooze_days,omitempty"`
}

type benchReminderStatus struct {
	Due                 bool           `json:"due"`
	Reason              string         `json:"reason"`
	Muted               bool           `json:"muted"`
	SnoozedUntil        string         `json:"snoozed_until,omitempty"`
	NextDueAt           string         `json:"next_due_at,omitempty"`
	RecurringSchedule   bool           `json:"recurring_schedule"`
	RunInProgress       bool           `json:"run_in_progress"`
	UnbenchmarkedModels []string       `json:"unbenchmarked_models"`
	WizardStatus        string         `json:"wizard_status"`
	ProposedDefaults    map[string]any `json:"proposed_defaults"`
}

func parseRFC3339(s string) (time.Time, bool) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// reminderStatusLocked computes the reminder status on demand. Caller holds b.mu.
func (b *benchWiring) reminderStatusLocked(discovered []string) benchReminderStatus {
	now := b.now().UTC()
	if b.reminder.UnbenchmarkedSeen == nil {
		b.reminder.UnbenchmarkedSeen = map[string]string{}
	}

	benchmarked := map[string]bool{}
	for _, row := range b.store.Rows() {
		if row.Key.Model != "" {
			benchmarked[row.Key.Model] = true
		}
	}
	unbenched := []string{}
	changed := false
	stillUnbenched := map[string]bool{}
	for _, id := range discovered {
		id = strings.TrimSpace(id)
		if id == "" || benchmarked[id] {
			continue
		}
		stillUnbenched[id] = true
		unbenched = append(unbenched, id)
		if _, ok := b.reminder.UnbenchmarkedSeen[id]; !ok {
			b.reminder.UnbenchmarkedSeen[id] = now.Format(time.RFC3339)
			changed = true
		}
	}
	for id := range b.reminder.UnbenchmarkedSeen {
		if !stillUnbenched[id] {
			delete(b.reminder.UnbenchmarkedSeen, id)
			changed = true
		}
	}
	sort.Strings(unbenched)
	if changed {
		_ = b.saveJSON("reminder.json", b.reminder)
	}

	recurring := b.policy.Enabled && (b.policy.Mode == benchModeIdle || b.policy.Mode == benchModeWindow)

	out := benchReminderStatus{
		Muted:               b.reminder.Muted,
		SnoozedUntil:        b.reminder.SnoozedUntil,
		RecurringSchedule:   recurring,
		RunInProgress:       b.running,
		UnbenchmarkedModels: unbenched,
		WizardStatus:        b.wizard.Status,
		ProposedDefaults: map[string]any{
			"first_reminder_days":      7,
			"reremind_after_run_days":  7,
			"snooze_options_days":      []int{7, 30},
			"start_now_cooldown_hours": 24,
			"label":                    "proposed default",
		},
	}

	// Candidate trigger times: the earliest moment a reminder could become due.
	var trigger time.Time
	reason := ""
	consider := func(t time.Time, why string) {
		if trigger.IsZero() || t.Before(trigger) {
			trigger = t
			reason = why
		}
	}
	if t, ok := parseRFC3339(b.wizard.SkippedAt); ok && b.wizard.Status == "skipped" {
		consider(t.Add(reminderFirstDelay), "wizard_benchmark_skipped")
	}
	for _, seenAt := range b.reminder.UnbenchmarkedSeen {
		if t, ok := parseRFC3339(seenAt); ok {
			consider(t.Add(reminderFirstDelay), "unbenchmarked_model_added")
		}
	}
	if !recurring {
		if t, ok := parseRFC3339(b.wizard.LastRunAt); ok && (b.wizard.Status == "completed") {
			consider(t.Add(reminderRerunDelay), "no_recurring_schedule")
		}
	}

	switch {
	case b.reminder.Muted:
		out.Reason = "muted"
		return out
	case b.running:
		out.Reason = "benchmark_running"
		return out
	case recurring:
		out.Reason = "recurring_schedule"
		return out
	case trigger.IsZero():
		out.Reason = "nothing_pending"
		return out
	}

	dueAt := trigger
	if t, ok := parseRFC3339(b.reminder.SnoozedUntil); ok && t.After(dueAt) {
		dueAt = t
	}
	if t, ok := parseRFC3339(b.reminder.LastStartNowAt); ok {
		if c := t.Add(reminderStartNowCoolDn); c.After(dueAt) {
			dueAt = c
		}
	}
	out.NextDueAt = dueAt.Format(time.RFC3339)
	if now.Before(dueAt) {
		out.Reason = "not_yet_due"
		if t, ok := parseRFC3339(b.reminder.SnoozedUntil); ok && now.Before(t) {
			out.Reason = "snoozed"
		}
		return out
	}
	out.Due = true
	out.Reason = reason
	return out
}

func (b *benchWiring) reminderDiscoveredIDs() []string {
	models := b.wizardDiscoveredModels()
	ids := make([]string, 0, len(models))
	for _, m := range models {
		ids = append(ids, m.ModelID)
	}
	return ids
}

func (b *benchWiring) handleReminder(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !b.readRoute(w, r) {
			return
		}
		ids := b.reminderDiscoveredIDs()
		b.mu.Lock()
		st := b.reminderStatusLocked(ids)
		b.mu.Unlock()
		writeBenchJSON(w, http.StatusOK, st)
	case http.MethodPost:
		raw, ok := b.adminRoute(w, r)
		if !ok {
			return
		}
		var req benchReminderRequest
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
		}
		now := b.now().UTC()
		b.mu.Lock()
		switch req.Action {
		case "snooze":
			var d time.Duration
			switch req.SnoozeDay {
			case 0, 7:
				d = reminderSnoozeShort
			case 30:
				d = reminderSnoozeLong
			default:
				b.mu.Unlock()
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_snooze_days"))
				return
			}
			b.reminder.SnoozedUntil = now.Add(d).Format(time.RFC3339)
		case "mute":
			b.reminder.Muted = true
		case "unmute":
			b.reminder.Muted = false
		case "start_now":
			b.reminder.LastStartNowAt = now.Format(time.RFC3339)
		default:
			b.mu.Unlock()
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_action"))
			return
		}
		b.reminder.LastAction = req.Action
		b.reminder.UpdatedAt = now.Format(time.RFC3339)
		_ = b.saveJSON("reminder.json", b.reminder)
		b.mu.Unlock()

		ids := b.reminderDiscoveredIDs()
		b.mu.Lock()
		st := b.reminderStatusLocked(ids)
		b.mu.Unlock()
		writeBenchJSON(w, http.StatusOK, st)
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}
