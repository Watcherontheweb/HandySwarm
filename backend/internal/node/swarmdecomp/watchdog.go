package swarmdecomp

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// WakeKind classifies why the non-agent StallWatchdog woke a human or
// supervisor.
type WakeKind string

const (
	// WakeInProgressStall fires when an active running job/unit stops
	// advancing past its heartbeat/progress deadline or exhausts retries
	// without forward progress.
	WakeInProgressStall WakeKind = "in_progress_stall"
	// WakeFeedStarved fires when in_progress == 0 && runnable_queue == 0 &&
	// project_status != completed after the configured grace window, so an
	// unfinished project can never silently sit idle overnight.
	WakeFeedStarved WakeKind = "feed_starved"
)

// ProjectStatus is the coarse lifecycle state of a tracked project.
type ProjectStatus string

const (
	ProjectRunning   ProjectStatus = "running"
	ProjectPaused    ProjectStatus = "paused"
	ProjectCompleted ProjectStatus = "completed"
	ProjectCancelled ProjectStatus = "cancelled"
)

// WatchdogConfig tunes the deterministic non-agent StallWatchdog.
// All durations have conservative proposed defaults.
type WatchdogConfig struct {
	// ProgressDeadline is how long an in-progress unit may go without a
	// heartbeat/progress update before firing WakeInProgressStall
	// (proposed default: 10 minutes).
	ProgressDeadline time.Duration
	// MaxStalledRetries triggers WakeInProgressStall immediately if an
	// in-progress unit hits this retry count without advancing (proposed default: 3).
	MaxStalledRetries int
	// FeedStarvedGrace is the grace window after in_progress==0 &&
	// runnable_queue==0 on an unfinished project before firing WakeFeedStarved
	// (proposed default: 2 minutes).
	FeedStarvedGrace time.Duration
	// WakeCooldown suppresses duplicate wakes for the same (project, kind)
	// within this window (proposed default: 15 minutes).
	WakeCooldown time.Duration
}

func (c WatchdogConfig) normalized() WatchdogConfig {
	if c.ProgressDeadline <= 0 {
		c.ProgressDeadline = 10 * time.Minute
	}
	if c.MaxStalledRetries <= 0 {
		c.MaxStalledRetries = 3
	}
	if c.FeedStarvedGrace <= 0 {
		c.FeedStarvedGrace = 2 * time.Minute
	}
	if c.WakeCooldown <= 0 {
		c.WakeCooldown = 15 * time.Minute
	}
	return c
}

// ActiveUnitSnapshot describes one currently running unit for stall checks.
type ActiveUnitSnapshot struct {
	UnitID           string    `json:"unit_id"`
	WorkerID         string    `json:"worker_id,omitempty"`
	LastProgressAt   time.Time `json:"last_progress_at"`
	RetriesNoAdvance int       `json:"retries_no_advance,omitempty"`
}

// ProjectSnapshot is the deterministic state fed into StallWatchdog.Evaluate.
// Zero LLM calls are involved.
type ProjectSnapshot struct {
	ProjectID      string               `json:"project_id"`
	Status         ProjectStatus        `json:"status"`
	InProgress     int                  `json:"in_progress"`
	RunnableQueue  int                  `json:"runnable_queue"`
	BlockedUnits   int                  `json:"blocked_units,omitempty"`
	ActiveUnits    []ActiveUnitSnapshot `json:"active_units,omitempty"`
	LastProgressAt time.Time            `json:"last_progress_at"`
}

// WakeEvent is emitted by the StallWatchdog when a project requires attention.
type WakeEvent struct {
	ProjectID string    `json:"project_id"`
	Kind      WakeKind  `json:"kind"`
	UnitID    string    `json:"unit_id,omitempty"`
	Reason    string    `json:"reason"`
	FiredAt   time.Time `json:"fired_at"`
}

// WakeHandler is invoked whenever StallWatchdog emits a new (non-suppressed)
// WakeEvent.
type WakeHandler func(ev WakeEvent)

type watchdogTrack struct {
	starvedSince time.Time
	lastWakeAt   map[WakeKind]time.Time
	activeAlert  *WakeEvent
}

// StallWatchdog is a deterministic, non-agent ("dumb") coordinator watchdog
// that detects both in-progress stalls and feed-ran-out queue starvation.
type StallWatchdog struct {
	mu      sync.Mutex
	cfg     WatchdogConfig
	handler WakeHandler
	tracks  map[string]*watchdogTrack
}

// NewStallWatchdog constructs a deterministic StallWatchdog.
func NewStallWatchdog(cfg WatchdogConfig, handler WakeHandler) *StallWatchdog {
	return &StallWatchdog{
		cfg:     cfg.normalized(),
		handler: handler,
		tracks:  make(map[string]*watchdogTrack),
	}
}

// Evaluate checks one ProjectSnapshot at time now. It returns any newly fired
// WakeEvent (nil if healthy, completed, within grace window, or suppressed by
// cooldown) and updates active alerts (auto-clearing on recovery/completion).
func (w *StallWatchdog) Evaluate(snap ProjectSnapshot, now time.Time) *WakeEvent {
	if snap.ProjectID == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	w.mu.Lock()
	tr, ok := w.tracks[snap.ProjectID]
	if !ok {
		tr = &watchdogTrack{lastWakeAt: make(map[WakeKind]time.Time)}
		w.tracks[snap.ProjectID] = tr
	}

	// Completed, paused, or cancelled projects NEVER wake and auto-clear alerts.
	if snap.Status == ProjectCompleted || snap.Status == ProjectPaused || snap.Status == ProjectCancelled {
		tr.starvedSince = time.Time{}
		tr.activeAlert = nil
		w.mu.Unlock()
		return nil
	}

	var candidate *WakeEvent

	// Condition 1: In-progress stall (heartbeat deadline exceeded or retries exhausted).
	inProgCount := snap.InProgress
	if len(snap.ActiveUnits) > inProgCount {
		inProgCount = len(snap.ActiveUnits)
	}
	if inProgCount > 0 {
		tr.starvedSince = time.Time{}
		for _, u := range snap.ActiveUnits {
			if u.RetriesNoAdvance >= w.cfg.MaxStalledRetries {
				candidate = &WakeEvent{
					ProjectID: snap.ProjectID,
					Kind:      WakeInProgressStall,
					UnitID:    u.UnitID,
					Reason:    fmt.Sprintf("unit %s exhausted %d retries without advancing", u.UnitID, u.RetriesNoAdvance),
					FiredAt:   now,
				}
				break
			}
			if !u.LastProgressAt.IsZero() && now.Sub(u.LastProgressAt) >= w.cfg.ProgressDeadline {
				candidate = &WakeEvent{
					ProjectID: snap.ProjectID,
					Kind:      WakeInProgressStall,
					UnitID:    u.UnitID,
					Reason:    fmt.Sprintf("unit %s made no progress for %s (deadline %s)", u.UnitID, now.Sub(u.LastProgressAt).Round(time.Second), w.cfg.ProgressDeadline),
					FiredAt:   now,
				}
				break
			}
		}
		if candidate == nil && len(snap.ActiveUnits) == 0 && !snap.LastProgressAt.IsZero() && now.Sub(snap.LastProgressAt) >= w.cfg.ProgressDeadline {
			candidate = &WakeEvent{
				ProjectID: snap.ProjectID,
				Kind:      WakeInProgressStall,
				Reason:    fmt.Sprintf("project made no progress for %s with %d unit(s) in progress", now.Sub(snap.LastProgressAt).Round(time.Second), inProgCount),
				FiredAt:   now,
			}
		}
	} else if snap.RunnableQueue == 0 {
		// Condition 2: Feed ran out (in_progress == 0 && runnable_queue == 0 && status != completed).
		if tr.starvedSince.IsZero() {
			tr.starvedSince = now
		}
		if now.Sub(tr.starvedSince) >= w.cfg.FeedStarvedGrace {
			reason := fmt.Sprintf("feed starved for %s: in_progress=0, runnable_queue=0, status=%s", now.Sub(tr.starvedSince).Round(time.Second), snap.Status)
			if snap.BlockedUnits > 0 {
				reason += fmt.Sprintf(", blocked_units=%d", snap.BlockedUnits)
			}
			candidate = &WakeEvent{
				ProjectID: snap.ProjectID,
				Kind:      WakeFeedStarved,
				Reason:    reason,
				FiredAt:   now,
			}
		}
	} else {
		// Healthy runnable queue waiting to be picked up — clear starvation timer.
		tr.starvedSince = time.Time{}
	}

	if candidate == nil {
		// Progress resumed or within grace window; auto-clear alert when actively progressing or queued.
		if inProgCount > 0 || snap.RunnableQueue > 0 {
			tr.activeAlert = nil
		}
		w.mu.Unlock()
		return nil
	}

	// Keep the latest active alert visible on status routes even during cooldown.
	tr.activeAlert = candidate

	// Anti-spam cooldown deduplication per (project, kind).
	if last, hasLast := tr.lastWakeAt[candidate.Kind]; hasLast && now.Sub(last) < w.cfg.WakeCooldown {
		w.mu.Unlock()
		return nil
	}
	tr.lastWakeAt[candidate.Kind] = now
	handler := w.handler
	evCopy := *candidate
	w.mu.Unlock()

	if handler != nil {
		handler(evCopy)
	}
	return &evCopy
}

// ActiveAlerts returns a deterministic snapshot of all currently active
// unrecovered wake alerts sorted by ProjectID.
func (w *StallWatchdog) ActiveAlerts() []WakeEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]WakeEvent, 0, len(w.tracks))
	for _, tr := range w.tracks {
		if tr.activeAlert != nil {
			out = append(out, *tr.activeAlert)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ProjectID < out[j].ProjectID
	})
	return out
}
