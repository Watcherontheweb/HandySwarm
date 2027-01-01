package main

// Automatic training scheduler for the Training Suite's "When to train" setting.
// It starts training when the computer has been idle, when a scheduled window
// opens, or both, and stops a run it started when the user comes back or the
// window ends.

import (
	"context"
	"net/http"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/training"
)

const (
	trainIdleAfter   = 5 * time.Minute
	trainGPUIdlePct  = 20.0
	trainSchedPeriod = 15 * time.Second
	trainRetryAfter  = 30 * time.Minute
)

type trainScheduler struct {
	t *trainWiring

	mu          sync.Mutex
	state       string
	reason      string
	idleSince   time.Time
	userIdleSec float64
	userIdleOK  bool
	gpuPct      float64
	gpuOK       bool
	machineIdle bool
	lastAttempt time.Time
	lastResult  string
	autoRunID   string
	cancel      context.CancelFunc
	stopReason  string
	runsStarted int
}

func (t *trainWiring) startScheduler() {
	if t.sched != nil {
		return
	}
	t.sched = &trainScheduler{t: t, state: "waiting"}
	go t.sched.loop()
}

func gpuUtilization() (float64, bool) {
	path, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits").Output()
	if err != nil {
		return 0, false
	}
	best := 0.0
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if v, err := strconv.ParseFloat(strings.TrimSpace(line), 64); err == nil {
			found = true
			if v > best {
				best = v
			}
		}
	}
	return best, found
}

func (s *trainScheduler) loop() {
	for {
		time.Sleep(trainSchedPeriod)
		s.step(time.Now())
	}
}

// conditions reports whether training may run now under the policy.
func conditions(pol training.Policy, now time.Time, idle bool) (bool, string) {
	if !pol.Enabled {
		return false, "Training Suite is off."
	}
	switch pol.EffectiveTrainWhen() {
	case training.TrainWhenScheduled:
		if pol.InWindow(now) {
			return true, "Inside a scheduled training time."
		}
		return false, "Waiting for the next scheduled training time."
	case training.TrainWhenBoth:
		if !pol.InWindow(now) {
			return false, "Waiting for a scheduled training time."
		}
		if !idle {
			return false, "Inside a scheduled time, waiting for the computer to be idle."
		}
		return true, "Inside a scheduled time and the computer is idle."
	default:
		if idle {
			return true, "The computer is idle."
		}
		return false, "Waiting for the computer to be idle."
	}
}

func (s *trainScheduler) step(now time.Time) {
	pol := s.t.mgr.Policy()
	userSec, userOK := userIdleSeconds()
	gpu, gpuOK := gpuUtilization()

	s.mu.Lock()
	s.userIdleSec, s.userIdleOK = userSec, userOK
	s.gpuPct, s.gpuOK = gpu, gpuOK
	quiet := (!userOK || userSec >= trainIdleAfter.Seconds()) && (!gpuOK || gpu < trainGPUIdlePct)
	if !userOK && !gpuOK {
		quiet = false
	}
	if quiet {
		if s.idleSince.IsZero() {
			s.idleSince = now
		}
	} else {
		s.idleSince = time.Time{}
	}
	idle := quiet && ((userOK && userSec >= trainIdleAfter.Seconds()) || (!userOK && now.Sub(s.idleSince) >= trainIdleAfter))
	s.machineIdle = idle
	running := s.cancel != nil
	s.mu.Unlock()

	ok, why := conditions(pol, now, idle)
	if running {
		if !ok {
			s.mu.Lock()
			s.stopReason = "Stopped because: " + why
			cancel := s.cancel
			s.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		}
		return
	}
	s.mu.Lock()
	s.reason = why
	if ok {
		s.state = "ready"
	} else {
		s.state = "waiting"
	}
	recent := !s.lastAttempt.IsZero() && now.Sub(s.lastAttempt) < trainRetryAfter
	s.mu.Unlock()
	if !ok || recent || s.t.mgr.RunningTraining() {
		return
	}
	s.startAuto(now)
}

func (s *trainScheduler) pickModel() (string, int) {
	counts := s.t.mgr.CaptureCounts()
	pol := s.t.mgr.Policy()
	best, n := "", 0
	models := make([]string, 0, len(counts))
	for m := range counts {
		models = append(models, m)
	}
	sort.Strings(models)
	for _, m := range models {
		if counts[m] > n {
			best, n = m, counts[m]
		}
	}
	if n < pol.MinExamplesPerModel {
		return "", n
	}
	return best, n
}

func (s *trainScheduler) startAuto(now time.Time) {
	s.mu.Lock()
	s.lastAttempt = now
	s.mu.Unlock()
	model, n := s.pickModel()
	if model == "" {
		s.setResult("Not enough saved examples to train yet (" + strconv.Itoa(n) + " saved).")
		return
	}
	man, err := s.t.mgr.ExportDataset(model)
	if err != nil {
		s.setResult("Could not prepare the training data: " + err.Error())
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	if pol := s.t.mgr.Policy(); pol.MaxRunDurationMin > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeout(ctx, time.Duration(pol.MaxRunDurationMin)*time.Minute)
		base := cancel
		cancel = func() { c2(); base() }
	}
	s.mu.Lock()
	s.cancel = cancel
	s.stopReason = ""
	s.state = "training"
	s.reason = "Training " + model + " automatically."
	s.runsStarted++
	s.mu.Unlock()
	go func() {
		run, _, err := s.t.mgr.StartRun(ctx, training.TrainRequest{Model: model, BaseQuant: "Q4_K_M", DatasetPath: man.JSONLPath}, man.DatasetID)
		s.mu.Lock()
		stopped := s.stopReason
		s.cancel = nil
		s.autoRunID = run.ID
		switch {
		case stopped != "":
			s.lastResult = stopped + " (run " + run.ID + ")"
		case err != nil:
			s.lastResult = "Automatic training did not finish: " + err.Error()
		case run.Status == "blocked":
			s.lastResult = "Automatic training could not start: " + run.Error
		default:
			s.lastResult = "Automatic training " + run.Status + " (run " + run.ID + ")."
		}
		s.state = "waiting"
		s.mu.Unlock()
		cancel()
	}()
}

func (s *trainScheduler) setResult(msg string) {
	s.mu.Lock()
	s.lastResult = msg
	s.mu.Unlock()
}

func (t *trainWiring) handleScheduler(w http.ResponseWriter, r *http.Request) {
	if !t.readRoute(w, r) {
		return
	}
	s := t.sched
	if s == nil {
		writeBenchJSON(w, http.StatusOK, map[string]any{"state": "unavailable"})
		return
	}
	pol := t.mgr.Policy()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{
		"state":           s.state,
		"reason":          s.reason,
		"when":            pol.EffectiveTrainWhen(),
		"enabled":         pol.Enabled,
		"machine_idle":    s.machineIdle,
		"idle_after_min":  int(trainIdleAfter.Minutes()),
		"last_result":     s.lastResult,
		"runs_started":    s.runsStarted,
		"storage_dir":     t.mgr.CurrentStorageDir(),
		"activity_known":  s.userIdleOK,
		"gpu_load_known":  s.gpuOK,
		"platform":        runtime.GOOS,
		"in_window_now":   pol.InWindow(now),
		"checked_every_s": int(trainSchedPeriod.Seconds()),
	}
	if s.userIdleOK {
		out["user_idle_seconds"] = int(s.userIdleSec)
	}
	if s.gpuOK {
		out["gpu_percent"] = s.gpuPct
	}
	if pol.EffectiveTrainWhen() != training.TrainWhenIdle {
		if next, ok := pol.NextWindowStart(now); ok {
			out["next_window_start_ms"] = next.UnixMilli()
		}
	}
	writeBenchJSON(w, http.StatusOK, out)
}
