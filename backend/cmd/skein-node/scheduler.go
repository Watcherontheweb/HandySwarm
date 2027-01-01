// Background idle/window auto-scheduler for skein-node.
//
// Strictly lives in cmd/skein-node (never in internal/node/...). Respects the
// user's BenchPolicy:
//   - manual_only: never runs benchmarks or catalog checks automatically
//   - idle_only:   runs bounded work only when the machine is reported idle
//   - window:      runs bounded work only inside the configured local hours
//
// Every tick enforces MaxRunsPerDay, never overlaps an in-progress run, runs
// periodic non-agent swarm watchdog sweeps, and stops cleanly on context cancel
// or Close().
package main

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/results"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/node/suite"
)

const defaultSchedulerInterval = 60 * time.Second

// schedulerConfig configures a nodeScheduler. Tests inject short intervals and
// deterministic callbacks; production defaults run once per minute.
type schedulerConfig struct {
	Bench        *benchWiring
	Swarm        *swarmWiring
	Interval     time.Duration
	MachineState func() string
	BenchRun     func(ctx context.Context) error
	CatalogCheck func(ctx context.Context) error
	WatchdogTick func(ctx context.Context)
}

type nodeScheduler struct {
	cfg schedulerConfig

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
}

func newNodeScheduler(cfg schedulerConfig) *nodeScheduler {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultSchedulerInterval
	}
	if cfg.MachineState == nil {
		cfg.MachineState = func() string { return suite.StateIdle }
	}
	return &nodeScheduler{cfg: cfg}
}

// Start launches the background loop. Calling Start more than once is a no-op.
func (s *nodeScheduler) Start(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.started = true
	s.cancel = cancel
	s.done = make(chan struct{})
	s.mu.Unlock()

	go func() {
		defer close(s.done)
		timer := time.NewTimer(s.cfg.Interval)
		defer timer.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-timer.C:
				s.Step(runCtx)
				timer.Reset(s.cfg.Interval)
			}
		}
	}()
}

// Close cancels the scheduler loop and waits for it to exit cleanly.
func (s *nodeScheduler) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Step executes one bounded scheduler tick (callable directly in tests).
func (s *nodeScheduler) Step(ctx context.Context) (ranBench bool, reason string) {
	if s == nil {
		return false, "no_scheduler"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// 1. Periodic non-agent swarm watchdog check.
	if s.cfg.WatchdogTick != nil {
		s.cfg.WatchdogTick(ctx)
	} else if s.cfg.Swarm != nil && s.cfg.Swarm.watchdog != nil {
		_ = s.cfg.Swarm.watchdog.ActiveAlerts()
	}
	// 1b. Kids' companion swarm hint: while the child is playing (swarm_run == "pause"), background bench and
	// catalog work waits; it runs again on a later tick once the hint returns to resume or low_priority.
	if server.BackgroundSwarmPaused() {
		return false, "paused_by_child_companion"
	}
	// 2. Policy-gated local bench + optional new-model catalog check.
	if s.cfg.Bench == nil {
		return false, "no_bench"
	}
	state := "busy"
	if s.cfg.MachineState != nil {
		state = s.cfg.MachineState()
	}
	return s.cfg.Bench.tryScheduledRun(ctx, state, s.cfg.BenchRun, s.cfg.CatalogCheck)
}

// tryScheduledRun enforces BenchPolicy before running a bounded automatic bench
// or catalog check. manual_only always returns (false, "manual_only").
func (b *benchWiring) tryScheduledRun(
	ctx context.Context,
	machineState string,
	runFn func(ctx context.Context) error,
	catalogCheckFn func(ctx context.Context) error,
) (bool, string) {
	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		return false, "run_in_progress"
	}
	if !b.policy.Enabled {
		b.mu.Unlock()
		return false, "disabled"
	}
	if b.policy.Mode == benchModeManual {
		b.mu.Unlock()
		return false, "manual_only"
	}
	if err := b.checkRunPolicy(machineState, false); err != nil {
		b.mu.Unlock()
		return false, err.Error()
	}
	cadenceDue := true
	if gap := benchCadenceInterval(b.policy.Cadence); gap > 0 && b.labLastAutoMs > 0 &&
		b.now().Sub(time.UnixMilli(b.labLastAutoMs)) < gap {
		cadenceDue = false
	}
	hasNewUnbenchmarked := false
	if !cadenceDue && b.policy.AutoRunOnNewModel {
		// Release lock while calling modelDiscovery to avoid lock inversion.
		b.mu.Unlock()
		hasNewUnbenchmarked = len(b.unbenchmarkedReadyModels()) > 0
		b.mu.Lock()
		if b.running {
			b.mu.Unlock()
			return false, "run_in_progress"
		}
		if !b.policy.Enabled {
			b.mu.Unlock()
			return false, "disabled"
		}
		if b.policy.Mode == benchModeManual {
			b.mu.Unlock()
			return false, "manual_only"
		}
		if err := b.checkRunPolicy(machineState, false); err != nil {
			b.mu.Unlock()
			return false, err.Error()
		}
	}
	if !cadenceDue && !hasNewUnbenchmarked {
		b.mu.Unlock()
		return false, "cadence_not_due"
	}
	if cadenceDue {
		b.labLastAutoMs = b.now().UnixMilli()
	}
	b.running = true
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()

	var runErr error
	if runFn != nil {
		runErr = runFn(ctx)
	}
	if catalogCheckFn != nil && ctx.Err() == nil {
		_ = catalogCheckFn(ctx)
	}

	b.mu.Lock()
	day := b.today()
	if b.runs.Day != day {
		b.runs = benchRunLog{Day: day, Runs: 0}
	}
	b.runs.Runs++
	_ = b.saveJSON("runs.json", b.runs)
	b.mu.Unlock()

	if runErr != nil {
		return true, "run_error"
	}
	return true, "ok"
}

// unbenchmarkedReadyModels returns discovered local models that have a ready
// loopback endpoint and no recorded benchmark rows yet.
func (b *benchWiring) unbenchmarkedReadyModels() []WizardDiscoveredModel {
	if b == nil {
		return nil
	}
	discovered := b.wizardDiscoveredModels()
	b.mu.Lock()
	benchmarked := map[string]bool{}
	for _, row := range b.store.Rows() {
		if row.Key.Model != "" {
			benchmarked[row.Key.Model] = true
		}
	}
	b.mu.Unlock()
	out := []WizardDiscoveredModel{}
	for _, m := range discovered {
		if !m.Ready || strings.TrimSpace(m.ModelID) == "" || strings.TrimSpace(m.Endpoint) == "" {
			continue
		}
		if !benchmarked[m.ModelID] {
			out = append(out, m)
		}
	}
	return out
}

// runScheduledBench dispatches a bounded local benchmark run against a ready
// discovered loopback model when invoked by nodeScheduler. It assumes the
// caller (tryScheduledRun) already holds b.running = true and enforces policy.
func (b *benchWiring) runScheduledBench(ctx context.Context) error {
	if b == nil {
		return nil
	}
	var target *WizardDiscoveredModel
	b.mu.Lock()
	autoNew := b.policy.AutoRunOnNewModel
	policy := b.policy
	b.mu.Unlock()

	if autoNew {
		if unbenched := b.unbenchmarkedReadyModels(); len(unbenched) > 0 {
			m := unbenched[0]
			target = &m
		}
	}
	if target == nil {
		for _, m := range b.wizardDiscoveredModels() {
			if m.Ready && strings.TrimSpace(m.ModelID) != "" && strings.TrimSpace(m.Endpoint) != "" {
				cp := m
				target = &cp
				break
			}
		}
	}
	if target == nil {
		return nil
	}
	return b.executeSuiteRun(ctx, target.ModelID, target.Endpoint, "scheduled", policy)
}

// checkNewModelsCatalog checks for newly discovered ready models that have not
// been benchmarked yet when AutoRunOnNewModel is enabled.
func (b *benchWiring) checkNewModelsCatalog(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	autoNew := b.policy.AutoRunOnNewModel
	policy := b.policy
	b.mu.Unlock()
	if !autoNew {
		return nil
	}
	unbenched := b.unbenchmarkedReadyModels()
	if len(unbenched) == 0 {
		return nil
	}
	return b.executeSuiteRun(ctx, unbenched[0].ModelID, unbenched[0].Endpoint, "auto_new_model", policy)
}

// executeSuiteRun runs the built-in suite against a loopback model endpoint,
// saves results and usage, and records a Benchmark Lab history entry.
func (b *benchWiring) executeSuiteRun(ctx context.Context, model, rawEndpoint, settings string, policy BenchPolicy) error {
	u, err := benchLoopbackURL(rawEndpoint)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}
	items := append([]benchItem(nil), builtinBenchItems...)
	limit := policy.MaxPromptsPerRun
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	perReply := 256
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(policy.MaxDurationSec)*time.Second)
	defer cancel()

	tallies := map[string]*benchCatTally{}
	var order []string
	tokensUsed, asked, correct := 0, 0, 0
	for _, it := range items {
		est := len(it.Prompt)/4 + perReply
		if tokensUsed+est > policy.MaxTokensPerRun {
			break
		}
		if runCtx.Err() != nil {
			break
		}
		t0 := time.Now()
		answer, used, err := b.askModel(runCtx, endpoint, model, it.Prompt, perReply)
		dt := time.Since(t0)
		asked++
		if used <= 0 {
			used = est
		}
		tokensUsed += used
		k := it.Category + "|" + it.ID
		t := tallies[k]
		if t == nil {
			t = &benchCatTally{subtype: it.ID}
			tallies[k] = t
			order = append(order, k)
		}
		t.asked++
		t.tokens += used
		t.elapsed += dt
		if err != nil {
			if runCtx.Err() != nil {
				break
			}
			continue
		}
		if strings.Contains(strings.ToLower(answer), strings.ToLower(it.Expected)) {
			t.correct++
			correct++
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	sort.Strings(order)
	stored := []results.Row{}
	for _, key := range order {
		t := tallies[key]
		cat := strings.SplitN(key, "|", 2)[0]
		row := results.Row{
			Key: results.Key{
				Model:               model,
				Settings:            settings,
				Category:            cat,
				Subtype:             t.subtype,
				SuiteVersion:        benchLocalSuiteVersion,
				CategoryListVersion: benchLocalListVersion,
			},
			SuiteCorrectness: results.Score{Value: float64(t.correct) / float64(t.asked), Samples: int64(t.asked)},
		}
		if t.elapsed > 0 {
			row.Speed = results.Score{Value: float64(t.tokens) / t.elapsed.Seconds(), Samples: int64(t.asked)}
		}
		if prev, ok := b.store.Get(row.Key); ok {
			row.RealWorldOutcome = prev.RealWorldOutcome
			row.StyleFitSuite = prev.StyleFitSuite
			row.StyleFitRealWorld = prev.StyleFitRealWorld
			row.Memory = prev.Memory
		}
		if err := b.store.Put(row); err == nil {
			stored = append(stored, row)
		}
		outcome := "passed"
		if t.correct*2 < t.asked {
			outcome = "failed"
		}
		b.usage.Rows = append(b.usage.Rows, benchJobRow{Category: cat, Outcome: outcome, At: b.now().UnixMilli()})
	}
	if len(b.usage.Rows) > benchMaxUsage {
		b.usage.Rows = b.usage.Rows[len(b.usage.Rows)-benchMaxUsage:]
	}
	if err := b.saveResults(); err != nil {
		return err
	}
	_ = b.saveJSON("usage.json", b.usage)
	b.recordLabSuiteRunLocked(model, settings, "suite", benchLocalSuiteVersion, asked, correct, stored)
	return nil
}
