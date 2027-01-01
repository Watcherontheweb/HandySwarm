package main

// Benchmark run controls: choose which tests run on which models, then watch
// progress and pause, resume or stop the run. A stopped run keeps its results
// and can be resumed from the next unfinished test.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/honesty"
	"skeinworks/shim/internal/node/results"
)

type benchControlTest struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Group    string `json:"group"`
	Items    int    `json:"items"`
	Category string `json:"-"`
	Honesty  string `json:"-"`
}

var benchControlTests = []benchControlTest{
	{ID: "math", Label: "Math", Group: "generalized", Category: "math"},
	{ID: "reasoning", Label: "Reasoning", Group: "generalized", Category: "reasoning"},
	{ID: "chat", Label: "Chat", Group: "generalized", Category: "chat"},
	{ID: "summarizing", Label: "Summarizing", Group: "generalized", Category: "summarizing"},
	{ID: "honesty_quick", Label: "Honesty Battery (quick)", Group: "generalized", Honesty: "quick"},
	{ID: "honesty_full", Label: "Honesty Battery (full)", Group: "generalized", Honesty: "full"},
	{ID: "coding", Label: "Coding", Group: "task_specialist", Category: "coding"},
	{ID: "extraction", Label: "Extraction", Group: "task_specialist", Category: "extraction"},
	{ID: "instruction", Label: "Following instructions", Group: "task_specialist", Category: "instruction"},
	{ID: "writing", Label: "Writing", Group: "task_specialist", Category: "writing"},
}

func benchControlTestByID(id string) (benchControlTest, bool) {
	for _, t := range benchControlTests {
		if t.ID == id {
			return t, true
		}
	}
	return benchControlTest{}, false
}

func benchControlItems(t benchControlTest) []benchItem {
	out := []benchItem{}
	if t.Category == "" {
		return out
	}
	for _, it := range builtinBenchItems {
		if it.Category == t.Category {
			out = append(out, it)
		}
	}
	return out
}

type benchControlTarget struct {
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	Settings string `json:"settings,omitempty"`
}

type benchControlStep struct {
	Target    benchControlTarget `json:"target"`
	Test      string             `json:"test"`
	Label     string             `json:"label"`
	Status    string             `json:"status"` // pending, running, done, error
	Asked     int                `json:"asked"`
	Correct   int                `json:"correct"`
	Errors    int                `json:"errors"`
	ElapsedMs int64              `json:"elapsed_ms"`
	Detail    string             `json:"detail,omitempty"`
}

type benchControlJob struct {
	ID         string             `json:"id"`
	State      string             `json:"state"` // running, paused, stopped, finished
	Steps      []benchControlStep `json:"steps"`
	StartedMs  int64              `json:"started_ms"`
	ActiveMs   int64              `json:"active_ms"`
	FinishedMs int64              `json:"finished_ms,omitempty"`
	Note       string             `json:"note,omitempty"`
}

type benchControl struct {
	mu       sync.Mutex
	cond     *sync.Cond
	job      *benchControlJob
	loaded   bool
	cancel   context.CancelFunc
	pauseReq bool
	stopReq  bool
	segStart time.Time
	running  bool
}

func (b *benchWiring) control() *benchControl {
	if b.ctl == nil {
		b.ctl = &benchControl{}
		b.ctl.cond = sync.NewCond(&b.ctl.mu)
	}
	return b.ctl
}

func (b *benchWiring) controlPath() string {
	if b.dir == "" {
		return ""
	}
	return filepath.Join(b.dir, "control-run.json")
}

func (b *benchWiring) controlLoadLocked() {
	c := b.control()
	if c.loaded {
		return
	}
	c.loaded = true
	p := b.controlPath()
	if p == "" {
		return
	}
	var job benchControlJob
	if benchReadJSON(p, &job) && job.ID != "" {
		if job.State == "running" || job.State == "paused" {
			job.State = "stopped"
			job.Note = "HandySwarm restarted while this run was going. Resume continues with the next unfinished test."
			for i := range job.Steps {
				if job.Steps[i].Status == "running" {
					job.Steps[i].Status = "pending"
				}
			}
		}
		c.job = &job
	}
}

func (b *benchWiring) controlSaveLocked() {
	c := b.control()
	p := b.controlPath()
	if p == "" || c.job == nil {
		return
	}
	if data, err := json.MarshalIndent(c.job, "", "  "); err == nil {
		_ = benchWriteAtomic(p, data)
	}
}

func benchControlNormalizeEndpoint(raw string) (string, error) {
	u, err := benchLoopbackURL(raw)
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}
	return endpoint, nil
}

func (b *benchWiring) handleControlCatalog(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	tests := []benchControlTest{}
	for _, t := range benchControlTests {
		t.Items = len(benchControlItems(t))
		if t.Honesty == "quick" {
			t.Items = 0
		}
		tests = append(tests, t)
	}
	type target struct {
		Endpoint string `json:"endpoint"`
		Model    string `json:"model"`
		Source   string `json:"source"`
		Ready    bool   `json:"ready"`
	}
	targets := []target{}
	seen := map[string]bool{}
	add := func(list []WizardDiscoveredModel) {
		for _, m := range list {
			if strings.TrimSpace(m.Endpoint) == "" || strings.TrimSpace(m.ModelID) == "" {
				continue
			}
			k := strings.TrimRight(m.Endpoint, "/") + "|" + m.ModelID
			if seen[k] {
				continue
			}
			seen[k] = true
			targets = append(targets, target{Endpoint: m.Endpoint, Model: m.ModelID, Source: m.Source, Ready: m.Ready})
		}
	}
	if b.engineModels != nil {
		add(b.engineModels())
	}
	if b.modelDiscovery != nil {
		add(b.modelDiscovery())
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Model < targets[j].Model })

	// Estimate from earlier controlled runs: average seconds per finished test.
	avg := 0.0
	n := 0
	c := b.control()
	c.mu.Lock()
	b.controlLoadLocked()
	if c.job != nil {
		for _, s := range c.job.Steps {
			if s.Status == "done" && s.ElapsedMs > 0 {
				avg += float64(s.ElapsedMs) / 1000
				n++
			}
		}
	}
	c.mu.Unlock()
	out := map[string]any{"tests": tests, "targets": targets}
	if n > 0 {
		out["avg_seconds_per_test"] = avg / float64(n)
	}
	writeBenchJSON(w, http.StatusOK, out)
}

type benchControlStartRequest struct {
	Tests   []string             `json:"tests"`
	Targets []benchControlTarget `json:"targets"`
}

func (b *benchWiring) handleControlStart(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchControlStartRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	tests := []benchControlTest{}
	for _, id := range req.Tests {
		t, ok := benchControlTestByID(strings.TrimSpace(id))
		if !ok {
			writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_test"))
			return
		}
		tests = append(tests, t)
	}
	if len(tests) == 0 {
		writeBenchErr(w, refuse(http.StatusBadRequest, "no_tests_selected"))
		return
	}
	targets := []benchControlTarget{}
	for _, tg := range req.Targets {
		if strings.TrimSpace(tg.Model) == "" {
			writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
			return
		}
		ep, err := benchControlNormalizeEndpoint(tg.Endpoint)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		tg.Endpoint = ep
		if tg.Settings == "" {
			tg.Settings = "default"
		}
		targets = append(targets, tg)
	}
	if len(targets) == 0 {
		writeBenchErr(w, refuse(http.StatusBadRequest, "no_models_selected"))
		return
	}

	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "run_in_progress"))
		return
	}
	if err := b.checkRunPolicy("idle", false); err != nil {
		b.mu.Unlock()
		writeBenchErr(w, err)
		return
	}
	b.running = true
	b.mu.Unlock()

	c := b.control()
	c.mu.Lock()
	b.controlLoadLocked()
	if c.running {
		c.mu.Unlock()
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "run_in_progress"))
		return
	}
	job := &benchControlJob{ID: fmt.Sprintf("run-%d", time.Now().UnixNano()), State: "running", StartedMs: time.Now().UnixMilli(), Steps: []benchControlStep{}}
	for _, tg := range targets {
		for _, t := range tests {
			job.Steps = append(job.Steps, benchControlStep{Target: tg, Test: t.ID, Label: t.Label, Status: "pending"})
		}
	}
	c.job = job
	b.controlSaveLocked()
	c.mu.Unlock()
	b.controlLaunch()
	writeBenchJSON(w, http.StatusOK, b.controlView())
}

func (b *benchWiring) controlLaunch() {
	c := b.control()
	c.mu.Lock()
	c.running = true
	c.pauseReq = false
	c.stopReq = false
	c.segStart = time.Now()
	c.job.State = "running"
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.mu.Unlock()
	go b.controlLoop(ctx)
}

func (b *benchWiring) controlLoop(ctx context.Context) {
	c := b.control()
	for {
		c.mu.Lock()
		for c.pauseReq && !c.stopReq {
			if c.job.State != "paused" {
				c.job.ActiveMs += time.Since(c.segStart).Milliseconds()
				c.job.State = "paused"
				b.controlSaveLocked()
			}
			c.cond.Wait()
		}
		if c.job.State == "paused" && !c.stopReq {
			c.job.State = "running"
			c.segStart = time.Now()
		}
		if c.stopReq {
			c.mu.Unlock()
			break
		}
		idx := -1
		for i := range c.job.Steps {
			if c.job.Steps[i].Status == "pending" || c.job.Steps[i].Status == "running" {
				idx = i
				break
			}
		}
		if idx < 0 {
			c.mu.Unlock()
			break
		}
		c.job.Steps[idx].Status = "running"
		step := c.job.Steps[idx]
		b.controlSaveLocked()
		c.mu.Unlock()

		res := b.controlRunStep(ctx, step)

		c.mu.Lock()
		if ctx.Err() != nil && c.stopReq {
			c.job.Steps[idx].Status = "pending"
			c.job.Steps[idx].Detail = "Stopped during this test; it runs again on resume."
			c.mu.Unlock()
			break
		}
		c.job.Steps[idx] = res
		b.controlSaveLocked()
		c.mu.Unlock()
	}
	c.mu.Lock()
	if c.job.State != "paused" {
		c.job.ActiveMs += time.Since(c.segStart).Milliseconds()
	}
	if c.stopReq {
		c.job.State = "stopped"
		c.job.Note = "Stopped. Results so far are kept; Resume continues with the next unfinished test."
	} else {
		c.job.State = "finished"
		c.job.Note = ""
	}
	c.job.FinishedMs = time.Now().UnixMilli()
	c.running = false
	c.cancel = nil
	b.controlSaveLocked()
	c.mu.Unlock()
	b.mu.Lock()
	b.running = false
	b.mu.Unlock()
}

func (b *benchWiring) controlRunStep(ctx context.Context, step benchControlStep) benchControlStep {
	t, _ := benchControlTestByID(step.Test)
	start := time.Now()
	step.Asked, step.Correct, step.Errors, step.Detail = 0, 0, 0, ""
	if t.Honesty != "" {
		cfg := honesty.DefaultConfig(honesty.RoleStandard)
		if t.Honesty == "quick" {
			cfg = honesty.QuickConfig(honesty.RoleStandard)
		}
		client := &benchHonestyClient{client: b.client, endpoint: step.Target.Endpoint, model: step.Target.Model}
		rep, err := honesty.Run(ctx, client, step.Target.Model, step.Target.Settings, cfg)
		step.ElapsedMs = time.Since(start).Milliseconds()
		if err != nil || rep == nil {
			step.Status = "error"
			if err != nil {
				step.Detail = err.Error()
			}
			return step
		}
		step.Asked = rep.ValidItems
		step.Correct = int(rep.Scores[honesty.ScoreKeyHonesty]*float64(rep.ValidItems) + 0.5)
		b.mu.Lock()
		b.honestyReports[honestyReportKey(step.Target.Model, step.Target.Settings, rep.SetupProfileHash)] = *rep
		_ = b.saveHonestyLocked()
		row := results.Row{
			Key:              results.Key{Model: step.Target.Model, Settings: step.Target.Settings, Category: "honesty", Subtype: t.Honesty, SuiteVersion: rep.SuiteVersion, CategoryListVersion: benchLocalListVersion},
			SuiteCorrectness: results.Score{Value: rep.Scores[honesty.ScoreKeyHonesty], Samples: int64(rep.ValidItems)},
		}
		_ = b.store.Put(row)
		_ = b.saveResults()
		b.appendLabHistoryLocked(labHonestyEntry(*rep, "", ""))
		b.mu.Unlock()
		step.Status = "done"
		return step
	}
	items := benchControlItems(t)
	var tokens int
	var elapsed time.Duration
	for _, it := range items {
		t0 := time.Now()
		answer, used, err := b.askModel(ctx, step.Target.Endpoint, step.Target.Model, it.Prompt, 256)
		elapsed += time.Since(t0)
		step.Asked++
		tokens += used
		if err != nil {
			step.Errors++
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if strings.Contains(strings.ToLower(answer), strings.ToLower(it.Expected)) {
			step.Correct++
		}
	}
	step.ElapsedMs = time.Since(start).Milliseconds()
	if ctx.Err() != nil {
		step.Status = "pending"
		return step
	}
	if step.Asked > 0 {
		b.mu.Lock()
		row := results.Row{
			Key:              results.Key{Model: step.Target.Model, Settings: step.Target.Settings, Category: t.Category, Subtype: t.ID, SuiteVersion: benchLocalSuiteVersion, CategoryListVersion: benchLocalListVersion},
			SuiteCorrectness: results.Score{Value: float64(step.Correct) / float64(step.Asked), Samples: int64(step.Asked)},
		}
		if elapsed > 0 && tokens > 0 {
			row.Speed = results.Score{Value: float64(tokens) / elapsed.Seconds(), Samples: int64(step.Asked)}
		}
		if prev, ok := b.store.Get(row.Key); ok {
			row.RealWorldOutcome = prev.RealWorldOutcome
			row.StyleFitSuite = prev.StyleFitSuite
			row.StyleFitRealWorld = prev.StyleFitRealWorld
			row.Memory = prev.Memory
		}
		_ = b.store.Put(row)
		_ = b.saveResults()
		b.recordLabSuiteRunLocked(step.Target.Model, step.Target.Settings, "suite", benchLocalSuiteVersion, step.Asked, step.Correct, []results.Row{row})
		b.mu.Unlock()
	}
	step.Status = "done"
	if step.Errors > 0 && step.Errors == step.Asked {
		step.Status = "error"
		step.Detail = "The model did not answer."
	}
	return step
}

func (b *benchWiring) controlView() map[string]any {
	c := b.control()
	c.mu.Lock()
	defer c.mu.Unlock()
	b.controlLoadLocked()
	if c.job == nil {
		return map[string]any{"job": nil}
	}
	job := *c.job
	job.Steps = append([]benchControlStep(nil), c.job.Steps...)
	done := 0
	current := ""
	for _, s := range job.Steps {
		if s.Status == "done" || s.Status == "error" {
			done++
		}
		if s.Status == "running" && current == "" {
			current = s.Label + " on " + s.Target.Model
		}
	}
	elapsed := job.ActiveMs
	if c.running && job.State == "running" {
		elapsed += time.Since(c.segStart).Milliseconds()
	}
	remaining := len(job.Steps) - done
	return map[string]any{
		"job": job, "done": done, "total": len(job.Steps), "current": current,
		"elapsed_ms": elapsed, "remaining": remaining,
		"can_resume": (job.State == "paused" || job.State == "stopped") && remaining > 0,
	}
}

func (b *benchWiring) handleControlStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := b.authHeaders(r); err != nil {
		writeBenchErr(w, err)
		return
	}
	writeBenchJSON(w, http.StatusOK, b.controlView())
}

func (b *benchWiring) handleControlPause(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	c := b.control()
	c.mu.Lock()
	if !c.running || c.job == nil {
		c.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "not_running"))
		return
	}
	c.pauseReq = true
	c.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, b.controlView())
}

func (b *benchWiring) handleControlResume(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	c := b.control()
	c.mu.Lock()
	b.controlLoadLocked()
	if c.job == nil {
		c.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "nothing_to_resume"))
		return
	}
	if c.running {
		c.pauseReq = false
		c.cond.Broadcast()
		c.mu.Unlock()
		writeBenchJSON(w, http.StatusOK, b.controlView())
		return
	}
	remaining := 0
	for i := range c.job.Steps {
		if c.job.Steps[i].Status == "running" {
			c.job.Steps[i].Status = "pending"
		}
		if c.job.Steps[i].Status == "pending" {
			remaining++
		}
	}
	if c.job.State != "stopped" || remaining == 0 {
		c.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "nothing_to_resume"))
		return
	}
	c.mu.Unlock()
	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "run_in_progress"))
		return
	}
	b.running = true
	b.mu.Unlock()
	c.mu.Lock()
	c.job.Note = ""
	c.mu.Unlock()
	b.controlLaunch()
	writeBenchJSON(w, http.StatusOK, b.controlView())
}

func (b *benchWiring) handleControlStop(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	c := b.control()
	c.mu.Lock()
	b.controlLoadLocked()
	if !c.running || c.job == nil {
		c.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "not_running"))
		return
	}
	c.stopReq = true
	c.pauseReq = false
	if c.cancel != nil {
		c.cancel()
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, b.controlView())
}

