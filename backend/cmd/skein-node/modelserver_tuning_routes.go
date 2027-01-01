package main

import (
	"context"
	"errors"
	"net/http"
	"time"
)

func (s *localModelServers) serveExtensions(w http.ResponseWriter, r *http.Request, route string, raw []byte, principal string) bool {
	if route == "/lines" {
		s.serveModelLines(w, r, principal, raw)
		return true
	}
	switch route {
	case "/tuning/state", "/tuning/run", "/tuning/apply", "/tuning/undo", "/tuning/cancel":
	default:
		return false
	}
	var req struct {
		ID       string   `json:"id"`
		RunID    string   `json:"run_id,omitempty"`
		Variant  string   `json:"variant,omitempty"`
		Variants []string `json:"variants,omitempty"`
		Confirm  bool     `json:"confirm,omitempty"`
		Revision int      `json:"revision,omitempty"`
	}
	if !decodeModelFlow(w, raw, &req) {
		return true
	}
	p, ok := s.get(req.ID)
	if !ok {
		modelFlowError(w, 404, "The model server profile was not found.")
		return true
	}
	if route == "/tuning/state" {
		s.mu.Lock()
		t := s.tuningLocked()
		run := cloneTuning(t.runs[p.ID])
		busy := t.run != nil
		s.mu.Unlock()
		current, _ := s.get(p.ID)
		writeBenchJSON(w, 200, map[string]any{"run": run, "candidates": tuningCandidates(current.Settings), "busy": busy})
		return true
	}
	if route == "/tuning/cancel" {
		s.mu.Lock()
		t := s.tuningLocked()
		if t.run != nil && t.run.ProfileID == p.ID && t.cancel != nil {
			t.cancel()
		}
		s.mu.Unlock()
		writeBenchJSON(w, 200, map[string]any{"cancelled": true})
		return true
	}
	if !s.op.TryLock() {
		modelFlowError(w, 409, "Another model server operation is in progress. Wait for it to finish.")
		return true
	}
	release := true
	defer func() {
		if release {
			s.op.Unlock()
		}
	}()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		modelFlowError(w, 503, "HandySwarm is shutting down.")
		return true
	}
	p, _ = s.get(req.ID)

	if route == "/tuning/run" {
		if err := s.beginTuning(p, req.Variants); err != nil {
			modelFlowError(w, 409, err.Error())
			return true
		}
		release = false
		writeBenchJSON(w, 202, map[string]any{"started": true})
		return true
	}
	if !req.Confirm {
		modelFlowError(w, 400, "Choose and confirm the settings to apply.")
		return true
	}
	next := p
	if route == "/tuning/apply" {
		s.mu.Lock()
		run := cloneTuning(s.tuningLocked().runs[p.ID])
		s.mu.Unlock()
		if run == nil || run.ID != req.RunID || run.Status != "completed" {
			modelFlowError(w, 409, "There is no completed comparison to apply.")
			return true
		}
		if run.Revision != p.Revision {
			modelFlowError(w, 409, "The model server setup changed after this comparison. Run the comparison again.")
			return true
		}
		found := false
		for _, v := range run.Variants {
			if v.ID == req.Variant && v.Status == "completed" {
				next.Settings = v.Settings
				found = true
			}
		}
		if !found {
			modelFlowError(w, 409, "Only a variant that completed the comparison can be applied.")
			return true
		}
		if next.Settings == p.Settings {
			modelFlowError(w, 409, "These settings are already in use.")
			return true
		}
		prev := p.Settings
		next.Previous = &prev
	} else {
		if p.Previous == nil {
			modelFlowError(w, 409, "There is no tuning change to undo.")
			return true
		}
		if req.Revision != p.Revision {
			modelFlowError(w, 409, "The model server setup changed. Refresh and try again.")
			return true
		}
		next.Settings = *p.Previous
		next.Previous = nil
	}
	next.Revision++
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s.mu.Lock()
	rt := s.stateLocked(p.ID)
	rt.starting = true
	done := make(chan struct{})
	rt.done = done
	rt.cancel = cancel
	s.mu.Unlock()
	err := s.changeSettings(ctx, p, next)
	if err == nil && route == "/tuning/apply" {
		s.mu.Lock()
		if run := s.tuningLocked().runs[p.ID]; run != nil {
			run.Applied = req.Variant
			_ = s.saveTuningLocked()
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	rt.starting = false
	rt.cancel = nil
	close(done)
	s.mu.Unlock()
	if err != nil {
		modelFlowError(w, 409, err.Error())
		return true
	}
	updated, _ := s.get(p.ID)
	writeBenchJSON(w, 200, updated)
	return true
}

func (s *localModelServers) beginTuning(p localModelProfile, selected []string) error {
	if len(selected) < 1 || len(selected) > 5 {
		return errors.New("Choose between one and five variants to compare.")
	}
	candidates := tuningCandidates(p.Settings)
	variants := []modelTuningVariant{candidates[0]}
	seen := map[string]bool{"baseline": true}
	for _, id := range selected {
		if seen[id] {
			return errors.New("The selected variants are invalid.")
		}
		seen[id] = true
		found := false
		for _, c := range candidates {
			if c.ID == id {
				variants = append(variants, c)
				found = true
			}
		}
		if !found {
			return errors.New("The selected variants are invalid.")
		}
	}
	if _, err := s.verified(p); err != nil {
		return err
	}
	if s.find() == "" {
		return errors.New(noModelEngine)
	}
	if err := s.availability(true); err != nil {
		return err
	}
	var b *benchWiring
	if s.f.p != nil {
		b = s.f.p.bench
	}
	items := tuningItems(0)
	perVariant := 2 * time.Minute
	if b != nil {
		b.mu.Lock()
		if b.running {
			b.mu.Unlock()
			return errors.New("A benchmark is already running. Wait for it to finish.")
		}
		if err := b.checkRunPolicy("", false); err != nil {
			b.mu.Unlock()
			return fmtTuningPolicy(err)
		}
		policy := b.policy
		items = tuningItems(policy.MaxPromptsPerRun)
		if policy.MaxDurationSec > 0 {
			perVariant = time.Duration(policy.MaxDurationSec) * time.Second
			if perVariant < 30*time.Second {
				perVariant = 30 * time.Second
			}
		}
		if policy.MaxTokensPerRun > 0 && policy.MaxTokensPerRun < 1024 {
			b.mu.Unlock()
			return errors.New("The benchmark token limit is too small for a tuning comparison.")
		}
		if b.runs.Day != b.today() {
			b.runs = benchRunLog{Day: b.today()}
		}
		b.runs.Runs++
		if err := b.saveJSON("runs.json", b.runs); err != nil {
			b.mu.Unlock()
			return errors.New("The benchmark run could not be recorded.")
		}
		b.running = true
		b.mu.Unlock()
	}
	run := &modelTuningRun{ID: modelRandomID(), ProfileID: p.ID, Revision: p.Revision, Status: "running", Rounds: 2, Variants: variants}
	for _, it := range items {
		run.Tasks = append(run.Tasks, it.Prompt)
	}
	run.Total = len(items) * run.Rounds * len(variants)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.mu.Lock()
	t := s.tuningLocked()
	previous := t.runs[p.ID]
	t.runs[p.ID] = run
	if err := s.saveTuningLocked(); err != nil {
		if previous != nil {
			t.runs[p.ID] = previous
		} else {
			delete(t.runs, p.ID)
		}
		s.mu.Unlock()
		cancel()
		if b != nil {
			b.mu.Lock()
			b.running = false
			b.mu.Unlock()
		}
		return errors.New("The comparison could not be saved.")
	}
	t.run = run
	t.cancel = cancel
	t.done = done
	s.mu.Unlock()
	go func() {
		defer s.op.Unlock()
		s.runTuning(ctx, p, run, items, perVariant)
		if b != nil {
			b.mu.Lock()
			b.running = false
			b.mu.Unlock()
		}
		cancel()
		s.mu.Lock()
		t.run = nil
		t.cancel = nil
		close(done)
		s.mu.Unlock()
	}()
	return nil
}

func fmtTuningPolicy(err error) error {
	var ge *errGate89
	if errors.As(err, &ge) {
		switch ge.code {
		case "benchmarking_disabled":
			return errors.New("Benchmarking is disabled in the Benchmark Lab policy.")
		case "daily_run_cap_reached":
			return errors.New("The daily benchmark limit has been reached. Change the limit in Benchmark Lab or try again tomorrow.")
		case "outside_allowed_window":
			return errors.New("The Benchmark Lab policy does not allow tests at this time.")
		}
	}
	return err
}
