package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type modelTuningVariant struct {
	ID         string             `json:"id"`
	Label      string             `json:"label"`
	Settings   localModelSettings `json:"settings"`
	Status     string             `json:"status"`
	Correct    int                `json:"correct"`
	Asked      int                `json:"asked"`
	ElapsedMs  float64            `json:"elapsed_ms"`
	RoundsMs   []float64          `json:"rounds_ms"`
	Difference float64            `json:"difference_percent"`
	Verdict    string             `json:"verdict"`
	Error      string             `json:"error,omitempty"`
}

type modelTuningRun struct {
	ID        string               `json:"id"`
	ProfileID string               `json:"profile_id"`
	Revision  int                  `json:"revision"`
	Status    string               `json:"status"`
	Tasks     []string             `json:"tasks"`
	Rounds    int                  `json:"rounds"`
	Completed int                  `json:"completed"`
	Total     int                  `json:"total"`
	Variants  []modelTuningVariant `json:"variants"`
	Applied   string               `json:"applied,omitempty"`
	Error     string               `json:"error,omitempty"`
}

type modelTuningState struct {
	run    *modelTuningRun
	cancel context.CancelFunc
	done   chan struct{}
	loaded bool
	runs   map[string]*modelTuningRun
}

func tuningCandidates(base localModelSettings) []modelTuningVariant {
	out := []modelTuningVariant{{ID: "baseline", Label: "Current settings", Settings: base, Status: "waiting"}}
	add := func(id, label string, s localModelSettings) {
		for _, v := range out {
			if v.Settings == s {
				return
			}
		}
		if validateLocalSettings(s) == nil {
			out = append(out, modelTuningVariant{ID: id, Label: label, Settings: s, Status: "waiting"})
		}
	}
	s := base
	s.Threads = base.Threads / 2
	if s.Threads < 1 {
		s.Threads = 1
	}
	add("fewer-threads", "Fewer CPU threads", s)
	s = base
	s.Threads = base.Threads * 2
	if s.Threads > runtime.NumCPU() {
		s.Threads = runtime.NumCPU()
	}
	add("more-threads", "More CPU threads", s)
	s = base
	if base.FlashAttention == "on" {
		s.FlashAttention = "off"
		add("flash-off", "Flash attention off", s)
	} else {
		s.FlashAttention = "on"
		add("flash-on", "Flash attention on", s)
	}
	s = base
	s.CacheType = "q8_0"
	add("smaller-cache", "Compressed memory cache", s)
	s = base
	s.Batch = 128
	add("smaller-batch", "Smaller batch size", s)
	return out
}

func (s *localModelServers) tuningPath() string {
	return filepath.Join(filepath.Dir(s.path), "tuning.json")
}

// tuningLocked loads persisted comparisons. An interrupted comparison cannot be applied.
func (s *localModelServers) tuningLocked() *modelTuningState {
	if s.tuning == nil {
		s.tuning = &modelTuningState{}
	}
	t := s.tuning
	if !t.loaded {
		t.loaded = true
		t.runs = map[string]*modelTuningRun{}
		raw, err := os.ReadFile(s.tuningPath())
		if err == nil {
			var saved map[string]*modelTuningRun
			if json.Unmarshal(raw, &saved) == nil && saved != nil {
				t.runs = saved
			}
		}
		for _, r := range t.runs {
			if r != nil && r.Status == "running" {
				r.Status = "interrupted"
				r.Error = "The app stopped during this comparison. Run it again."
			}
		}
	}
	return t
}

func cloneTuning(r *modelTuningRun) *modelTuningRun {
	if r == nil {
		return nil
	}
	c := *r
	c.Tasks = append([]string{}, r.Tasks...)
	c.Variants = append([]modelTuningVariant{}, r.Variants...)
	for i := range c.Variants {
		c.Variants[i].RoundsMs = append([]float64{}, r.Variants[i].RoundsMs...)
	}
	return &c
}

func (s *localModelServers) saveTuningLocked() error {
	t := s.tuningLocked()
	if err := os.MkdirAll(filepath.Dir(s.tuningPath()), 0o700); err != nil {
		return err
	}
	return modelSaveJSON(s.tuningPath(), t.runs)
}

func tuningItems(limit int) []benchItem {
	var items []benchItem
	seen := map[string]bool{}
	for _, it := range builtinBenchItems {
		cat := it.Category
		if it.ID == "reasoning-1" {
			continue
		}
		if !seen[cat] {
			seen[cat] = true
			items = append(items, it)
		}
		if len(items) == 3 {
			break
		}
	}
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}

func tuningAnswer(ctx context.Context, client *http.Client, p localModelProfile, it benchItem, maxTokens int) (bool, error) {
	body, _ := json.Marshal(map[string]any{
		"model": p.ID, "stream": false, "temperature": 0, "seed": 1,
		"max_tokens": maxTokens, "cache_prompt": false,
		"messages": []map[string]string{{"role": "user", "content": it.Prompt}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint()+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("The model server returned HTTP %d.", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return false, errors.New("The model server returned an unreadable answer.")
	}
	return strings.Contains(strings.ToLower(out.Choices[0].Message.Content), strings.ToLower(it.Expected)), nil
}

func compareTuning(base modelTuningVariant, v *modelTuningVariant) {
	if v.Status != "completed" || base.Status != "completed" {
		v.Verdict = "incomplete"
		return
	}
	if v.ID == base.ID {
		v.Verdict = "baseline"
		return
	}
	if base.ElapsedMs <= 0 || v.ElapsedMs <= 0 {
		v.Verdict = "incomplete"
		return
	}
	v.Difference = (v.ElapsedMs - base.ElapsedMs) / base.ElapsedMs * 100
	if v.Correct < base.Correct {
		v.Verdict = "less_accurate"
		return
	}
	if len(base.RoundsMs) != len(v.RoundsMs) || len(v.RoundsMs) < 2 {
		v.Verdict = "too_close"
		return
	}
	faster, slower := true, true
	for i := range v.RoundsMs {
		if v.RoundsMs[i] >= base.RoundsMs[i] {
			faster = false
		}
		if v.RoundsMs[i] <= base.RoundsMs[i] {
			slower = false
		}
	}
	switch {
	case math.Abs(v.Difference) < 10:
		v.Verdict = "too_close"
	case faster:
		v.Verdict = "faster"
	case slower:
		v.Verdict = "slower"
	default:
		v.Verdict = "too_close"
	}
}

func (s *localModelServers) restartWith(ctx context.Context, p localModelProfile) error {
	if err := s.stop(p.ID); err != nil {
		return err
	}
	return s.launch(ctx, p)
}

func (s *localModelServers) runTuning(ctx context.Context, original localModelProfile, run *modelTuningRun, items []benchItem, perVariant time.Duration) {
	wasRunning := s.active(original.ID)
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	var runErr error
	for i := range run.Variants {
		if ctx.Err() != nil {
			runErr = ctx.Err()
			break
		}
		s.mu.Lock()
		run.Variants[i].Status = "running"
		s.mu.Unlock()
		p := original
		p.Settings = run.Variants[i].Settings
		vctx, cancel := context.WithTimeout(ctx, perVariant)
		err := s.restartWith(vctx, p)
		if err == nil {
			// Warm up once; warm-up time is excluded from the measurements.
			_, err = tuningAnswer(vctx, client, p, items[0], 8)
		}
		if err == nil {
			for round := 0; round < run.Rounds && err == nil; round++ {
				start := time.Now()
				for _, it := range items {
					var correct bool
					correct, err = tuningAnswer(vctx, client, p, it, 32)
					s.mu.Lock()
					run.Variants[i].Asked++
					if correct {
						run.Variants[i].Correct++
					}
					run.Completed++
					s.mu.Unlock()
					if err != nil {
						break
					}
				}
				elapsed := float64(time.Since(start).Microseconds()) / 1000
				s.mu.Lock()
				run.Variants[i].RoundsMs = append(run.Variants[i].RoundsMs, elapsed)
				run.Variants[i].ElapsedMs += elapsed
				s.mu.Unlock()
			}
		}
		cancel()
		stopErr := s.stop(p.ID)
		if err == nil {
			err = stopErr
		}
		s.mu.Lock()
		if err != nil {
			run.Variants[i].Status = "failed"
			run.Variants[i].Error = plainModelStartError(err)
		} else {
			run.Variants[i].Status = "completed"
		}
		s.mu.Unlock()
		if stopErr != nil {
			runErr = stopErr
			break
		}
	}

	// Always restore the settings and running state that existed before the test.
	restoreCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	var restoreErr error
	if !closed {
		if wasRunning {
			restoreErr = s.restartWith(restoreCtx, original)
		} else {
			restoreErr = s.stop(original.ID)
			if restoreErr == nil {
				restoreErr = s.register(original)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run.Status = "completed"
	if runErr != nil {
		run.Status = "failed"
		run.Error = plainModelStartError(runErr)
	}
	if ctx.Err() != nil {
		run.Status = "cancelled"
		run.Error = ""
	}
	for _, v := range run.Variants {
		if run.Status == "completed" && v.Status != "completed" {
			// Other successful variants may still be chosen.
			if v.ID == "baseline" {
				run.Status = "failed"
				run.Error = v.Error
			}
		}
	}
	if restoreErr != nil {
		run.Status = "failed"
		run.Error = "The original model server settings could not be restored: " + plainModelStartError(restoreErr)
	}
	for i := range run.Variants {
		compareTuning(run.Variants[0], &run.Variants[i])
	}
	if err := s.saveTuningLocked(); err != nil {
		run.Status = "failed"
		run.Error = "The comparison results could not be saved."
	}
	s.setResultLocked(original.ID, restoreErr)
}

func (s *localModelServers) setResultLocked(id string, err error) {
	rt := s.stateLocked(id)
	rt.err = ""
	if err != nil {
		rt.err = plainModelStartError(err)
	}
}

// changeSettings switches to validated settings and restores the old server if the switch fails.
func (s *localModelServers) changeSettings(ctx context.Context, old, next localModelProfile) error {
	wasRunning := s.active(old.ID)
	if err := validateLocalSettings(next.Settings); err != nil {
		return err
	}
	if err := s.stop(old.ID); err != nil {
		return err
	}
	if err := s.store(next); err != nil {
		if wasRunning {
			_ = s.launch(context.Background(), old)
		}
		return err
	}
	if err := s.launch(ctx, next); err != nil {
		_ = s.stop(next.ID)
		rollback := s.store(old)
		if rollback != nil {
			return fmt.Errorf("The new settings failed and the previous settings could not be saved: %v; %v", err, rollback)
		}
		if wasRunning {
			if startErr := s.launch(context.Background(), old); startErr != nil {
				return fmt.Errorf("The new settings failed. Previous settings were saved, but the server did not restart: %v", startErr)
			}
		} else {
			_ = s.register(old)
		}
		return fmt.Errorf("The new settings failed, so the previous settings were restored: %v", plainModelStartError(err))
	}
	s.setResult(next.ID, nil)
	return nil
}
