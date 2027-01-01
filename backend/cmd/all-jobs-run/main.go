// all-jobs-run runs chunked swarm jobs against OpenAI-compatible model servers
// described in a JSON config file. API keys are read from files at run time
// and are never printed or written. Shared models are serialized one request at
// a time, polling /slots and counting busy-wait time separately from work time.
//
//	all-jobs-run -jobs jobs.json -out <dir> [-only name]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/swarmdecomp"
)

type workerSpec struct {
	ID      string `json:"id"`
	Host    string `json:"host"`
	URL     string `json:"url"`
	Model   string `json:"model"`
	Family  string `json:"family"`
	Role    string `json:"role"`
	NCtx    int    `json:"n_ctx"`
	KeyFile string `json:"key_file,omitempty"`
}

type jobSpec struct {
	Name          string                  `json:"name"`
	Kind          string                  `json:"kind"`
	Objective     string                  `json:"objective"`
	PassCondition string                  `json:"pass_condition"`
	Items         []swarmdecomp.InputItem `json:"items"`
	Force         bool                    `json:"force_decompose"`
	FailUnit      string                  `json:"fail_unit,omitempty"`
}

type config struct {
	Workers []workerSpec `json:"workers"`
	Jobs    []jobSpec    `json:"jobs"`
}

// gated serializes calls per worker endpoint, waits while a shared model is
// busy with another caller, and records wait time separately from work time.
type gated struct {
	inner     swarmdecomp.UnitDispatcher
	mu        sync.Mutex
	locks     map[string]*sync.Mutex
	keys      map[string]string
	urls      map[string]string
	waitByJob map[string]time.Duration
	failUnit  map[string]string
	log       *os.File
}

func probeBusy(url, key string) (bool, bool) {
	req, err := http.NewRequest("GET", strings.TrimRight(url, "/")+"/slots", nil)
	if err != nil {
		return false, false
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	var slots []struct {
		IsProcessing bool `json:"is_processing"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&slots) != nil {
		return false, false
	}
	for _, s := range slots {
		if s.IsProcessing {
			return true, true
		}
	}
	return false, true
}

func (g *gated) Submit(ctx context.Context, req swarmdecomp.UnitDispatchRequest) (swarmdecomp.UnitDispatchResult, error) {
	g.mu.Lock()
	targetFail := g.failUnit[req.JobID]
	g.mu.Unlock()
	if targetFail != "" && req.UnitID == targetFail {
		fmt.Fprintf(g.log, "%s job=%s worker=%s unit=%s simulated_failure attempt=%d\n",
			time.Now().Format("15:04:05"), req.JobID, req.Worker.ID, req.UnitID, req.Attempt)
		return swarmdecomp.UnitDispatchResult{}, errors.New("simulated worker unavailable for partial-result test")
	}

	id := req.Worker.ID
	g.mu.Lock()
	l := g.locks[id]
	if l == nil {
		l = &sync.Mutex{}
		g.locks[id] = l
	}
	g.mu.Unlock()
	l.Lock()
	defer l.Unlock()

	waited := time.Duration(0)
	for {
		b, known := probeBusy(g.urls[id], g.keys[id])
		if known && !b {
			break
		}
		if waited > 40*time.Minute {
			break
		}
		select {
		case <-ctx.Done():
			return swarmdecomp.UnitDispatchResult{}, ctx.Err()
		case <-time.After(10 * time.Second):
		}
		waited += 10 * time.Second
	}
	if waited > 0 {
		g.mu.Lock()
		g.waitByJob[req.JobID] += waited
		g.mu.Unlock()
		fmt.Fprintf(g.log, "waited %s for %s before %s/%s\n", waited, id, req.JobID, req.UnitID)
	}
	start := time.Now()
	res, err := g.inner.Submit(ctx, req)
	fmt.Fprintf(g.log, "%s job=%s worker=%s unit=%s role=%s attempt=%d secs=%.1f in=%d out=%d finish=%s err=%v\n",
		time.Now().Format("15:04:05"), req.JobID, id, req.UnitID, req.Role, req.Attempt,
		time.Since(start).Seconds(), res.PromptTokens, res.CompletionTokens, res.FinishReason, err)
	return res, err
}

func (g *gated) Cancel(ctx context.Context, id string) error { return g.inner.Cancel(ctx, id) }

func (g *gated) waitSeconds(jobID string) float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.waitByJob[jobID].Seconds()
}

func main() {
	jobsPath := flag.String("jobs", "", "jobs and workers JSON")
	out := flag.String("out", "", "output directory")
	only := flag.String("only", "", "run only this job name")
	flag.Parse()
	if *jobsPath == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "-jobs and -out are required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*jobsPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	logf, err := os.OpenFile(filepath.Join(*out, "calls.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer logf.Close()

	keys := map[string]string{}
	urls := map[string]string{}
	var workers []swarmdecomp.Worker
	for _, w := range cfg.Workers {
		if w.KeyFile != "" {
			b, err := os.ReadFile(w.KeyFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, "cannot read key file for", w.ID)
				os.Exit(1)
			}
			keys[w.ID] = strings.TrimSpace(string(b))
		}
		urls[w.ID] = w.URL
		role := swarmdecomp.RoleGeneral
		if w.Role == "checker" {
			role = swarmdecomp.RoleChecker
		}
		workers = append(workers, swarmdecomp.Worker{
			ID: w.ID, HostID: w.Host, Model: w.Model, ModelFamily: w.Family, Role: role,
			NCtx: w.NCtx, OutputReservation: 4096, CapabilityScore: 80, MaxConcurrency: 1,
			Endpoint: w.URL, Awake: true,
		})
	}
	httpDisp := swarmdecomp.NewHTTPUnitDispatcher(swarmdecomp.HTTPUnitDispatcherConfig{
		Timeout:     20 * time.Minute,
		KeyResolver: func(id string) string { return keys[id] },
	})
	g := &gated{
		inner:     httpDisp,
		locks:     map[string]*sync.Mutex{},
		keys:      keys,
		urls:      urls,
		waitByJob: map[string]time.Duration{},
		failUnit:  map[string]string{},
		log:       logf,
	}
	planner := swarmdecomp.NewDispatcherPlannerClient(g, nil)

	for _, js := range cfg.Jobs {
		if *only != "" && js.Name != *only {
			continue
		}
		if js.FailUnit != "" {
			g.mu.Lock()
			g.failUnit[js.Name] = js.FailUnit
			g.mu.Unlock()
		}
		root := filepath.Join(*out, js.Name)
		_ = os.MkdirAll(root, 0o755)
		jr, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{
			StateDir:       filepath.Join(root, "state"),
			Planner:        planner,
			Dispatcher:     g,
			WorkerProvider: func(context.Context) []swarmdecomp.Worker { return workers },
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		req := swarmdecomp.ChunkedJobRequest{
			JobID: js.Name, Objective: js.Objective, PassCondition: js.PassCondition,
			TaskClass: swarmdecomp.TaskClass(js.Kind), Items: js.Items, ForceDecompose: js.Force,
			UnitTimeoutSec: 900, RequireChecker: false,
		}
		start := time.Now()
		st, err := jr.StartJob(context.Background(), req)
		if err != nil {
			fmt.Println(js.Name, "start error:", err)
			continue
		}
		fin, err := jr.WaitJob(context.Background(), st.JobID)
		elapsed := time.Since(start).Seconds()
		if err != nil {
			fmt.Println(js.Name, "wait error:", err)
			continue
		}
		waitS := g.waitSeconds(js.Name)
		workS := elapsed - waitS
		if workS < 0 {
			workS = 0
		}
		data, _ := json.MarshalIndent(fin, "", "  ")
		_ = os.WriteFile(filepath.Join(root, "state.json"), data, 0o644)
		_ = os.WriteFile(filepath.Join(root, "result.txt"), []byte(fin.UserView), 0o644)
		units := 0
		if fin.Plan != nil {
			units = len(fin.Plan.Units)
		}
		fmt.Printf("%s kind=%s detected=%s status=%s total=%.1f wait=%.1f work=%.1f units=%d checker=%s (%s) missing=%d notices=%d err=%s\n",
			js.Name, js.Kind, fin.DetectedTaskClass, fin.Status, elapsed, waitS, workS, units,
			fin.Checker.Status, fin.Checker.ModelID, len(fin.MissingParts), len(fin.Notices), fin.Error)
	}
}
