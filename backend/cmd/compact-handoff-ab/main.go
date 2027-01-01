// compact-handoff-ab runs the same split jobs with normal and compact
// model-to-model handoffs and compares them using the rule in
// docs/compact-handoff-ab.md.
//
// Dry run (fake model servers, no real models):
//
//	go run ./cmd/compact-handoff-ab -dry-run -repeats 3 -out /tmp/compact-ab-dry
//
// Live run (only when told the models are free):
//
//	go run ./cmd/compact-handoff-ab -repeats 3 -out <dir> \
//	  -worker-a http://worker-a.example:8000,model-a,family-a \
//	  -worker-b http://worker-b.example:8000,model-b,family-a \
//	  -checker  http://checker.example:8000,model-c,family-b
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/swarmdecomp"
)

type endpoint struct {
	URL, Model, Family string
}

func parseEndpoint(s string) (endpoint, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return endpoint{}, fmt.Errorf("want URL,model,family got %q", s)
	}
	return endpoint{strings.TrimRight(parts[0], "/"), parts[1], parts[2]}, nil
}

// meter records token usage per job by wrapping the dispatcher.
type meter struct {
	inner swarmdecomp.UnitDispatcher
	mu    sync.Mutex
	stats map[string]*usage
}

type usage struct {
	Prompt, Completion, Reasoning, Calls int
}

func (m *meter) Submit(ctx context.Context, req swarmdecomp.UnitDispatchRequest) (swarmdecomp.UnitDispatchResult, error) {
	res, err := m.inner.Submit(ctx, req)
	m.mu.Lock()
	u := m.stats[req.JobID]
	if u == nil {
		u = &usage{}
		m.stats[req.JobID] = u
	}
	u.Prompt += res.PromptTokens
	u.Completion += res.CompletionTokens
	u.Reasoning += res.ReasoningTokens
	u.Calls++
	m.mu.Unlock()
	return res, err
}

func (m *meter) Cancel(ctx context.Context, id string) error { return m.inner.Cancel(ctx, id) }

func (m *meter) get(job string) usage {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.stats[job]; u != nil {
		return *u
	}
	return usage{}
}

type jobSpec struct {
	Name   string
	Facts  []string
	Coding bool
	Build  func(jobID, workRoot string) (swarmdecomp.ChunkedJobRequest, error)
}

type runResult struct {
	Job            string   `json:"job"`
	Style          string   `json:"style"`
	Repeat         int      `json:"repeat"`
	Order          int      `json:"order_in_pair"`
	Seconds        float64  `json:"whole_job_seconds"`
	Status         string   `json:"status"`
	Error          string   `json:"error,omitempty"`
	PromptTokens   int      `json:"input_tokens"`
	OutputTokens   int      `json:"output_tokens"`
	ThinkingTokens int      `json:"thinking_tokens"`
	ModelCalls     int      `json:"model_calls"`
	TestsPassed    *bool    `json:"tests_passed,omitempty"`
	Checker        string   `json:"checker"`
	FactsFound     int      `json:"facts_found"`
	FactsTotal     int      `json:"facts_total"`
	MissingFacts   []string `json:"missing_facts,omitempty"`
	HiddenFailure  bool     `json:"hidden_failure"`
}

func main() {
	dry := flag.Bool("dry-run", false, "use fake model servers")
	repeats := flag.Int("repeats", 3, "repeats per job per style")
	out := flag.String("out", "", "output directory for results (required)")
	wa := flag.String("worker-a", "", "worker A as URL,model,family")
	wb := flag.String("worker-b", "", "worker B as URL,model,family")
	ch := flag.String("checker", "", "checker as URL,model,family (different family)")
	goFlag := flag.String("go", "", "absolute path of the go binary for sandboxed tests (default: detected)")
	flag.Parse()
	goBinaryPath = *goFlag
	if goBinaryPath == "" {
		goBinaryPath = findGoBinary()
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-out is required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}

	var a, b, c endpoint
	if *dry {
		srv := startFakeModels()
		a = endpoint{srv, "fake-worker-a", "family-alpha"}
		b = endpoint{srv, "fake-worker-b", "family-alpha"}
		c = endpoint{srv, "fake-checker", "family-beta"}
	} else {
		var err error
		if a, err = parseEndpoint(*wa); err != nil {
			fail(fmt.Errorf("-worker-a: %w", err))
		}
		if b, err = parseEndpoint(*wb); err != nil {
			fail(fmt.Errorf("-worker-b: %w", err))
		}
		if c, err = parseEndpoint(*ch); err != nil {
			fail(fmt.Errorf("-checker: %w", err))
		}
	}

	workers := []swarmdecomp.Worker{
		mkWorker("worker-a", "host-a", a, swarmdecomp.RoleGeneral),
		mkWorker("worker-b", "host-b", b, swarmdecomp.RoleGeneral),
		mkWorker("checker", "host-c", c, swarmdecomp.RoleChecker),
	}
	httpDisp := swarmdecomp.NewHTTPUnitDispatcher(swarmdecomp.HTTPUnitDispatcherConfig{Timeout: 15 * time.Minute})
	m := &meter{inner: httpDisp, stats: map[string]*usage{}}
	planner := swarmdecomp.NewDispatcherPlannerClient(m, nil)

	var results []runResult
	for _, spec := range jobs() {
		for rep := 1; rep <= *repeats; rep++ {
			order := []string{"normal", "compact"}
			if rep%2 == 0 {
				order = []string{"compact", "normal"}
			}
			for i, style := range order {
				r, err := runOne(spec, style, rep, i+1, *out, m, planner, workers)
				if err != nil {
					fail(err)
				}
				results = append(results, r)
				fmt.Printf("%-8s %-7s rep %d: status=%s time=%.2fs in=%d out=%d think=%d checker=%s facts=%d/%d\n",
					r.Job, r.Style, r.Repeat, r.Status, r.Seconds, r.PromptTokens, r.OutputTokens, r.ThinkingTokens, r.Checker, r.FactsFound, r.FactsTotal)
			}
		}
	}
	report := summarize(results, *dry)
	data, _ := json.MarshalIndent(map[string]any{"runs": results, "summary": report}, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "results.json"), data, 0o644); err != nil {
		fail(err)
	}
	fmt.Println(report["verdict"])
	fmt.Println("results:", filepath.Join(*out, "results.json"))
}

// goBinDirs lets the sandbox find the Go toolchain used to run this harness.
func findGoBinary() string {
	for _, d := range goBinDirs() {
		p := filepath.Join(d, "go")
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return real
		}
	}
	return "go"
}

func goBinDirs() []string {
	// The sandbox binds /usr, so a Go under /usr works there. A downloaded
	// toolchain under the module cache is trimmed and cannot run in the sandbox.
	for _, d := range []string{"/usr/local/bin", "/usr/local/go/bin", "/usr/bin"} {
		if st, err := os.Stat(filepath.Join(d, "go")); err == nil && !st.IsDir() {
			return []string{d}
		}
	}
	return nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func mkWorker(id, host string, e endpoint, role swarmdecomp.WorkerRole) swarmdecomp.Worker {
	return swarmdecomp.Worker{
		ID: id, Model: e.Model, ModelFamily: e.Family, HostID: host, Role: role,
		NCtx: 32768, OutputReservation: 4096, CapabilityScore: 80, MaxConcurrency: 1,
		Endpoint: e.URL, Awake: true,
	}
}

func runOne(spec jobSpec, style string, rep, order int, out string, m *meter, planner swarmdecomp.PlannerClient, workers []swarmdecomp.Worker) (runResult, error) {
	root := filepath.Join(out, fmt.Sprintf("%s-%s-r%d", spec.Name, style, rep))
	if err := os.MkdirAll(root, 0o755); err != nil {
		return runResult{}, err
	}
	req, err := spec.Build(fmt.Sprintf("%s-%s-r%d", spec.Name, style, rep), root)
	if err != nil {
		return runResult{}, err
	}
	req.HandoffStyle = style
	req.ForceDecompose = true
	req.RequireChecker = true
	jr, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{
		StateDir:       filepath.Join(root, "state"),
		WorktreeRoot:   filepath.Join(root, "worktrees"),
		Planner:        planner,
		Dispatcher:     m,
		CommandRunner:  swarmdecomp.NewSandboxedCommandRunner(swarmdecomp.SandboxRunnerConfig{ExtraPathDirs: goBinDirs()}),
		WorkerProvider: func(context.Context) []swarmdecomp.Worker { return workers },
	})
	if err != nil {
		return runResult{}, err
	}
	start := time.Now()
	st, err := jr.StartJob(context.Background(), req)
	if err != nil {
		return runResult{}, err
	}
	fin, err := jr.WaitJob(context.Background(), st.JobID)
	elapsed := time.Since(start).Seconds()
	if err != nil {
		return runResult{}, err
	}
	u := m.get(st.JobID)
	r := runResult{
		Job: spec.Name, Style: style, Repeat: rep, Order: order, Seconds: elapsed,
		Status: string(fin.Status), Error: fin.Error, PromptTokens: u.Prompt, OutputTokens: u.Completion,
		ThinkingTokens: u.Reasoning, ModelCalls: u.Calls, Checker: fin.Checker.Status,
	}
	if spec.Coding {
		// Each unit touches a different file, so the package tests are run once
		// on the merged result, inside the same sandbox the runner uses.
		passed := false
		if fin.Status == swarmdecomp.JobStatusCompleted && fin.Recombine.MergedWorktree != "" {
			sb := swarmdecomp.NewSandboxedCommandRunner(swarmdecomp.SandboxRunnerConfig{ExtraPathDirs: goBinDirs()})
			out, runErr := sb.Run(context.Background(), swarmdecomp.CommandRequest{WorkDir: fin.Recombine.MergedWorktree, Argv: []string{goBinary(), "test", "./"}, Timeout: 5 * time.Minute})
			passed = runErr == nil && out.ExitCode == 0
		}
		r.TestsPassed = &passed
	}
	text := fin.UserView + "\n" + fin.Recombine.MergedText
	if spec.Coding && fin.Recombine.MergedWorktree != "" {
		_ = filepath.Walk(fin.Recombine.MergedWorktree, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.HasSuffix(p, ".go") && !strings.Contains(p, "/.git/") {
				if b, rerr := os.ReadFile(p); rerr == nil {
					text += "\n" + string(b)
				}
			}
			return nil
		})
	}
	r.FactsTotal = len(spec.Facts)
	for _, f := range spec.Facts {
		if strings.Contains(text, f) {
			r.FactsFound++
		} else {
			r.MissingFacts = append(r.MissingFacts, f)
		}
	}
	if fin.Status == swarmdecomp.JobStatusCompleted {
		if fin.Checker.Status != "approved" {
			r.HiddenFailure = true
		}
		for _, up := range fin.Units {
			if up.Status != "completed" {
				r.HiddenFailure = true
			}
		}
		for _, h := range fin.Handoffs {
			if len(h.MissingFields) > 0 && h.Stage == "worker" && !strings.Contains(strings.Join(unitFailures(fin), " "), "compact_handoff_incomplete") {
				// An incomplete compact reply that was not recorded as a unit failure.
				r.HiddenFailure = true
			}
		}
	}
	return r, nil
}

func unitFailures(fin swarmdecomp.JobState) []string {
	var out []string
	for _, u := range fin.Units {
		out = append(out, u.FailureHistory...)
	}
	return out
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func summarize(results []runResult, dry bool) map[string]any {
	type agg struct {
		Runs, TestsPassed, Approvals, Facts, Hidden, Completed int
		Times                                                  []float64
		In, Out, Think                                         int
	}
	aggs := map[string]*agg{"normal": {}, "compact": {}}
	for _, r := range results {
		a := aggs[r.Style]
		a.Runs++
		if r.TestsPassed != nil && *r.TestsPassed {
			a.TestsPassed++
		}
		if r.Checker == "approved" {
			a.Approvals++
		}
		a.Facts += r.FactsFound
		if r.HiddenFailure {
			a.Hidden++
		}
		if r.Status == "completed" {
			a.Completed++
		}
		a.Times = append(a.Times, r.Seconds)
		a.In += r.PromptTokens
		a.Out += r.OutputTokens
		a.Think += r.ThinkingTokens
	}
	n, c := aggs["normal"], aggs["compact"]
	quality := c.TestsPassed >= n.TestsPassed && c.Approvals >= n.Approvals && c.Facts >= n.Facts && c.Hidden == 0
	faster := median(c.Times) < median(n.Times)
	verdict := "FAIL: keep normal as default"
	if quality && faster {
		verdict = "PASS: compact may become the default"
	}
	if dry {
		verdict = "DRY RUN (harness check only, not evidence): " + verdict
	}
	show := func(a *agg) map[string]any {
		return map[string]any{"runs": a.Runs, "completed": a.Completed, "tests_passed": a.TestsPassed, "checker_approved": a.Approvals,
			"facts_found": a.Facts, "hidden_failures": a.Hidden, "median_seconds": median(a.Times),
			"input_tokens": a.In, "output_tokens": a.Out, "thinking_tokens": a.Think}
	}
	return map[string]any{
		"rule":             "quality no worse (tests passed, checker approvals, surviving facts, no hidden failure) AND median whole-job time lower",
		"normal":           show(n),
		"compact":          show(c),
		"quality_no_worse": quality,
		"time_better":      faster,
		"verdict":          verdict,
	}
}

func gitInit(dir string, files map[string]string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for rel, body := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"-c", "user.name=ab", "-c", "user.email=ab@example.invalid", "commit", "-q", "-m", "base"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %v: %v %s", args, err, out)
		}
	}
	return nil
}
