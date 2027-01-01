package swarmdecomp

import (
	"context"
	"strings"
	"sync"
	"testing"
)

const compactSample = "RESULT: Bridge opened in 1912; it is not the oldest bridge.\n" +
	"EVIDENCE: See \"Annual Report, 1913\" at https://192.0.2.5/reports/1913?id=7 and file docs/bridge notes.md. Code: `if n != 0 { return -1 }`. Error text: exit status 2: permission denied\n" +
	"RISKS: The 3.5 km figure was not confirmed.\n" +
	"OPEN QUESTIONS: none"

func TestCompactHandoffPreservesExactText(t *testing.T) {
	h := ParseCompactHandoff(compactSample)
	if !h.Complete() {
		t.Fatalf("expected complete handoff, missing %v", h.Missing)
	}
	plain := PlainEnglishHandoff(compactSample)
	for _, want := range []string{
		"1912",
		"it is not the oldest bridge",
		"\"Annual Report, 1913\"",
		"https://192.0.2.5/reports/1913?id=7",
		"docs/bridge notes.md",
		"`if n != 0 { return -1 }`",
		"exit status 2: permission denied",
		"3.5 km",
		"was not confirmed",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain view lost %q:\n%s", want, plain)
		}
	}
	if !strings.HasPrefix(plain, "Result: ") || !strings.Contains(plain, "\nOpen questions: none") {
		t.Errorf("unexpected plain rendering:\n%s", plain)
	}
}

func TestCompactHandoffMissingField(t *testing.T) {
	raw := "RESULT: done\nEVIDENCE: table 4\nOPEN QUESTIONS: none"
	h := ParseCompactHandoff(raw)
	if h.Complete() || len(h.Missing) != 1 || h.Missing[0] != "RISKS" {
		t.Fatalf("expected RISKS missing, got %+v", h)
	}
	empty := ParseCompactHandoff("RESULT:\nEVIDENCE: a\nRISKS: none\nOPEN QUESTIONS: none")
	if empty.Complete() || empty.Missing[0] != "RESULT" {
		t.Fatalf("empty RESULT should count as missing, got %+v", empty)
	}
	plain := PlainEnglishHandoff(raw)
	if !strings.Contains(plain, "missing: RISKS") || !strings.Contains(plain, raw) {
		t.Fatalf("incomplete reply must be shown in full, got:\n%s", plain)
	}
	normal := "A normal paragraph with no labels."
	if PlainEnglishHandoff(normal) != normal {
		t.Fatalf("normal reply must be unchanged")
	}
}

func TestCompactHandoffFailureNotHidden(t *testing.T) {
	for _, c := range []struct {
		result string
		fail   bool
	}{
		{"Task failed: source unreachable", true},
		{"Could not open data.csv", true},
		{"Finished with no failures", false},
		{"The check did not fail", false},
		{"Summary written", false},
	} {
		h := ParseCompactHandoff("RESULT: " + c.result + "\nEVIDENCE: x\nRISKS: none\nOPEN QUESTIONS: none")
		if got := handoffReportsFailure(h); got != c.fail {
			t.Errorf("%q: failure=%v want %v", c.result, got, c.fail)
		}
	}
}

func TestHandoffStyleDefaultsAndFallback(t *testing.T) {
	if st, ok := NormalizeHandoffStyle(""); !ok || st != HandoffNormal {
		t.Fatalf("empty style must be normal")
	}
	if _, ok := NormalizeHandoffStyle("short"); ok {
		t.Fatalf("unknown style must be rejected")
	}
	r := &JobRunner{}
	w := makeTestWorker("w1", "host-a", "fam-a", RoleGeneral)
	if st, _ := r.handoffStyleFor(nil, ChunkedJobRequest{}, w); st != HandoffNormal {
		t.Fatalf("default must be normal, got %s", st)
	}
	if st, _ := r.handoffStyleFor(nil, ChunkedJobRequest{HandoffStyle: "compact"}, w); st != HandoffCompact {
		t.Fatalf("compact request should be compact, got %s", st)
	}
	st, why := r.handoffStyleFor(nil, ChunkedJobRequest{HandoffStyle: "compact", HandoffNormalModels: []string{strings.ToUpper(w.Model)}}, w)
	if st != HandoffNormal || why == "" {
		t.Fatalf("listed model must fall back to normal, got %s %q", st, why)
	}
	entry := &jobEntry{}
	r.markHandoffFallback(entry, w)
	if st, _ := r.handoffStyleFor(entry, ChunkedJobRequest{HandoffStyle: "compact"}, w); st != HandoffNormal {
		t.Fatalf("learned fallback must be normal")
	}
	other := makeTestWorker("w2", "host-b", "fam-a", RoleGeneral)
	if st, _ := r.handoffStyleFor(entry, ChunkedJobRequest{HandoffStyle: "compact"}, other); st != HandoffCompact {
		t.Fatalf("fallback must be per model")
	}
}

// proseJobFixture builds a two-unit non-coding job with a stub planner.
func proseJobFixture(t *testing.T, disp UnitDispatcher) (*JobRunner, []Worker) {
	t.Helper()
	w1 := makeTestWorker("writer-a", "host-alpha", "family-alpha", RoleGeneral)
	w2 := makeTestWorker("writer-b", "host-beta", "family-alpha", RoleGeneral)
	checker := makeTestWorker("checker-c", "host-gamma", "family-beta", RoleChecker)
	planner := runnerStubPlanner{fn: func(_ context.Context, req PlannerRequest) (DecompositionPlan, error) {
		return DecompositionPlan{
			JobID: req.Job.JobID, TaskClass: TaskResearch, PlannerWorkerID: req.Planner.ID,
			CoordinationMode: CoordParallel, StitchRule: StitchStrictBoundary,
			SharedContract: "Cite the source file for every fact",
			Units: []WorkUnit{
				{ID: "u1", Title: "Part one", TargetWorkerID: w1.ID, ItemPaths: []string{"a.md"}, Payload: "Source a.md: the library opened in 1912."},
				{ID: "u2", Title: "Part two", TargetWorkerID: w2.ID, ItemPaths: []string{"b.md"}, Payload: "Source b.md: the library holds 40,000 books."},
			},
		}, nil
	}}
	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir: t.TempDir(), Planner: planner, Dispatcher: disp,
		WorkerProvider: func(_ context.Context) []Worker { return []Worker{w1, w2, checker} },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	return jr, []Worker{w1, w2, checker}
}

func proseRequest(id, style string) ChunkedJobRequest {
	return ChunkedJobRequest{
		JobID: id, Objective: "Summarize the library sources", PassCondition: "Every fact cites its source",
		TaskClass: TaskResearch, ForceDecompose: true, RequireChecker: true, MaxRetries: 2,
		HandoffStyle: style,
		Items:        []InputItem{{Path: "a.md", Content: "Source a.md: the library opened in 1912."}, {Path: "b.md", Content: "Source b.md: the library holds 40,000 books."}},
	}
}

func TestCompactHandoffJobRecordsRawAndShowsPlain(t *testing.T) {
	var mu sync.Mutex
	compactPrompts := 0
	var checkerPrompt string
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		mu.Lock()
		defer mu.Unlock()
		if req.Role == RoleChecker {
			checkerPrompt = req.Prompt
			return UnitDispatchResult{Content: `{"verdict": "approved", "reason": "facts cited"}`}, nil
		}
		if strings.Contains(req.SystemPrompt, "Handoff style: compact") {
			compactPrompts++
		}
		if !strings.Contains(req.Prompt, "Objective: Summarize the library sources") {
			t.Errorf("objective must be sent in full")
		}
		body := "RESULT: Part " + req.UnitID + " done; the date is not disputed.\nEVIDENCE: a.md says 1912.\nRISKS: none\nOPEN QUESTIONS: none"
		return UnitDispatchResult{Content: body, FinishReason: "stop"}, nil
	}}
	jr, _ := proseJobFixture(t, disp)
	st, err := jr.StartJob(context.Background(), proseRequest("job-compact", "compact"))
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, _ := jr.WaitJob(context.Background(), st.JobID)
	if fin.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s: %s", fin.Status, fin.Error)
	}
	if compactPrompts != 2 {
		t.Fatalf("expected 2 compact worker prompts, got %d", compactPrompts)
	}
	if fin.Checker.Status != "approved" {
		t.Fatalf("checker verdict format broke: %+v", fin.Checker)
	}
	if !strings.Contains(checkerPrompt, "RESULT:") {
		t.Errorf("checker should read the compact replies as written:\n%s", checkerPrompt)
	}
	if !strings.Contains(fin.Recombine.MergedText, "RESULT:") {
		t.Errorf("raw merged text should be kept")
	}
	if strings.Contains(fin.UserView, "RESULT:") || !strings.Contains(fin.UserView, "Result: Part unit-1 done; the date is not disputed.") {
		t.Errorf("user view should be plain English:\n%s", fin.UserView)
	}
	rawWorkers := 0
	for _, h := range fin.Handoffs {
		if h.Stage == "worker" && strings.Contains(h.Raw, "RESULT:") {
			rawWorkers++
		}
	}
	if rawWorkers != 2 {
		t.Errorf("expected 2 raw worker handoffs, got %d (%+v)", rawWorkers, fin.Handoffs)
	}
}

func TestNormalHandoffJobUnchanged(t *testing.T) {
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict": "approved", "reason": "ok"}`}, nil
		}
		if strings.Contains(req.SystemPrompt, "Handoff style: compact") {
			t.Errorf("normal mode must not add compact instructions")
		}
		return UnitDispatchResult{Content: "Plain answer for " + req.UnitID, FinishReason: "stop"}, nil
	}}
	jr, _ := proseJobFixture(t, disp)
	st, err := jr.StartJob(context.Background(), proseRequest("job-normal", ""))
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, _ := jr.WaitJob(context.Background(), st.JobID)
	if fin.Status != JobStatusCompleted || len(fin.Handoffs) != 0 {
		t.Fatalf("normal job changed: %s %s handoffs=%d", fin.Status, fin.Error, len(fin.Handoffs))
	}
	if fin.UserView != fin.Recombine.MergedText {
		t.Fatalf("normal user view should equal merged text")
	}
	if _, err := jr.StartJob(context.Background(), proseRequest("job-bad", "tiny")); err == nil {
		t.Fatalf("invalid handoff_style should be rejected")
	}
}

func TestCompactHandoffMissingFieldFallsBackPerModel(t *testing.T) {
	var mu sync.Mutex
	attempts := map[string]int{}
	secondWasNormal := map[string]bool{}
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict": "approved", "reason": "ok"}`}, nil
		}
		mu.Lock()
		defer mu.Unlock()
		attempts[req.UnitID]++
		if attempts[req.UnitID] == 1 {
			// Missing RISKS.
			return UnitDispatchResult{Content: "RESULT: partial\nEVIDENCE: a.md\nOPEN QUESTIONS: none", FinishReason: "stop"}, nil
		}
		secondWasNormal[req.UnitID] = !strings.Contains(req.SystemPrompt, "Handoff style: compact")
		return UnitDispatchResult{Content: "Plain complete answer for " + req.UnitID, FinishReason: "stop"}, nil
	}}
	jr, _ := proseJobFixture(t, disp)
	st, err := jr.StartJob(context.Background(), proseRequest("job-missing", "compact"))
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, _ := jr.WaitJob(context.Background(), st.JobID)
	if fin.Status != JobStatusCompleted {
		t.Fatalf("expected completion after fallback, got %s: %s", fin.Status, fin.Error)
	}
	fellBack := false
	for _, v := range secondWasNormal {
		fellBack = fellBack || v
	}
	if !fellBack {
		t.Errorf("retry after incomplete compact reply should use normal English: %v", secondWasNormal)
	}
	missing := 0
	for _, h := range fin.Handoffs {
		if len(h.MissingFields) > 0 {
			missing++
			if !strings.Contains(h.Raw, "OPEN QUESTIONS") {
				t.Errorf("raw incomplete reply not kept: %+v", h)
			}
		}
	}
	if missing < 1 {
		t.Errorf("expected the incomplete handoff to be recorded, got %d", missing)
	}
}

func TestCompactHandoffReportedFailureFailsJob(t *testing.T) {
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict": "approved", "reason": "ok"}`}, nil
		}
		return UnitDispatchResult{Content: "RESULT: Failed: source b.md could not be read\nEVIDENCE: error: no such file\nRISKS: missing source\nOPEN QUESTIONS: none", FinishReason: "stop"}, nil
	}}
	jr, _ := proseJobFixture(t, disp)
	st, err := jr.StartJob(context.Background(), proseRequest("job-fail", "compact"))
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, _ := jr.WaitJob(context.Background(), st.JobID)
	if fin.Status == JobStatusCompleted {
		t.Fatalf("a compact reply reporting failure must not complete the job")
	}
	if !strings.Contains(fin.Error, "reported a failure") {
		t.Fatalf("failure should stay visible, got %q", fin.Error)
	}
}
