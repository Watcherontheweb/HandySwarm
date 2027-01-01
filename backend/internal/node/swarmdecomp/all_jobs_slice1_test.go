package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

// Made-up machines and models only.

func ajWorker(id, host, family string, nctx int) Worker {
	w := makeTestWorker(id, host, family, RoleGeneral)
	w.NCtx = nctx
	return w
}

type ajRecorder struct {
	mu      sync.Mutex
	prompts map[string][]string
	systems map[string][]string
	workers map[string][]string
}

func newAJRecorder() *ajRecorder {
	return &ajRecorder{prompts: map[string][]string{}, systems: map[string][]string{}, workers: map[string][]string{}}
}

func (a *ajRecorder) note(req UnitDispatchRequest) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := req.UnitID
	if req.Role == RoleChecker {
		key = "checker"
	}
	a.prompts[key] = append(a.prompts[key], req.Prompt)
	a.systems[key] = append(a.systems[key], req.SystemPrompt)
	a.workers[key] = append(a.workers[key], req.Worker.ID)
}

func ajPlan(tc TaskClass, units []WorkUnit, mode CoordinationMode) runnerStubPlanner {
	return runnerStubPlanner{fn: func(_ context.Context, req PlannerRequest) (DecompositionPlan, error) {
		return DecompositionPlan{
			JobID: req.Job.JobID, TaskClass: tc, PlannerWorkerID: req.Planner.ID,
			CoordinationMode: mode, StitchRule: StitchStrictBoundary,
			SharedContract: "Keep one voice and cover every part.", Units: units,
		}, nil
	}}
}

func ajRun(t *testing.T, planner PlannerClient, disp UnitDispatcher, workers []Worker, req ChunkedJobRequest) JobState {
	t.Helper()
	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir: t.TempDir(), Planner: planner, Dispatcher: disp,
		WorkerProvider: func(_ context.Context) []Worker { return workers },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr.StartJob(context.Background(), req)
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	fin, err := jr.WaitJob(context.Background(), st.JobID)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	return fin
}

func TestDetectTaskClassAllKinds(t *testing.T) {
	items := []InputItem{{Path: "notes.txt", Content: "Some notes about a community garden."}}
	cases := []struct {
		in   TaskClass
		want TaskClass
	}{
		{"coding", TaskCode}, {"code", TaskCode}, {"writing", TaskWriting}, {"prose", TaskWriting},
		{"review", TaskReview}, {"review_analysis", TaskReview}, {"planning", TaskPlanning},
		{"general", TaskGeneral}, {"interpretive-dance", TaskGeneral},
	}
	for _, c := range cases {
		if got := DetectTaskClass(JobInput{TaskClass: c.in, Items: items}); got != c.want {
			t.Errorf("kind %q: got %q want %q", c.in, got, c.want)
		}
	}
	if got := DetectTaskClass(JobInput{Objective: "Review the draft guide and list problems", Items: items}); got != TaskReview {
		t.Errorf("objective review cue: got %q", got)
	}
	if got := DetectTaskClass(JobInput{Objective: "Write a short welcome guide", Items: items}); got != TaskWriting {
		t.Errorf("objective writing cue: got %q", got)
	}
	if got := DetectTaskClass(JobInput{Objective: "Make a plan for the spring fair", Items: items}); got != TaskPlanning {
		t.Errorf("objective planning cue: got %q", got)
	}
	// Code files keep their code class even if the objective says review.
	if got := DetectTaskClass(JobInput{Objective: "Review this code", Items: []InputItem{{Path: "a.go", Content: "package a"}}}); got != TaskCode {
		t.Errorf("code file should stay code, got %q", got)
	}
}

func TestDAGPassesUpstreamOutputToDownstream(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	items := []InputItem{{Path: "brief.txt", Content: "Outline first, then write the guide."}}
	planner := ajPlan(TaskWriting, []WorkUnit{
		{ID: "outline", Title: "Outline", TargetWorkerID: wa.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
		{ID: "draft", Title: "Draft from outline", TargetWorkerID: wb.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, DependsOn: []string{"outline"}, SharedContract: "keep one voice", ContractTokens: 5},
	}, CoordStaged)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		switch {
		case req.Role == RoleChecker:
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
		case req.UnitID == "outline":
			return UnitDispatchResult{Content: "OUTLINE-RESULT: 1. Welcome 2. Watering rota", FinishReason: "stop"}, nil
		case req.UnitID == "draft":
			return UnitDispatchResult{Content: "Welcome to the garden. The watering rota is posted weekly.", FinishReason: "stop"}, nil
		case req.UnitID == "join":
			return UnitDispatchResult{Content: "Welcome to the garden. The watering rota is posted weekly.", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{}, fmt.Errorf("unexpected unit %s", req.UnitID)
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "dep-1", Objective: "Write a welcome guide for the garden", PassCondition: "Guide follows the outline",
		TaskClass: "writing", Items: items, ForceDecompose: true,
	})
	if fin.Status != JobStatusCompleted {
		t.Fatalf("status %s err %s fallback=%v %s units=%d", fin.Status, fin.Error, fin.Plan.UsedFallback, fin.Plan.FallbackReason, len(fin.Plan.Units))
	}
	if len(rec.prompts["draft"]) == 0 || !strings.Contains(rec.prompts["draft"][0], "OUTLINE-RESULT: 1. Welcome 2. Watering rota") {
		t.Fatalf("downstream part did not receive the upstream result: %v", rec.prompts["draft"])
	}
	if len(rec.prompts["outline"]) > 0 && strings.Contains(rec.prompts["outline"][0], "ResultsFromEarlierParts") {
		t.Fatalf("independent part should not get a dependency block")
	}
	if !strings.Contains(rec.prompts["draft"][0], "Objective: Write a welcome guide for the garden") {
		t.Fatalf("original job must stay in full English")
	}
}

func TestWritingJobSplitJoinAndCheck(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	items := []InputItem{{Path: "brief.txt", Content: "A guide to composting for beginners."}}
	planner := ajPlan(TaskWriting, []WorkUnit{
		{ID: "s1", Title: "Introduction", TargetWorkerID: wa.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
		{ID: "s2", Title: "Steps", TargetWorkerID: wb.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
	}, CoordParallel)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		switch {
		case req.Role == RoleChecker:
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"complete guide"}`, FinishReason: "stop"}, nil
		case req.UnitID == "join":
			return UnitDispatchResult{Content: "JOINED GUIDE: Composting for beginners. Step one: collect scraps.", FinishReason: "stop"}, nil
		case req.UnitID == "s1":
			return UnitDispatchResult{Content: "Composting for beginners.", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: "Step one: collect scraps.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "write-1", Objective: "Write a composting guide", PassCondition: "Intro and steps present",
		TaskClass: "writing", Items: items, ForceDecompose: true,
	})
	if fin.Status != JobStatusCompleted || fin.Checker.Status != "approved" {
		t.Fatalf("status %s checker %s err %s", fin.Status, fin.Checker.Status, fin.Error)
	}
	if !strings.Contains(fin.UserView, "JOINED GUIDE") {
		t.Fatalf("writing parts were not joined by the joining model: %q", fin.UserView)
	}
	if len(rec.systems["s1"]) == 0 || !strings.Contains(rec.systems["s1"][0], "writer") {
		t.Fatalf("writing part did not get writing instructions: %v", rec.systems["s1"])
	}
	if len(rec.systems["join"]) == 0 || !strings.Contains(rec.systems["join"][0], "editor") {
		t.Fatalf("join did not use the writing join: %v", rec.systems["join"])
	}
	if len(rec.systems["checker"]) == 0 || !strings.Contains(rec.systems["checker"][0], "writing job") {
		t.Fatalf("checker did not use the writing rubric: %v", rec.systems["checker"])
	}
	if fin.ArtifactPath == "" {
		t.Fatalf("full result not saved")
	}
	raw, err := os.ReadFile(fin.ArtifactPath)
	if err != nil || !strings.Contains(string(raw), "JOINED GUIDE") {
		t.Fatalf("artifact missing joined text: %v", err)
	}
}

func TestReviewAndPlanningUseTheirOwnJoinAndCheck(t *testing.T) {
	for _, kind := range []TaskClass{TaskReview, TaskPlanning, TaskGeneral} {
		wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
		wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
		ck := ajWorker("checker", "host-c", "family-beta", 32768)
		items := []InputItem{{Path: "doc.txt", Content: "Draft policy text."}}
		planner := ajPlan(kind, []WorkUnit{
			{ID: "p1", Title: "Part one", TargetWorkerID: wa.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
			{ID: "p2", Title: "Part two", TargetWorkerID: wb.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
		}, CoordParallel)
		rec := newAJRecorder()
		disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			rec.note(req)
			if req.Role == RoleChecker {
				return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
			}
			return UnitDispatchResult{Content: "finding or option from " + req.UnitID, FinishReason: "stop"}, nil
		}}
		fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
			JobID: "kind-" + string(kind), Objective: "Work on the draft policy", PassCondition: "All parts covered",
			TaskClass: kind, Items: items, ForceDecompose: true,
		})
		if fin.Status != JobStatusCompleted {
			t.Fatalf("%s: status %s err %s", kind, fin.Status, fin.Error)
		}
		want := map[TaskClass]string{TaskReview: "review job", TaskPlanning: "planning job", TaskGeneral: "satisfies the objective"}[kind]
		if len(rec.systems["checker"]) == 0 || !strings.Contains(rec.systems["checker"][0], want) {
			t.Errorf("%s: checker rubric missing %q: %v", kind, want, rec.systems["checker"])
		}
		if len(rec.prompts["join"]) == 0 {
			t.Errorf("%s: parts were not joined by a model", kind)
		}
	}
}

func TestFullArtifactNotTruncatedAt16KB(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 200000)
	ck := ajWorker("checker", "host-c", "family-beta", 200000)
	long := strings.Repeat("The garden log records one watering day. ", 1200) + "END-OF-LONG-RESULT"
	if len(long) < 40000 {
		t.Fatalf("test text too short")
	}
	items := []InputItem{{Path: "log.txt", Content: "Garden log."}}
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			if !strings.Contains(req.Prompt, "END-OF-LONG-RESULT") {
				t.Errorf("checker with a large context should get the full result")
			}
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: long, FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, nil, disp, []Worker{wa, ck}, ChunkedJobRequest{
		JobID: "long-1", Objective: "Summarize the garden log", PassCondition: "Complete", TaskClass: "general", Items: items,
	})
	if fin.Status != JobStatusCompleted {
		t.Fatalf("status %s err %s fallback=%v %s units=%d", fin.Status, fin.Error, fin.Plan.UsedFallback, fin.Plan.FallbackReason, len(fin.Plan.Units))
	}
	if !strings.Contains(fin.UserView, "END-OF-LONG-RESULT") || strings.Contains(fin.UserView, "...[truncated]") {
		t.Fatalf("long result was cut in the job state (len %d)", len(fin.UserView))
	}
	raw, err := os.ReadFile(fin.ArtifactPath)
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(raw)), "END-OF-LONG-RESULT") {
		t.Fatalf("full artifact not on disk: %v", err)
	}
}

func TestCheckerWithSmallContextGetsVisibleNotice(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 200000)
	ck := ajWorker("checker", "host-c", "family-beta", 6000)
	long := strings.Repeat("Line of the report with details. ", 3000) + "TAIL-MARKER"
	items := []InputItem{{Path: "r.txt", Content: "Report."}}
	var checkerPrompt string
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			checkerPrompt = req.Prompt
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: long, FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, nil, disp, []Worker{wa, ck}, ChunkedJobRequest{
		JobID: "notice-1", Objective: "Summarize the report", PassCondition: "Complete", TaskClass: "general", Items: items,
	})
	if !strings.Contains(checkerPrompt, "NOTICE:") || !strings.Contains(checkerPrompt, "saved on disk") {
		t.Fatalf("checker got less than everything without a visible notice")
	}
	found := false
	for _, n := range fin.Notices {
		if strings.Contains(n, "checker") {
			found = true
		}
	}
	if !found {
		t.Fatalf("notice not recorded in job state: %v", fin.Notices)
	}
	if !strings.Contains(fin.UserView, "TAIL-MARKER") {
		t.Fatalf("user result must stay complete")
	}
}

func TestMissingCheckerStaysIncomplete(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	items := []InputItem{{Path: "n.txt", Content: "Notes."}}
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: "", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: "A finished summary.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, nil, disp, []Worker{wa, ck}, ChunkedJobRequest{
		JobID: "inc-1", Objective: "Summarize the notes", PassCondition: "Complete", TaskClass: "general", Items: items,
	})
	if fin.Checker.Status == "approved" || fin.Checker.Status != "incomplete" {
		t.Fatalf("unfinished check shown as %q", fin.Checker.Status)
	}

	// A checker cut off by its token limit is not an approval.
	disp2 := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "length"}, nil
		}
		return UnitDispatchResult{Content: "A finished summary.", FinishReason: "stop"}, nil
	}}
	fin2 := ajRun(t, nil, disp2, []Worker{wa, ck}, ChunkedJobRequest{
		JobID: "inc-2", Objective: "Summarize the notes", PassCondition: "Complete", TaskClass: "general", Items: items,
	})
	if fin2.Checker.Status == "approved" {
		t.Fatalf("cut-off checker approval was accepted")
	}
}

func TestPartialResultForIndependentTextPartsButCodeStaysStrict(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	items := []InputItem{{Path: "doc.txt", Content: "Policy draft."}}
	planner := ajPlan(TaskReview, []WorkUnit{
		{ID: "r1", Title: "Clarity", TargetWorkerID: wa.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
		{ID: "r2", Title: "Accuracy", TargetWorkerID: wb.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
	}, CoordParallel)
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
		}
		if req.UnitID == "r2" {
			return UnitDispatchResult{}, errors.New("model unavailable")
		}
		return UnitDispatchResult{Content: "Clarity finding: define terms.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "part-1", Objective: "Review the policy draft", PassCondition: "Findings listed", TaskClass: "review", Items: items, ForceDecompose: true,
	})
	if fin.Status != JobStatusCompletedPartial {
		t.Fatalf("expected partial completion, got %s err %s", fin.Status, fin.Error)
	}
	if len(fin.MissingParts) == 0 || !strings.Contains(strings.Join(fin.MissingParts, ";"), "r2") {
		t.Fatalf("missing part not named: %v", fin.MissingParts)
	}
	if !strings.Contains(fin.UserView, "PARTIAL RESULT") || !strings.Contains(fin.UserView, "Clarity finding") {
		t.Fatalf("partial result lacks note or finished part: %q", fin.UserView)
	}
}

func TestSmallerModelsGetSmallerPieces(t *testing.T) {
	big := ajWorker("worker-big", "host-a", "family-alpha", 32768)
	small := ajWorker("worker-small", "host-b", "family-alpha", 4096)
	small.OutputReservation = 1024
	var b strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&b, "Paragraph %d talks about the community garden beds and the watering rota.\n\n", i)
	}
	job := JobInput{JobID: "size-1", Objective: "Summarize the garden notes", TaskClass: TaskGeneral,
		Items: []InputItem{{Path: "notes.txt", Content: b.String()}}, ForceDecompose: true}
	plan, err := Decompose(context.Background(), job, []Worker{big, small}, PoolConfig{}, DefaultTuningParams(), nil)
	if err != nil {
		t.Fatalf("Decompose: %v", err)
	}
	smallBudget := TargetPayloadBudget(small, BudgetOverhead{}, DefaultWholeJobUtilization)
	if len(plan.Units) < 2 {
		t.Fatalf("expected several pieces, got %d", len(plan.Units))
	}
	for _, u := range plan.Units {
		if EstimateTokens(u.Payload, TaskGeneral) > smallBudget+smallBudget/4 {
			t.Errorf("piece %s has %d tokens, more than the small model's budget %d", u.ID, EstimateTokens(u.Payload, TaskGeneral), smallBudget)
		}
	}
}

func TestCloudModelsOffUnlessJobOptsInAndBlockedForLocalOnly(t *testing.T) {
	local := ajWorker("worker-local", "host-a", "family-alpha", 32768)
	cloud := ajWorker("worker-cloud", "host-cloud", "family-alpha", 32768)
	cloud.IsCloud = true
	cloud.CapabilityScore = 99
	items := []InputItem{{Path: "n.txt", Content: "Notes."}}
	run := func(id string, allow, localOnly bool) map[string]bool {
		seen := map[string]bool{}
		var mu sync.Mutex
		disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			mu.Lock()
			seen[req.Worker.ID] = true
			mu.Unlock()
			if req.Role == RoleChecker {
				return UnitDispatchResult{Content: `{"verdict":"approved","reason":"ok"}`, FinishReason: "stop"}, nil
			}
			return UnitDispatchResult{Content: "Summary.", FinishReason: "stop"}, nil
		}}
		ajRun(t, nil, disp, []Worker{local, cloud}, ChunkedJobRequest{
			JobID: id, Objective: "Summarize the notes", PassCondition: "Done", TaskClass: "general", Items: items,
			AllowCloud: allow, LocalOnly: localOnly,
		})
		return seen
	}
	if run("cloud-off", false, false)["worker-cloud"] {
		t.Errorf("cloud model used without opt-in")
	}
	if run("cloud-local", true, true)["worker-cloud"] {
		t.Errorf("cloud model used for a private local-only job")
	}
	if !run("cloud-on", true, false)["worker-cloud"] {
		t.Errorf("cloud model not used even though the job opted in")
	}
}

func TestCompactHandoffsStayOffByDefaultForAllKinds(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		return UnitDispatchResult{Content: "Done.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, nil, disp, []Worker{wa}, ChunkedJobRequest{
		JobID: "compact-off", Objective: "Write a short note", PassCondition: "Done", TaskClass: "writing", Items: []InputItem{{Path: "n.txt", Content: "Notes."}},
	})
	if fin.HandoffStyle != "" && fin.HandoffStyle != "normal" {
		t.Fatalf("handoff style default is %q", fin.HandoffStyle)
	}
	for _, s := range rec.systems["unit-1"] {
		if strings.Contains(s, "Handoff style: compact") {
			t.Fatalf("compact handoff instruction used by default")
		}
	}
}

func TestReviewQuoteVerificationDropsInventedAndJoinerAddedFindings(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 65536)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 65536)
	ck := ajWorker("checker", "host-c", "family-beta", 188416)
	ck.Role = RoleChecker

	items := []InputItem{
		{Path: "part1.txt", Content: "The Riverside Library will reopen on Monday 16 March at 9am.\nFrom next month, loans are extended from 3 weeks to 3 weeks."},
		{Path: "part2.txt", Content: "The reading group meets on the first Thursday.\nFor questions, contact us."},
	}
	planner := ajPlan(TaskReview, []WorkUnit{
		{ID: "r1", Title: "Review part 1", TargetWorkerID: wa.ID, ItemPaths: []string{"part1.txt"}, Payload: items[0].Content, PayloadTokens: 30, SharedContract: "quote exact text", ContractTokens: 5},
		{ID: "r2", Title: "Review part 2", TargetWorkerID: wb.ID, ItemPaths: []string{"part2.txt"}, Payload: items[1].Content, PayloadTokens: 20, SharedContract: "quote exact text", ContractTokens: 5},
	}, CoordParallel)

	var joinPrompt string
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: "{\"verdict\":\"approved\",\"reason\":\"verified findings only\"}", FinishReason: "stop"}, nil
		}
		switch req.UnitID {
		case "r1":
			return UnitDispatchResult{Content: "1. Critical — Contradictory loan period.\n   - Quote: \"loans are extended from 3 weeks to 3 weeks.\"\n   - Why: Same duration before and after.\n   - Fix: State the new period, e.g. \"4 weeks\".\n\n2. Minor — Invented missing space.\n   - Quote: \"16 Marchat 9am\"\n   - Why: Missing space.\n   - Fix: \"16 March at 9am\".\n\n3. Minor — Missing contact info with no quote.\n   - Why: Readers need a phone number.\n", FinishReason: "stop"}, nil
		case "r2":
			return UnitDispatchResult{Content: "1. Major — Missing contact details.\n   - Quote: \"For questions, contact us.\"\n   - Why: No email or phone.\n   - Fix: Add an email address.\n", FinishReason: "stop"}, nil
		case "join":
			joinPrompt = req.Prompt
			// Joiner returns the two verified findings PLUS a new finding that no part made.
			return UnitDispatchResult{Content: "## Critical\n\n1. Contradictory loan period.\n   - Quote: \"loans are extended from 3 weeks to 3 weeks.\"\n\n## Major\n\n2. Missing contact details.\n   - Quote: \"For questions, contact us.\"\n\n## Minor\n\n3. Unrequested joiner finding about the name.\n   - Quote: \"Riverside Library\"\n", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{}, fmt.Errorf("unexpected unit %s", req.UnitID)
	}}

	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "review-verify-1", Objective: "Review the library notice", PassCondition: "Real problems only",
		TaskClass: "review", Items: items, ForceDecompose: true,
	})
	if fin.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s err=%s", fin.Status, fin.Error)
	}
	if strings.Contains(joinPrompt, "16 Marchat 9am") {
		t.Fatalf("unverified quote reached the joiner")
	}
	if strings.Contains(joinPrompt, "Missing contact info with no quote") {
		t.Fatalf("unquoted finding reached the joiner")
	}
	if strings.Contains(fin.UserView, "16 Marchat 9am") && !strings.Contains(fin.UserView, "Verification note:") {
		t.Fatalf("invented quote leaked without verification note")
	}
	if strings.Contains(fin.UserView, "Unrequested joiner finding") {
		t.Fatalf("joiner-added finding was not dropped: %s", fin.UserView)
	}
	if !strings.Contains(fin.UserView, "loans are extended from 3 weeks to 3 weeks.") || !strings.Contains(fin.UserView, "For questions, contact us.") {
		t.Fatalf("verified findings missing from result: %s", fin.UserView)
	}
	if !strings.Contains(fin.UserView, "Verification note:") {
		t.Fatalf("expected visible Verification note in result: %s", fin.UserView)
	}
	if len(fin.Notices) < 3 {
		t.Fatalf("expected at least 3 review verification notices (invented quote, unquoted, joiner-added), got %v", fin.Notices)
	}
}

func TestJoinerIsNeverTheCheckerAndReportsWhenIndependentCheckImpossible(t *testing.T) {
	// Case A: Checker has the largest context, but semanticJoin must still pick
	// a non-checker worker so the checker stays independent.
	wa := ajWorker("tower-a", "host-a", "family-alpha", 65536)
	wb := ajWorker("tower-b", "host-b", "family-alpha", 65536)
	ck := ajWorker("checker-big", "host-c", "family-beta", 188416)
	ck.Role = RoleChecker

	items := []InputItem{
		{Path: "p1.txt", Content: "Part one notes."},
		{Path: "p2.txt", Content: "Part two notes."},
	}
	planner := ajPlan(TaskWriting, []WorkUnit{
		{ID: "u1", Title: "Section 1", TargetWorkerID: wa.ID, ItemPaths: []string{"p1.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "one voice", ContractTokens: 5},
		{ID: "u2", Title: "Section 2", TargetWorkerID: wb.ID, ItemPaths: []string{"p2.txt"}, Payload: items[1].Content, PayloadTokens: 10, SharedContract: "one voice", ContractTokens: 5},
	}, CoordParallel)

	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: "{\"verdict\":\"approved\",\"reason\":\"independent check\"}", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: "Text for " + req.UnitID, FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "indep-ok", Objective: "Write a short guide", PassCondition: "Complete",
		TaskClass: "writing", Items: items, ForceDecompose: true,
	})
	if fin.Status != JobStatusCompleted || fin.Checker.Status != "approved" {
		t.Fatalf("expected completed+approved, got %s / %s err=%s", fin.Status, fin.Checker.Status, fin.Error)
	}
	if len(rec.workers["join"]) != 1 || rec.workers["join"][0] == "checker-big" {
		t.Fatalf("join should not have run on checker-big; ran on %v", rec.workers["join"])
	}
	if len(rec.workers["checker"]) != 1 || rec.workers["checker"][0] != "checker-big" {
		t.Fatalf("checker should have run on checker-big; ran on %v", rec.workers["checker"])
	}

	// Case B: Joiner is forced onto the only second-family machine (because
	// host-a and host-b fail during join). Checker must NOT run on the joiner
	// and must state clearly in the result that no independent check ran.
	disp2 := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.UnitID == "join" && req.Worker.ModelFamily == "family-alpha" {
			return UnitDispatchResult{}, errors.New("worker busy")
		}
		if req.Role == RoleChecker {
			t.Errorf("checker must not run on the joining model %s", req.Worker.ID)
			return UnitDispatchResult{Content: "{\"verdict\":\"approved\",\"reason\":\"bad self-check\"}", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: "Text for " + req.UnitID, FinishReason: "stop"}, nil
	}}
	fin2 := ajRun(t, planner, disp2, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "indep-impossible", Objective: "Write a short guide", PassCondition: "Complete",
		TaskClass: "writing", Items: items, ForceDecompose: true,
	})
	if fin2.Checker.Status != "skipped" {
		t.Fatalf("expected checker skipped when joiner is the only other family, got %q", fin2.Checker.Status)
	}
	if !strings.Contains(fin2.UserView, "No independent cross-family check was run") {
		t.Fatalf("result must clearly say no independent check ran: %q", fin2.UserView)
	}
}

func TestKindDetectionFromRequestNotFileNames(t *testing.T) {
	cases := []struct {
		name string
		obj  string
		file string
		body string
		want TaskClass
	}{
		{"faq from meeting-notes.txt is general", "Turn these meeting notes into a FAQ for new volunteers and a separate list of unresolved questions.", "meeting-notes.txt", "Shifts are 3 hours.", TaskGeneral},
		{"sorting shifts in notes.txt is general", "Group these volunteer shifts by day of the week.", "notes.txt", "Monday 9am.", TaskGeneral},
		{"review cue beats research-notes filename", "Spot mistakes in this draft policy and explain each one.", "research-notes.txt", "Policy text.", TaskReview},
		{"planning cue beats transcript filename", "Compare options for the Saturday fundraiser and weigh tradeoffs.", "transcript.md", "Fundraiser ideas.", TaskPlanning},
		{"writing cue beats sources filename", "Draft a welcome handbook for new helpers.", "sources.txt", "Helper details.", TaskWriting},
		{"research cue from request", "Gather sources on community rainwater barrels.", "doc.txt", "Barrel info.", TaskResearch},
		{"csv stays table even with audit objective", "Audit ledger rows", "ledger.csv", "a,b,c\n1,2,3\n4,5,6\n", TaskTable},
		{"go file stays code even with review objective", "Review this code", "main.go", "package main", TaskCode},
	}
	for _, tc := range cases {
		got := DetectTaskClass(JobInput{
			Objective: tc.obj,
			Items:     []InputItem{{Path: tc.file, Content: tc.body}},
		})
		if got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
