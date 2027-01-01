package swarmdecomp

import (
	"context"
	"strings"
	"testing"
)

// Made-up machines and models only.

func TestCheckerWorkerKeptOutOfNormalParts(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	ck.Role = RoleChecker
	items := []InputItem{{Path: "brief.txt", Content: "A guide to composting for beginners."}}
	planner := ajPlan(TaskWriting, []WorkUnit{
		{ID: "s1", Title: "Introduction", TargetWorkerID: wa.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
		{ID: "s2", Title: "Steps", TargetWorkerID: ck.ID, ItemPaths: []string{"brief.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "keep one voice", ContractTokens: 5},
	}, CoordParallel)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict":"approved","reason":"complete guide"}`, FinishReason: "stop"}, nil
		}
		if req.UnitID == "join" {
			return UnitDispatchResult{Content: "JOINED GUIDE: Composting for beginners. Step one: collect scraps.", FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: "Part text about composting.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "reserve-1", Objective: "Write a composting guide", PassCondition: "Intro and steps present",
		TaskClass: "writing", Items: items, ForceDecompose: true,
	})
	for _, id := range []string{"s1", "s2"} {
		for _, w := range rec.workers[id] {
			if w == ck.ID {
				t.Fatalf("part %s ran on the checker worker: %v", id, rec.workers[id])
			}
		}
	}
	if fin.Plan != nil {
		for _, u := range fin.Plan.Units {
			if u.TargetWorkerID == ck.ID {
				t.Fatalf("plan still targets the checker worker for %s", u.ID)
			}
		}
	}
	if len(rec.workers["checker"]) == 0 || rec.workers["checker"][0] != ck.ID {
		t.Fatalf("independent check did not run on the checker: %v", rec.workers["checker"])
	}
	if fin.Checker.Status != "approved" || fin.Status != JobStatusCompleted {
		t.Fatalf("status %s checker %s err %s", fin.Status, fin.Checker.Status, fin.Error)
	}
	if !strings.Contains(strings.Join(fin.Notices, " | "), "moved from checker worker") {
		t.Fatalf("move away from checker not reported: %v", fin.Notices)
	}
	if !strings.Contains(buildPlannerSystemPrompt(), "role is checker") {
		t.Fatalf("planner prompt does not mention checker workers")
	}
	// With only checker workers available, they may still do parts.
	if got := nonCheckerWorkers([]Worker{ck}); len(got) != 1 {
		t.Fatalf("checker-only pool should be kept, got %v", got)
	}
}

func TestPartialResultCheckerJudgesFinishedPartsOnly(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	ck.Role = RoleChecker
	items := []InputItem{{Path: "doc.txt", Content: "Park notes."}}
	planner := ajPlan(TaskGeneral, []WorkUnit{
		{ID: "g1", Title: "Trails", TargetWorkerID: wa.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "bullets", ContractTokens: 5},
		{ID: "g2", Title: "Nursery", TargetWorkerID: wb.ID, ItemPaths: []string{"doc.txt"}, Payload: items[0].Content, PayloadTokens: 10, SharedContract: "bullets", ContractTokens: 5},
	}, CoordParallel)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict":"rejected","reason":"The trails summary is accurate, but the nursery section is missing and only noted in a comment."}`, FinishReason: "stop"}, nil
		}
		if req.UnitID == "g2" {
			return UnitDispatchResult{}, context.DeadlineExceeded
		}
		return UnitDispatchResult{Content: "- Trails open at 8am.", FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "partial-judge-1", Objective: "Summarize the park notes", PassCondition: "Bullets for each section",
		TaskClass: "general", Items: items, ForceDecompose: true, MaxRetries: 0,
	})
	if fin.Status != JobStatusCompletedPartial {
		t.Fatalf("expected completed_partial, got %s err %s checker %s", fin.Status, fin.Error, fin.Checker.Status)
	}
	if len(rec.systems["checker"]) == 0 || !strings.Contains(rec.systems["checker"][0], "PARTIAL RESULT") {
		t.Fatalf("checker was not told to judge the partial result on finished parts: %v", rec.systems["checker"])
	}
	if !strings.Contains(strings.Join(fin.Notices, " | "), "already named as missing") {
		t.Fatalf("override of missing-only rejection not reported: %v", fin.Notices)
	}
	if !strings.Contains(fin.UserView, "PARTIAL RESULT") {
		t.Fatalf("partial note lost: %q", fin.UserView)
	}

	// A rejection about the finished parts themselves still fails the job.
	disp2 := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `{"verdict":"rejected","reason":"The trails summary is incorrect and invents an opening time."}`, FinishReason: "stop"}, nil
		}
		if req.UnitID == "g2" {
			return UnitDispatchResult{}, context.DeadlineExceeded
		}
		return UnitDispatchResult{Content: "- Trails open at 8am.", FinishReason: "stop"}, nil
	}}
	fin2 := ajRun(t, planner, disp2, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "partial-judge-2", Objective: "Summarize the park notes", PassCondition: "Bullets for each section",
		TaskClass: "general", Items: items, ForceDecompose: true, MaxRetries: 0,
	})
	if fin2.Status != JobStatusFailed {
		t.Fatalf("rejection about finished parts should fail, got %s", fin2.Status)
	}
}

func TestCheckerReasoningTextStrippedAndReviewRubricGrounded(t *testing.T) {
	cases := map[string]string{
		`[THINK]I should answer in JSON.[/THINK]{"verdict":"approved","reason":"grounded"}`: "approved",
		`<think>hmm</think>{"verdict":"rejected","reason":"finding invented"}`:              "rejected",
		`[THINK]reasoning with no end {"verdict":"approved","reason":"ok"}`:                 "approved",
	}
	for in, want := range cases {
		v, sum := parseCheckerVerdict(in)
		if v != want {
			t.Fatalf("parse %q = %q (%s), want %q", in, v, sum, want)
		}
		if strings.Contains(strings.ToUpper(sum), "THINK") {
			t.Fatalf("reasoning left in summary: %q", sum)
		}
	}
	if got := stripReasoningText("[THINK]only reasoning, no verdict"); strings.Contains(strings.ToUpper(got), "THINK") || strings.Contains(got, "reasoning") {
		t.Fatalf("unclosed reasoning not stripped: %q", got)
	}

	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	ck.Role = RoleChecker
	src := "Loans are extended from 3 weeks to 3 weeks."
	items := []InputItem{{Path: "notice.txt", Content: src}}
	planner := ajPlan(TaskReview, []WorkUnit{
		{ID: "r1", Title: "Part 1", TargetWorkerID: wa.ID, ItemPaths: []string{"notice.txt"}, Payload: src, PayloadTokens: 10, SharedContract: "review", ContractTokens: 5},
		{ID: "r2", Title: "Part 2", TargetWorkerID: wb.ID, ItemPaths: []string{"notice.txt"}, Payload: src, PayloadTokens: 10, SharedContract: "review", ContractTokens: 5},
	}, CoordParallel)
	rec := newAJRecorder()
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		rec.note(req)
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: `[THINK]weighing severity labels[/THINK]{"verdict":"approved","reason":"[THINK]aside[/THINK]Findings are grounded in the quoted text."}`, FinishReason: "stop"}, nil
		}
		if req.UnitID == "join" {
			return UnitDispatchResult{Content: `Major\n- Quote: "Loans are extended from 3 weeks to 3 weeks." The loan period does not change.`, FinishReason: "stop"}, nil
		}
		return UnitDispatchResult{Content: `Major\n- Quote: "Loans are extended from 3 weeks to 3 weeks." The loan period does not change.`, FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "review-think-1", Objective: "Review the notice", PassCondition: "Findings listed",
		TaskClass: "review", Items: items, ForceDecompose: true,
	})
	if fin.Checker.Status != "approved" {
		t.Fatalf("checker %s err %s", fin.Checker.Status, fin.Error)
	}
	if strings.Contains(strings.ToUpper(fin.Checker.Summary+fin.Checker.Reason), "THINK") {
		t.Fatalf("reasoning stored in checker fields: %q / %q", fin.Checker.Summary, fin.Checker.Reason)
	}
	sys := strings.Join(rec.systems["checker"], "\n")
	if !strings.Contains(sys, "grounded") || !strings.Contains(sys, "severity label") {
		t.Fatalf("review rubric does not focus on grounded findings: %q", sys)
	}
}
