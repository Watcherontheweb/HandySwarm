package swarmdecomp

import (
	"context"
	"net/http/httptest"
	"net/http"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type runnerStubPlanner struct {
	fn func(ctx context.Context, req PlannerRequest) (DecompositionPlan, error)
}

func (s runnerStubPlanner) PlanDecomposition(ctx context.Context, req PlannerRequest) (DecompositionPlan, error) {
	return s.fn(ctx, req)
}

type stubDispatcher struct {
	fn       func(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error)
	canceled sync.Map
}

func (s *stubDispatcher) Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	return s.fn(ctx, req)
}

func (s *stubDispatcher) Cancel(_ context.Context, dispatchID string) error {
	s.canceled.Store(dispatchID, true)
	return nil
}

type stubCmdRunner struct {
	fn func(ctx context.Context, req CommandRequest) (CommandOutput, error)
}

func (s stubCmdRunner) Run(ctx context.Context, req CommandRequest) (CommandOutput, error) {
	return s.fn(ctx, req)
}

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := runGitInDir(ctx, dir, "init", "-b", "main"); err != nil {
		t.Fatalf("git init: %v", err)
	}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	if err := commitWorktreeChanges(ctx, dir, "initial commit"); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	return dir
}

func makeTestWorker(id, host, family string, role WorkerRole) Worker {
	return Worker{
		ID:                id,
		Model:             id + "-model",
		ModelFamily:       family,
		HostID:            host,
		Role:              role,
		NCtx:              32768,
		OutputReservation: 4096,
		CapabilityScore:   80,
		MaxConcurrency:    2,
		Awake:             true,
	}
}

func TestJobRunner_SplitDoMergeAndCrossFamilyCheck(t *testing.T) {
	repoDir := initTestGitRepo(t, map[string]string{
		"pkg/alpha.go": "package pkg\n\nfunc Alpha() int { return 1 }\n",
		"pkg/beta.go":  "package pkg\n\nfunc Beta() int { return 2 }\n",
	})
	stateDir := t.TempDir()
	wtRoot := filepath.Join(t.TempDir(), "wt")

	w1 := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)
	w2 := makeTestWorker("coder-b", "host-beta", "family-alpha", RoleCoder)
	checker := makeTestWorker("checker-c", "host-gamma", "family-beta", RoleChecker)

	planner := runnerStubPlanner{fn: func(_ context.Context, req PlannerRequest) (DecompositionPlan, error) {
		return DecompositionPlan{
			JobID:            req.Job.JobID,
			TaskClass:        TaskCode,
			PlannerWorkerID:  req.Planner.ID,
			CoordinationMode: CoordParallel,
			StitchRule:       StitchStrictBoundary,
			SharedContract:   "Add comments without changing return values",
			Units: []WorkUnit{
				{ID: "u1", Title: "Update alpha", TargetWorkerID: w1.ID, ItemPaths: []string{"pkg/alpha.go"}, Payload: req.Job.Items[0].Content, PayloadTokens: 30, SharedContract: "keep signatures", ContractTokens: 5},
				{ID: "u2", Title: "Update beta", TargetWorkerID: w2.ID, ItemPaths: []string{"pkg/beta.go"}, Payload: req.Job.Items[1].Content, PayloadTokens: 30, SharedContract: "keep signatures", ContractTokens: 5},
			},
		}, nil
	}}

	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			if req.Worker.ModelFamily != "family-beta" {
				t.Errorf("checker used wrong family: %s", req.Worker.ModelFamily)
			}
			return UnitDispatchResult{
				DispatchID:       req.DispatchID,
				Content:          "VERDICT: APPROVED\nAll unit changes and combined tests look clean.",
				FinishReason:     "stop",
				PromptTokens:     200,
				CompletionTokens: 25,
				DurationMS:       15,
			}, nil
		}
		switch req.UnitID {
		case "u1":
			return UnitDispatchResult{
				DispatchID:       req.DispatchID,
				Content:          "<<<FILE: pkg/alpha.go>>>\npackage pkg\n\n// Alpha returns 1.\nfunc Alpha() int { return 1 }\n<<<END_FILE>>>",
				FinishReason:     "stop",
				PromptTokens:     100,
				CompletionTokens: 40,
				DurationMS:       10,
			}, nil
		case "u2":
			return UnitDispatchResult{
				DispatchID:       req.DispatchID,
				Content:          "<<<FILE: pkg/beta.go>>>\npackage pkg\n\n// Beta returns 2.\nfunc Beta() int { return 2 }\n<<<END_FILE>>>",
				FinishReason:     "stop",
				PromptTokens:     110,
				CompletionTokens: 45,
				DurationMS:       12,
			}, nil
		default:
			return UnitDispatchResult{}, fmt.Errorf("unexpected unit %s", req.UnitID)
		}
	}}

	var verifyCalls int32
	cmdRunner := stubCmdRunner{fn: func(_ context.Context, req CommandRequest) (CommandOutput, error) {
		atomic.AddInt32(&verifyCalls, 1)
		return CommandOutput{ExitCode: 0, Stdout: "ok  pkg 0.01s\n", Duration: 5 * time.Millisecond}, nil
	}}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:      stateDir,
		WorktreeRoot:  wtRoot,
		Planner:       planner,
		Dispatcher:    disp,
		CommandRunner: cmdRunner,
		WorkerProvider: func(_ context.Context) []Worker {
			return []Worker{w1, w2, checker}
		},
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}

	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:          "job-happy",
		Objective:      "Document Alpha and Beta",
		PassCondition:  "Both files documented and tests pass",
		RepoDir:        repoDir,
		BaseRef:        "main",
		Files:          []string{"pkg/alpha.go", "pkg/beta.go"},
		VerifyCommand:  []string{"go", "test", "./..."},
		ForceDecompose: true,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	finalSt, err := jr.WaitJob(context.Background(), st.JobID)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	if finalSt.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s (err=%s)", finalSt.Status, finalSt.Error)
	}
	if finalSt.Checker.Status != "approved" || finalSt.Checker.ModelFamily != "family-beta" {
		t.Fatalf("unexpected checker state: %+v", finalSt.Checker)
	}
	if atomic.LoadInt32(&verifyCalls) != 3 {
		t.Fatalf("expected 3 sandboxed verify runs (2 units + 1 combined), got %d", verifyCalls)
	}
	if finalSt.Recombine.CombinedVerification == nil || finalSt.Recombine.CombinedVerification.ExitCode != 0 {
		t.Fatalf("missing combined verification evidence")
	}
	if finalSt.TotalPromptTokens != 410 || finalSt.TotalCompletionTokens != 110 {
		t.Fatalf("unexpected token totals: prompt=%d completion=%d", finalSt.TotalPromptTokens, finalSt.TotalCompletionTokens)
	}
	// Verify merged worktree has both changes.
	mergedAlpha, _ := os.ReadFile(filepath.Join(finalSt.Recombine.MergedWorktree, "pkg/alpha.go"))
	mergedBeta, _ := os.ReadFile(filepath.Join(finalSt.Recombine.MergedWorktree, "pkg/beta.go"))
	if !strings.Contains(string(mergedAlpha), "// Alpha returns 1.") || !strings.Contains(string(mergedBeta), "// Beta returns 2.") {
		t.Fatalf("merged worktree missing unit edits")
	}
}

func TestJobRunner_MachineLeavesMidJobFailoverAndSingleAcceptance(t *testing.T) {
	repoDir := initTestGitRepo(t, map[string]string{
		"pkg/one.go": "package pkg\n\nfunc One() int { return 1 }\n",
	})
	wA := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)
	wB := makeTestWorker("coder-b", "host-beta", "family-alpha", RoleCoder)

	var mu sync.Mutex
	hostAlphaOnline := true
	provider := func(_ context.Context) []Worker {
		mu.Lock()
		defer mu.Unlock()
		if hostAlphaOnline {
			return []Worker{wA, wB}
		}
		return []Worker{wB}
	}

	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Worker.ID == wA.ID {
			// Simulate host-alpha leaving partway through the job.
			mu.Lock()
			hostAlphaOnline = false
			mu.Unlock()
			return UnitDispatchResult{}, errors.New("connection lost: host-alpha went offline")
		}
		return UnitDispatchResult{
			DispatchID:       req.DispatchID,
			Content:          "<<<FILE: pkg/one.go>>>\npackage pkg\n\n// One returns 1.\nfunc One() int { return 1 }\n<<<END_FILE>>>",
			FinishReason:     "stop",
			PromptTokens:     90,
			CompletionTokens: 30,
		}, nil
	}}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		WorktreeRoot:   filepath.Join(t.TempDir(), "wt"),
		Dispatcher:     disp,
		CommandRunner:  stubCmdRunner{fn: func(_ context.Context, _ CommandRequest) (CommandOutput, error) { return CommandOutput{ExitCode: 0, Stdout: "ok"}, nil }},
		WorkerProvider: provider,
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}

	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:         "job-failover",
		Objective:     "Document One",
		PassCondition: "Tests pass",
		RepoDir:       repoDir,
		BaseRef:       "main",
		Files:         []string{"pkg/one.go"},
		VerifyCommand: []string{"go", "test", "./..."},
		MaxRetries:    2,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	finalSt, err := jr.WaitJob(context.Background(), st.JobID)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	if finalSt.Status != JobStatusCompleted {
		t.Fatalf("expected completed after failover, got %s (err=%s)", finalSt.Status, finalSt.Error)
	}
	if len(finalSt.Units) != 1 || finalSt.Units[0].MachineID != "host-beta" || finalSt.Units[0].Attempts != 2 {
		t.Fatalf("expected failover to host-beta on attempt 2, got %+v", finalSt.Units)
	}
	// Single-acceptance invariant: a late result for the same unit must never be accepted twice.
	jr.mu.Lock()
	entry := jr.jobs[st.JobID]
	jr.mu.Unlock()
	if jr.acceptUnitOnce(entry, finalSt.Units[0].UnitID) {
		t.Fatalf("expected duplicate acceptance to be refused")
	}
}

func TestJobRunner_UntrustedPathRejectionAndRetry(t *testing.T) {
	repoDir := initTestGitRepo(t, map[string]string{
		"pkg/safe.go": "package pkg\n\nfunc Safe() int { return 1 }\n",
	})
	wA := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)
	var attempts int32
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			return UnitDispatchResult{
				DispatchID:   req.DispatchID,
				Content:      "<<<FILE: ../escape.go>>>\npackage evil\n<<<END_FILE>>>",
				FinishReason: "stop",
			}, nil
		}
		return UnitDispatchResult{
			DispatchID:   req.DispatchID,
			Content:      "<<<FILE: pkg/safe.go>>>\npackage pkg\n\n// Safe.\nfunc Safe() int { return 1 }\n<<<END_FILE>>>",
			FinishReason: "stop",
		}, nil
	}}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		WorktreeRoot:   filepath.Join(t.TempDir(), "wt"),
		Dispatcher:     disp,
		CommandRunner:  stubCmdRunner{fn: func(_ context.Context, _ CommandRequest) (CommandOutput, error) { return CommandOutput{ExitCode: 0, Stdout: "ok"}, nil }},
		WorkerProvider: func(_ context.Context) []Worker { return []Worker{wA} },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:         "job-untrusted-path",
		Objective:     "Document Safe",
		PassCondition: "Only allowed file edited",
		RepoDir:       repoDir,
		BaseRef:       "main",
		Files:         []string{"pkg/safe.go"},
		VerifyCommand: []string{"go", "test", "./..."},
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	finalSt, _ := jr.WaitJob(context.Background(), st.JobID)
	if finalSt.Status != JobStatusCompleted {
		t.Fatalf("expected retry to succeed, got %s (%s)", finalSt.Status, finalSt.Error)
	}
	if len(finalSt.Units[0].FailureHistory) != 1 || !strings.Contains(finalSt.Units[0].FailureHistory[0], "edit_validation_failed") {
		t.Fatalf("expected path validation failure recorded, got %+v", finalSt.Units[0].FailureHistory)
	}
}

func TestJobRunner_MergeConflictBounceBackAndResolve(t *testing.T) {
	repoDir := initTestGitRepo(t, map[string]string{
		"pkg/shared.go": "package pkg\n\nconst Version = \"v0\"\n",
	})
	wA := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)
	wB := makeTestWorker("coder-b", "host-beta", "family-alpha", RoleCoder)

	planner := runnerStubPlanner{fn: func(_ context.Context, req PlannerRequest) (DecompositionPlan, error) {
		return DecompositionPlan{
			JobID:            req.Job.JobID,
			TaskClass:        TaskCode,
			PlannerWorkerID:  req.Planner.ID,
			CoordinationMode: CoordParallel,
			StitchRule:       StitchStrictBoundary,
			SharedContract:   "Update shared constants",
			Units: []WorkUnit{
				{ID: "u1", Title: "Part 1", TargetWorkerID: wA.ID, ItemPaths: []string{"pkg/shared.go"}, Payload: req.Job.Items[0].Content, PayloadTokens: 20, SharedContract: "Update shared constants", ContractTokens: 5},
				{ID: "u2", Title: "Part 2", TargetWorkerID: wB.ID, ItemPaths: []string{"pkg/shared.go"}, Payload: req.Job.Items[0].Content, PayloadTokens: 20, SharedContract: "Update shared constants", ContractTokens: 5},
			},
		}, nil
	}}

	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.UnitID == "u1" {
			return UnitDispatchResult{
				DispatchID:   req.DispatchID,
				Content:      "<<<FILE: pkg/shared.go>>>\npackage pkg\n\nconst Version = \"v1\"\n<<<END_FILE>>>",
				FinishReason: "stop",
			}, nil
		}
		if strings.Contains(req.Prompt, "conflicted during recombination") {
			// Resolve cleanly on top of u1.
			return UnitDispatchResult{
				DispatchID:   req.DispatchID,
				Content:      "<<<FILE: pkg/shared.go>>>\npackage pkg\n\nconst Version = \"v1\"\nconst Build = \"b2\"\n<<<END_FILE>>>",
				FinishReason: "stop",
			}, nil
		}
		// Initial u2 conflicts with u1 on line 3.
		return UnitDispatchResult{
			DispatchID:   req.DispatchID,
			Content:      "<<<FILE: pkg/shared.go>>>\npackage pkg\n\nconst Version = \"v2\"\n<<<END_FILE>>>",
			FinishReason: "stop",
		}, nil
	}}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		WorktreeRoot:   filepath.Join(t.TempDir(), "wt"),
		Planner:        planner,
		Dispatcher:     disp,
		CommandRunner:  stubCmdRunner{fn: func(_ context.Context, _ CommandRequest) (CommandOutput, error) { return CommandOutput{ExitCode: 0, Stdout: "ok"}, nil }},
		WorkerProvider: func(_ context.Context) []Worker { return []Worker{wA, wB} },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:            "job-conflict",
		Objective:        "Update Version and add Build",
		PassCondition:    "Clean merge and tests pass",
		RepoDir:          repoDir,
		BaseRef:          "main",
		Files:            []string{"pkg/shared.go"},
		VerifyCommand:    []string{"go", "test", "./..."},
		ForceDecompose:   true,
		MaxConflictRetry: 1,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	finalSt, _ := jr.WaitJob(context.Background(), st.JobID)
	if finalSt.Status != JobStatusCompleted {
		t.Fatalf("expected conflict bounce-back to resolve, got %s (%s)", finalSt.Status, finalSt.Error)
	}
	if len(finalSt.Recombine.ConflictEvents) == 0 || len(finalSt.Recombine.OverlappingFiles) == 0 {
		t.Fatalf("expected conflict and overlap recorded, got %+v", finalSt.Recombine)
	}
	merged, _ := os.ReadFile(filepath.Join(finalSt.Recombine.MergedWorktree, "pkg/shared.go"))
	if !strings.Contains(string(merged), "Build") {
		t.Fatalf("expected resolved Build constant in merged file, got: %s", string(merged))
	}
}

func TestJobRunner_CheckerHonestSkipAndReject(t *testing.T) {
	t.Run("unknown_family_skips_honestly", func(t *testing.T) {
		wNoFam := makeTestWorker("coder-x", "host-alpha", "", RoleCoder)
		jr, _ := NewJobRunner(JobRunnerConfig{
			StateDir: t.TempDir(),
			Dispatcher: &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
				return UnitDispatchResult{DispatchID: req.DispatchID, Content: "done summary", FinishReason: "stop"}, nil
			}},
			WorkerProvider: func(_ context.Context) []Worker { return []Worker{wNoFam} },
		})
		st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
			JobID:         "job-unknown-fam",
			Objective:     "Summarize notes",
			PassCondition: "Concise summary",
			Items:         []InputItem{{Path: "notes.md", Content: "hello world", TaskClass: TaskProse}},
		})
		if err != nil {
			t.Fatalf("StartJob: %v", err)
		}
		finalSt, _ := jr.WaitJob(context.Background(), st.JobID)
		if finalSt.Status != JobStatusCompleted {
			t.Fatalf("expected completed, got %s (%s)", finalSt.Status, finalSt.Error)
		}
		if finalSt.Checker.Status != "skipped" || !strings.Contains(finalSt.Checker.Reason, "worker_model_family_unknown") {
			t.Fatalf("expected honest skip for unknown family, got %+v", finalSt.Checker)
		}
	})

	t.Run("checker_reject_fails_job", func(t *testing.T) {
		w1 := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)
		chk := makeTestWorker("checker-b", "host-beta", "family-beta", RoleChecker)
		jr, _ := NewJobRunner(JobRunnerConfig{
			StateDir: t.TempDir(),
			Dispatcher: &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
				if req.Role == RoleChecker {
					return UnitDispatchResult{DispatchID: req.DispatchID, Content: "VERDICT: REJECTED\nMissing edge case.", FinishReason: "stop"}, nil
				}
				return UnitDispatchResult{DispatchID: req.DispatchID, Content: "partial answer", FinishReason: "stop"}, nil
			}},
			WorkerProvider: func(_ context.Context) []Worker { return []Worker{w1, chk} },
		})
		st, _ := jr.StartJob(context.Background(), ChunkedJobRequest{
			JobID:         "job-checker-reject",
			Objective:     "Summarize notes",
			PassCondition: "Cover all edge cases",
			Items:         []InputItem{{Path: "notes.md", Content: "hello world", TaskClass: TaskProse}},
		})
		finalSt, _ := jr.WaitJob(context.Background(), st.JobID)
		if finalSt.Status != JobStatusFailed || finalSt.Checker.Status != "rejected" {
			t.Fatalf("expected failed + checker rejected, got status=%s checker=%+v", finalSt.Status, finalSt.Checker)
		}
	})
}

func TestJobRunner_RestartPersistenceAndCancel(t *testing.T) {
	stateDir := t.TempDir()
	w1 := makeTestWorker("coder-a", "host-alpha", "family-alpha", RoleCoder)

	jr1, err := NewJobRunner(JobRunnerConfig{
		StateDir: stateDir,
		Dispatcher: &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			return UnitDispatchResult{DispatchID: req.DispatchID, Content: "ok", FinishReason: "stop"}, nil
		}},
		WorkerProvider: func(_ context.Context) []Worker { return []Worker{w1} },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr1.StartJob(context.Background(), ChunkedJobRequest{
		JobID:         "job-persist",
		Objective:     "Check persistence",
		PassCondition: "Survives restart",
		Items:         []InputItem{{Path: "a.txt", Content: "hello", TaskClass: TaskProse}},
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	_, _ = jr1.WaitJob(context.Background(), st.JobID)

	// Simulate restart by creating a fresh JobRunner on the same stateDir.
	jr2, err := NewJobRunner(JobRunnerConfig{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewJobRunner reload: %v", err)
	}
	reloaded, err := jr2.GetJob("job-persist")
	if err != nil || reloaded.Status != JobStatusCompleted {
		t.Fatalf("expected persisted completed job after restart, got %+v err=%v", reloaded, err)
	}

	// Verify cancel interrupts an in-flight job.
	started := make(chan struct{})
	jr3, _ := NewJobRunner(JobRunnerConfig{
		StateDir: t.TempDir(),
		Dispatcher: &stubDispatcher{fn: func(ctx context.Context, _ UnitDispatchRequest) (UnitDispatchResult, error) {
			close(started)
			<-ctx.Done()
			return UnitDispatchResult{}, ctx.Err()
		}},
		WorkerProvider: func(_ context.Context) []Worker { return []Worker{w1} },
	})
	st3, _ := jr3.StartJob(context.Background(), ChunkedJobRequest{
		JobID:         "job-cancel",
		Objective:     "Long task",
		PassCondition: "Done",
		Items:         []InputItem{{Path: "a.txt", Content: "hello", TaskClass: TaskProse}},
	})
	<-started
	canceledSt, err := jr3.CancelJob(context.Background(), st3.JobID)
	if err != nil || canceledSt.Status != JobStatusCanceled {
		t.Fatalf("expected canceled status, got %+v err=%v", canceledSt, err)
	}
}

func TestJobRunnerCheckerJSONVerdictAndVerdictOnlyRetry(t *testing.T) {
	workers := []Worker{
		{ID: "coder-1", HostID: "host-alpha", Model: "model-alpha", ModelFamily: "family-alpha", Role: RoleCoder, MaxConcurrency: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 80, Awake: true},
		{ID: "checker-1", HostID: "host-beta", Model: "model-beta", ModelFamily: "family-beta", Role: RoleChecker, MaxConcurrency: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 90, Awake: true},
	}

	var checkerCalls []UnitDispatchRequest
	disp := &stubDispatcher{
		fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			if req.Role == RoleChecker {
				checkerCalls = append(checkerCalls, req)
				if !req.DisableThinking {
					t.Errorf("expected DisableThinking=true on checker call %d", len(checkerCalls))
				}
				if len(req.ResponseSchema) == 0 {
					t.Errorf("expected constrained ResponseSchema on checker call %d", len(checkerCalls))
				}
				if len(checkerCalls) == 1 {
					// Simulate running out of room on attempt 1.
					return UnitDispatchResult{DispatchID: req.DispatchID, Content: "", FinishReason: "length", PromptTokens: 100, CompletionTokens: 2048}, nil
				}
				// Attempt 2: short verdict-only retry returns constrained JSON verdict.
				return UnitDispatchResult{DispatchID: req.DispatchID, Content: `{"verdict":"approved"}`, FinishReason: "stop", PromptTokens: 100, CompletionTokens: 12}, nil
			}
			return UnitDispatchResult{DispatchID: req.DispatchID, Content: "part completed", FinishReason: "stop", PromptTokens: 50, CompletionTokens: 20}, nil
		},
	}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		Dispatcher:     disp,
		WorkerProvider: func(context.Context) []Worker { return workers },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:          "checker-retry-test",
		Objective:      "Summarize items cleanly",
		PassCondition:  "Every item summarized accurately",
		Items:          []InputItem{{Path: "a.txt", Content: "alpha content"}},
		RequireChecker: true,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	done, err := jr.WaitJob(context.Background(), st.JobID)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	if done.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s (err=%s, checker=%+v)", done.Status, done.Error, done.Checker)
	}
	if done.Checker.Status != "approved" {
		t.Fatalf("expected checker approved, got %+v", done.Checker)
	}
	if len(checkerCalls) != 2 {
		t.Fatalf("expected 2 checker calls (initial + 1 verdict-only retry), got %d", len(checkerCalls))
	}
	if checkerCalls[1].Limits.MaxTokens != 512 {
		t.Fatalf("expected short verdict-only retry MaxTokens=512, got %d", checkerCalls[1].Limits.MaxTokens)
	}
}

func TestJobRunnerCheckerIncompleteAndFailover(t *testing.T) {
	// Case A: First different-family checker omits verdict even after retry -> fails over to second different-family checker.
	workers := []Worker{
		{ID: "coder-1", HostID: "host-alpha", Model: "model-alpha", ModelFamily: "family-alpha", Role: RoleCoder, MaxConcurrency: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 80, Awake: true},
		{ID: "checker-1", HostID: "host-beta", Model: "model-beta", ModelFamily: "family-beta", Role: RoleChecker, MaxConcurrency: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 95, Awake: true},
		{ID: "checker-2", HostID: "host-gamma", Model: "model-gamma", ModelFamily: "family-gamma", Role: RoleChecker, MaxConcurrency: 1, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 85, Awake: true},
	}

	var tried []string
	disp := &stubDispatcher{
		fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			if req.Role == RoleChecker {
				tried = append(tried, req.Worker.ID)
				if req.Worker.ID == "checker-1" {
					// Missing verdict on both initial and verdict-only retry.
					return UnitDispatchResult{DispatchID: req.DispatchID, Content: "still thinking...", FinishReason: "length"}, nil
				}
				return UnitDispatchResult{DispatchID: req.DispatchID, Content: `{"verdict":"approved","reason":"looks solid"}`, FinishReason: "stop"}, nil
			}
			return UnitDispatchResult{DispatchID: req.DispatchID, Content: "part completed", FinishReason: "stop"}, nil
		},
	}

	jr, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		Dispatcher:     disp,
		WorkerProvider: func(context.Context) []Worker { return workers },
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	st, err := jr.StartJob(context.Background(), ChunkedJobRequest{
		JobID:          "checker-failover-test",
		Objective:      "Check failover",
		PassCondition:  "Approved by backup checker",
		Items:          []InputItem{{Path: "a.txt", Content: "alpha"}},
		RequireChecker: true,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	done, err := jr.WaitJob(context.Background(), st.JobID)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	if done.Status != JobStatusCompleted || done.Checker.Status != "approved" || done.Checker.ModelFamily != "family-gamma" {
		t.Fatalf("expected failover approval from family-gamma, got status=%s checker=%+v tried=%v", done.Status, done.Checker, tried)
	}

	// Case B: All different-family checkers fail to return a verdict -> Status must be "incomplete" ("check didn't finish"), NOT "rejected" and NOT "approved".
	dispAllEmpty := &stubDispatcher{
		fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
			if req.Role == RoleChecker {
				return UnitDispatchResult{DispatchID: req.DispatchID, Content: "", FinishReason: "length"}, nil
			}
			return UnitDispatchResult{DispatchID: req.DispatchID, Content: "part completed", FinishReason: "stop"}, nil
		},
	}
	jr2, err := NewJobRunner(JobRunnerConfig{
		StateDir:       t.TempDir(),
		Dispatcher:     dispAllEmpty,
		WorkerProvider: func(context.Context) []Worker { return workers[:2] },
	})
	if err != nil {
		t.Fatalf("NewJobRunner 2: %v", err)
	}
	st2, err := jr2.StartJob(context.Background(), ChunkedJobRequest{
		JobID:          "checker-incomplete-test",
		Objective:      "Check incomplete status",
		PassCondition:  "Valid",
		Items:          []InputItem{{Path: "a.txt", Content: "alpha"}},
		RequireChecker: true,
	})
	if err != nil {
		t.Fatalf("StartJob 2: %v", err)
	}
	done2, err := jr2.WaitJob(context.Background(), st2.JobID)
	if err != nil {
		t.Fatalf("WaitJob 2: %v", err)
	}
	if done2.Checker.Status != "incomplete" {
		t.Fatalf("expected checker status 'incomplete', got %q (checker=%+v)", done2.Checker.Status, done2.Checker)
	}
	if !strings.Contains(done2.Checker.Reason, "check didn't finish") {
		t.Fatalf("expected 'check didn't finish' in checker reason, got %q", done2.Checker.Reason)
	}
	if strings.Contains(done2.Error, "checker_rejected") {
		t.Fatalf("missing verdict must NOT be reported as checker_rejected, got %q", done2.Error)
	}
}

func TestResolveVerifySubDirAutoDetectsModuleFolder(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "backend", "internal", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "backend", "go.mod"), []byte("module example.com/test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "frontend", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "frontend", "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := resolveVerifySubDir(root, "", []string{"/usr/bin/go", "test", "./..."}, []string{"backend/internal/pkg/a.go", "backend/internal/pkg/b.go"}); got != "backend" {
		t.Fatalf("expected auto-detected 'backend', got %q", got)
	}
	if got := resolveVerifySubDir(root, "", []string{"npm", "test"}, []string{"frontend/src/a.ts"}); got != "frontend" {
		t.Fatalf("expected auto-detected 'frontend', got %q", got)
	}
	if got := resolveVerifySubDir(root, "custom-dir", []string{"go", "test"}, []string{"backend/internal/pkg/a.go"}); got != "custom-dir" {
		t.Fatalf("expected explicit subdir to win, got %q", got)
	}
	if got := resolveVerifySubDir(root, "", []string{"go", "test"}, []string{"README.md"}); got != "" {
		t.Fatalf("expected empty subdir when no marker found, got %q", got)
	}
}

func TestHTTPUnitDispatcherDisableThinkingAndFallback(t *testing.T) {
	var seen []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		seen = append(seen, body)
		if len(seen) == 1 {
			// Simulate server rejecting optional thinking/schema fields.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": "{\"verdict\":\"approved\",\"reason\":\"ok\"}"}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 8}})
	}))
	defer srv.Close()

	d := NewHTTPUnitDispatcher(HTTPUnitDispatcherConfig{})
	res, err := d.Submit(context.Background(), UnitDispatchRequest{
		DispatchID:      "disp-1",
		Worker:          Worker{ID: "w1", Model: "m1", Endpoint: srv.URL},
		SystemPrompt:    "sys",
		Prompt:          "usr",
		DisableThinking: true,
		ResponseSchema:  map[string]any{"type": "object"},
		Limits:          DispatchLimits{MaxTokens: 128},
	})
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 HTTP calls (initial + fallback), got %d", len(seen))
	}
	if seen[0]["reasoning_format"] != "none" {
		t.Fatalf("expected reasoning_format=none on first attempt, got %v", seen[0]["reasoning_format"])
	}
	if _, ok := seen[1]["reasoning_format"]; ok {
		t.Fatalf("expected reasoning_format stripped on fallback attempt")
	}
	if !strings.Contains(res.Content, "approved") {
		t.Fatalf("unexpected response content: %q", res.Content)
	}
}
