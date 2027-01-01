package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/swarmdecomp"
)

type wireStubDispatcher struct{}

func (wireStubDispatcher) Submit(_ context.Context, req swarmdecomp.UnitDispatchRequest) (swarmdecomp.UnitDispatchResult, error) {
	if req.Role == swarmdecomp.RoleChecker {
		return swarmdecomp.UnitDispatchResult{
			DispatchID:   req.DispatchID,
			Content:      "VERDICT: APPROVED\nLooks good.",
			FinishReason: "stop",
		}, nil
	}
	return swarmdecomp.UnitDispatchResult{
		DispatchID:       req.DispatchID,
		Content:          "processed unit output",
		FinishReason:     "stop",
		PromptTokens:     50,
		CompletionTokens: 20,
	}, nil
}

func (wireStubDispatcher) Cancel(_ context.Context, _ string) error { return nil }

func TestSwarmWire_JobRoutesStartListGet(t *testing.T) {
	sw := newSwarmTestHandler(t)
	sw.sess = &swarmRecSess{}
	jr, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{
		StateDir:   t.TempDir(),
		Dispatcher: wireStubDispatcher{},
		WorkerProvider: func(_ context.Context) []swarmdecomp.Worker {
			return []swarmdecomp.Worker{
				{ID: "worker-a", Model: "model-a", ModelFamily: "fam-a", HostID: "host-a", Role: swarmdecomp.RoleCoder, NCtx: 16384, OutputReservation: 2048, CapabilityScore: 80, Awake: true},
				{ID: "checker-b", Model: "model-b", ModelFamily: "fam-b", HostID: "host-b", Role: swarmdecomp.RoleChecker, NCtx: 16384, OutputReservation: 2048, CapabilityScore: 80, Awake: true},
			}
		},
	})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	sw.jobs = jr

	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/jobs/start", "s-owner", "good", map[string]any{
		"sync": true,
		"job": map[string]any{
			"job_id":         "wire-job-1",
			"objective":      "Summarize note",
			"pass_condition": "Concise summary",
			"items": []map[string]any{
				{"path": "note.txt", "content": "hello swarm", "task_class": "prose"},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on sync start, got %d: %s", rec.Code, rec.Body.String())
	}
	var startResp struct {
		Job swarmdecomp.JobState `json:"job"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("decode start response: %v", err)
	}
	if startResp.Job.Status != swarmdecomp.JobStatusCompleted || startResp.Job.Checker.Status != "approved" {
		t.Fatalf("unexpected job result: status=%s checker=%+v err=%s", startResp.Job.Status, startResp.Job.Checker, startResp.Job.Error)
	}

	listRec := callSwarmGet(sw, "/v1/swarm/jobs", "s-owner", "good")
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Jobs []swarmdecomp.JobSummary `json:"jobs"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || len(listResp.Jobs) != 1 {
		t.Fatalf("expected 1 job in list, got %+v err=%v", listResp.Jobs, err)
	}

	getRec := callSwarmGet(sw, "/v1/swarm/jobs/wire-job-1", "s-owner", "good")
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get, got %d: %s", getRec.Code, getRec.Body.String())
	}
}

func TestSwarmWire_WorkspacesRoute(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write .git/HEAD: %v", err)
	}
	t.Setenv("SKEIN_JOB_WORKSPACES", "Demo Project="+dir)
	sw := newSwarmTestHandler(t)
	sw.sess = &swarmRecSess{}
	jr, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{StateDir: t.TempDir(), Dispatcher: wireStubDispatcher{}})
	if err != nil {
		t.Fatalf("NewJobRunner: %v", err)
	}
	sw.jobs = jr
	rec := callSwarmGet(sw, "/v1/swarm/jobs/workspaces", "s-owner", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Projects []allowedJobWorkspace `json:"projects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Projects) != 1 || resp.Projects[0].Name != "Demo Project" {
		t.Fatalf("unexpected projects: %+v", resp.Projects)
	}
	if len(resp.Projects[0].Files) != 1 || resp.Projects[0].Files[0] != "main.go" {
		t.Fatalf("expected only main.go (skipping .git), got %+v", resp.Projects[0].Files)
	}
}
