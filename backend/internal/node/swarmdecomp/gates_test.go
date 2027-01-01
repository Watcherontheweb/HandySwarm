package swarmdecomp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerifyBeforeDoneGate_FailClosedAndPass(t *testing.T) {
	unit := WorkUnit{
		ID: "unit-1",
		VerificationCriteria: []VerificationCriterion{
			{Name: "go_test", Command: "go test ./...", Required: true, RequireNonEmpty: true},
		},
	}

	gateMissing := EvaluateVerifyBeforeDone(unit, UnitResult{UnitID: "unit-1", Content: "func ok() {}"}, false)
	if gateMissing.Passed || len(gateMissing.MissingCriteria) != 1 {
		t.Fatalf("expected missing criteria failure, got %+v", gateMissing)
	}

	gateFail := EvaluateVerifyBeforeDone(unit, UnitResult{
		UnitID:  "unit-1",
		Content: "func ok() {}",
		Verification: []VerificationEvidence{{
			CheckName:     "go_test",
			ExitCode:      1,
			OutputSummary: "FAIL",
			RecordedAt:    time.Now().UTC(),
		}},
	}, true)
	if gateFail.Passed || len(gateFail.FailingChecks) == 0 {
		t.Fatalf("expected non-zero exit code failure, got %+v", gateFail)
	}

	gateNoTS := EvaluateVerifyBeforeDone(unit, UnitResult{
		UnitID:  "unit-1",
		Content: "func ok() {}",
		Verification: []VerificationEvidence{{
			CheckName:     "go_test",
			ExitCode:      0,
			OutputSummary: "ok",
		}},
	}, true)
	if gateNoTS.Passed {
		t.Fatalf("expected missing timestamp to fail closed")
	}

	plan := DecompositionPlan{
		JobID:            "j-verify",
		TaskClass:        TaskCode,
		CoordinationMode: CoordWhole,
		StitchRule:       StitchStrictBoundary,
		Units:            []WorkUnit{unit},
	}
	resPass := UnitResult{
		UnitID:  "unit-1",
		Content: "package p\nfunc ok() {}\n",
		Verification: []VerificationEvidence{{
			CheckName:     "go_test",
			ExitCode:      0,
			OutputDigest:  "sha256:abcd",
			OutputSummary: "ok 0.1s",
			RecordedAt:    time.Now().UTC(),
		}},
	}
	if _, _, _, err := RecombineAndInspect(plan, "mid-128k-w1", []UnitResult{resPass}, 0, 0); err != nil {
		t.Fatalf("expected RecombineAndInspect to pass with valid evidence, got %v", err)
	}
	if _, _, _, err := RecombineAndInspect(plan, "mid-128k-w1", []UnitResult{{UnitID: "unit-1", Content: "package p"}}, 0, 0); err == nil {
		t.Fatalf("expected RecombineAndInspect to fail closed when required verification evidence is absent")
	}
}

func TestTwoPartPreRecombineReviewGate(t *testing.T) {
	unit := WorkUnit{
		ID:             "unit-1",
		SharedContract: "Must implement `HandleRequest` cleanly.",
		VerificationCriteria: []VerificationCriterion{
			{Name: "unit_tests", Required: true},
		},
	}
	plan := DecompositionPlan{
		JobID:            "j-review",
		TaskClass:        TaskCode,
		CoordinationMode: CoordWhole,
		StitchRule:       StitchStrictBoundary,
		Units:            []WorkUnit{unit},
	}

	badRes := UnitResult{
		UnitID:       "unit-1",
		Content:      "func HandleRequest() {",
		FinishReason: "length",
	}
	repBad, err := RunPlanPreRecombineReview(plan, []UnitResult{badRes}, ReviewGateOptions{RequireVerificationEvidence: true})
	if err == nil || repBad.Passed || !repBad.BlockedByCritical {
		t.Fatalf("expected critical block on truncated/unverified unit, got rep=%+v err=%v", repBad, err)
	}

	goodRes := UnitResult{
		UnitID:       "unit-1",
		Content:      "func HandleRequest() error { return nil }\n",
		FinishReason: "stop",
		Verification: []VerificationEvidence{{
			CheckName:     "unit_tests",
			ExitCode:      0,
			OutputSummary: "PASS",
			RecordedAt:    time.Now().UTC(),
		}},
	}
	repGood, err := RunPlanPreRecombineReview(plan, []UnitResult{goodRes}, ReviewGateOptions{
		RequireVerificationEvidence: true,
		RequiredOutputMarkers:       map[string][]string{"unit-1": {"HandleRequest"}},
	})
	if err != nil || !repGood.Passed || repGood.BlockedByCritical {
		t.Fatalf("expected review gate to pass, got rep=%+v err=%v", repGood, err)
	}
}

func TestDiagnosticWake_RequiresRootCauseOnRetryAndReplan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]string{
					"content": "{\"kind\":\"retry_worker\",\"target_worker_id\":\"w-1\",\"summary\":\"Try again\"}",
				},
			}},
		})
	}))
	defer srv.Close()

	ws := []Worker{
		{ID: "w-1", Role: RoleCoder, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.90, Endpoint: srv.URL, Awake: true},
	}
	client := NewHTTPPlannerClient(HTTPPlannerConfig{Client: srv.Client()})
	handler := NewDiagnosticWakeHandler(3, client, func() []Worker { return ws }, nil)

	act := handler.HandleWake(context.Background(), DiagnosisSnapshot{
		Wake:    WakeEvent{ProjectID: "p-rc", Kind: WakeFeedStarved, Reason: "no progress"},
		Project: ProjectSnapshot{ProjectID: "p-rc", Status: ProjectRunning},
	})
	if act.Kind != ActionEscalateOwner || !act.AutoEscalated || !strings.Contains(act.Summary, "root_cause") {
		t.Fatalf("expected auto-escalation when root_cause is missing, got %+v", act)
	}

	actOOM := handler.HandleWake(context.Background(), DiagnosisSnapshot{
		Wake:     WakeEvent{ProjectID: "p-oom", Kind: WakeFeedStarved, Reason: "worker died"},
		Project:  ProjectSnapshot{ProjectID: "p-oom", Status: ProjectRunning},
		Evidence: DiagnosticEvidence{OOMKilled: true},
	})
	if actOOM.Kind != ActionRequeueOrReplan || actOOM.RootCause != "host_telemetry:oom_killed" {
		t.Fatalf("expected deterministic telemetry root_cause, got %+v", actOOM)
	}
}
