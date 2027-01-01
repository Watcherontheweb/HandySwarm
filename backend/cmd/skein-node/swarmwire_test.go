package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/swarmdecomp"
)

func newSwarmTestHandler(t *testing.T) *swarmWiring {
	t.Helper()
	st := g89State()
	ref, err := swarmdecomp.OpenRefiner(t.TempDir())
	if err != nil {
		t.Fatalf("OpenRefiner: %v", err)
	}
	t.Cleanup(func() { _ = ref.Close() })
	sb, err := swarmdecomp.NewRegistrySwitchboard(nil, swarmdecomp.PoolConfig{}, nil)
	if err != nil {
		t.Fatalf("NewRegistrySwitchboard: %v", err)
	}
	httpClient := swarmdecomp.NewHTTPPlannerClient(swarmdecomp.HTTPPlannerConfig{})
	return &swarmWiring{
		state:       func() *fold.State { return st },
		sess:        &g89Sess{},
		refiner:     ref,
		switchboard: sb,
		planner:     httpClient,
		diagClient:  httpClient,
		watchdog: swarmdecomp.NewStallWatchdog(swarmdecomp.WatchdogConfig{
			ProgressDeadline: 5 * time.Minute,
			FeedStarvedGrace: 1 * time.Minute,
			WakeCooldown:     10 * time.Minute,
		}, nil),
	}
}

func callSwarmRoute(t *testing.T, sw *swarmWiring, method, path, sid, sig string, fields map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{}
	if sid != "" {
		body["session"] = sid
		body["nonce"] = "n-1"
		body["sig"] = base64.RawURLEncoding.EncodeToString([]byte(sig))
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	sw.ServeHTTP(rec, req)
	return rec
}

func TestSwarmWire_EndToEndRoutesAuthPrefilterDetectorsRollbackAndWatchdog(t *testing.T) {
	diagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]string{
					"content": `{"kind":"requeue_or_replan","root_cause":"wave_2_chunk_oversized","summary":"Re-queue blocked wave with smaller chunk size","next_wave_hint":"wave-2"}`,
				},
			}},
		})
	}))
	defer diagSrv.Close()

	sw := newSwarmTestHandler(t)

	if rec := callSwarmRoute(t, sw, http.MethodGet, "/v1/swarm/tuning", "s-owner", "good", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET must be 405, got %d", rec.Code)
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/tuning", "s-owner", "bad", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad PoP must be 401, got %d", rec.Code)
	}

	w1M := []swarmdecomp.Worker{
		{ID: "w-1m", Role: swarmdecomp.RoleCoder, NCtx: 1_048_576, OutputReservation: 16384, CapabilityScore: 0.95, Awake: true},
	}
	rec1 := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"workers": w1M,
		"job": swarmdecomp.JobInput{
			JobID: "live-small", Objective: "Quick fix", SystemTokens: 500,
			Items: []swarmdecomp.InputItem{{Path: "main.go", Content: "package main\nfunc main() {}\n"}},
		},
	})
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), `"bypass_chunker":true`) {
		t.Fatalf("expected prefilter bypass 200, got %d: %s", rec1.Code, rec1.Body.String())
	}

	w4K := []swarmdecomp.Worker{
		{ID: "w-4k", Role: swarmdecomp.RoleGeneral, NCtx: 4096, OutputReservation: 512, CapabilityScore: 0.90, Awake: true},
	}
	rec2 := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"workers": w4K,
		"job": swarmdecomp.JobInput{
			JobID: "live-big", Objective: "Audit code", SystemTokens: 200,
			Items: []swarmdecomp.InputItem{{Path: "big.go", Content: strings.Repeat("func work() int { return 1 }\n\n", 500)}},
		},
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("/v1/swarm/plan big status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var planWrap struct {
		Plan swarmdecomp.DecompositionPlan `json:"plan"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &planWrap); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if len(planWrap.Plan.Units) < 2 {
		t.Fatalf("expected multi-unit plan, got %d", len(planWrap.Plan.Units))
	}

	results := make([]swarmdecomp.UnitResult, len(planWrap.Plan.Units))
	for i, u := range planWrap.Plan.Units {
		results[i] = swarmdecomp.UnitResult{UnitID: u.ID, Content: "func ok() {}", FinishReason: "stop"}
	}
	results[0].FinishReason = "length"
	rec3 := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recombine", "s-owner", "good", map[string]any{
		"plan":    planWrap.Plan,
		"workers": w4K,
		"results": results,
	})
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), `"truncations":1`) {
		t.Fatalf("expected truncation detection 200, got %d: %s", rec3.Code, rec3.Body.String())
	}

	profile := swarmdecomp.SwarmProfileKey(w4K)
	recNonAdmin := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/tuning/rollback", "s-adult", "good", map[string]any{
		"task_class": "code", "swarm_profile": profile, "target_version": 0,
	})
	if recNonAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-admin rollback must be 403, got %d", recNonAdmin.Code)
	}
	recAdmin := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/tuning/rollback", "s-owner", "good", map[string]any{
		"task_class": "code", "swarm_profile": profile, "target_version": 0,
	})
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("admin rollback must be 200, got %d: %s", recAdmin.Code, recAdmin.Body.String())
	}

	t0 := time.Date(2026, 12, 17, 21, 0, 0, 0, time.UTC)
	snap := swarmdecomp.ProjectSnapshot{ProjectID: "proj-live", Status: swarmdecomp.ProjectRunning, InProgress: 0, RunnableQueue: 0, BlockedUnits: 1}
	diagWorkers := []swarmdecomp.Worker{
		{ID: "w-diag", Role: swarmdecomp.RolePlanner, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.99, Endpoint: diagSrv.URL, Awake: true},
	}
	_ = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/watchdog/check", "s-owner", "good", map[string]any{
		"snapshot": snap, "now": t0, "workers": diagWorkers,
	})
	recWake := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/watchdog/check", "s-owner", "good", map[string]any{
		"snapshot": snap, "now": t0.Add(2 * time.Minute), "workers": diagWorkers,
	})
	if recWake.Code != http.StatusOK || !strings.Contains(recWake.Body.String(), `"kind":"feed_starved"`) || !strings.Contains(recWake.Body.String(), `"kind":"requeue_or_replan"`) {
		t.Fatalf("expected feed_starved + requeue_or_replan, got %d: %s", recWake.Code, recWake.Body.String())
	}
	recAlerts := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/watchdog/alerts", "s-owner", "good", nil)
	if recAlerts.Code != http.StatusOK || !strings.Contains(recAlerts.Body.String(), `"proj-live"`) {
		t.Fatalf("expected active alert on /v1/swarm/watchdog/alerts, got %d: %s", recAlerts.Code, recAlerts.Body.String())
	}
	snap.Status = swarmdecomp.ProjectCompleted
	_ = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/watchdog/check", "s-owner", "good", map[string]any{
		"snapshot": snap, "now": t0.Add(3 * time.Minute),
	})
	recAlertsAfter := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/watchdog/alerts", "s-owner", "good", nil)
	if strings.Contains(recAlertsAfter.Body.String(), `"proj-live"`) {
		t.Fatalf("expected alert cleared on completion, got %s", recAlertsAfter.Body.String())
	}
}

func TestSwarmWire_SwitchboardMultiPhaseFleetAndReviewGates(t *testing.T) {
	sw := newSwarmTestHandler(t)

	multiWorkers := []swarmdecomp.Worker{
		{ID: "w-research", Role: swarmdecomp.RolePlanner, Capabilities: []string{"research"}, HostID: "gpu-0", NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.95, Awake: true},
		{ID: "w-harvest", Role: swarmdecomp.RoleGeneral, Capabilities: []string{"media_harvest"}, HostID: "gpu-0", NCtx: 32768, OutputReservation: 2048, CapabilityScore: 0.85, EstimatedWarmupSec: 10, Awake: false},
		{ID: "w-code", Role: swarmdecomp.RoleCoder, Capabilities: []string{"code"}, HostID: "gpu-1", MaxConcurrency: 2, VRAMMB: 12000, KVMBPer1KTokens: 1.0, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.94, Awake: true},
		{ID: "w-check", Role: swarmdecomp.RoleChecker, Capabilities: []string{"checker"}, HostID: "gpu-1", MaxConcurrency: 1, VRAMMB: 10000, KVMBPer1KTokens: 1.0, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.90, EstimatedWarmupSec: 8, Awake: false},
	}
	tightHosts := []swarmdecomp.HostHardware{
		{HostID: "gpu-0", AvailableVRAMMB: 24000, MaxSlots: 2},
		{HostID: "gpu-1", AvailableVRAMMB: 16000, MaxSlots: 2},
	}

	recNonAdmin := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-adult", "good", map[string]any{
		"register": true,
		"workers":  multiWorkers,
	})
	if recNonAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-admin switchboard register must be 403, got %d", recNonAdmin.Code)
	}
	recReg := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/switchboard/workers", "s-owner", "good", map[string]any{
		"register":    true,
		"workers":     multiWorkers,
		"hosts":       tightHosts,
		"model_types": []string{"research", "media_harvest", "code"},
	})
	if recReg.Code != http.StatusOK || !strings.Contains(recReg.Body.String(), "w-harvest") {
		t.Fatalf("expected 200 switchboard register+resolve, got %d: %s", recReg.Code, recReg.Body.String())
	}

	recGap := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"job": swarmdecomp.JobInput{
			JobID:        "job-missing-voice",
			Objective:    "Harvest free videos, clean the dataset, train a private voice model, and wire it into the app",
			SystemTokens: 200,
			Items:        []swarmdecomp.InputItem{{Path: "brief.txt", Content: "short brief"}},
		},
	})
	if recGap.Code != http.StatusUnprocessableEntity || !strings.Contains(recGap.Body.String(), "missing_capability_gap") || !strings.Contains(recGap.Body.String(), "voice_train") {
		t.Fatalf("expected 422 missing_capability_gap for voice_train, got %d: %s", recGap.Code, recGap.Body.String())
	}

	recMP := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"job": swarmdecomp.JobInput{
			JobID:        "job-mp-ok",
			Objective:    "Research sources, harvest clips, and implement integration",
			SystemTokens: 200,
			Phases: []swarmdecomp.PhaseSpec{
				{Name: "research", RequiredCapabilities: []string{"research"}},
				{Name: "harvest", RequiredCapabilities: []string{"media_harvest"}},
				{Name: "integrate", RequiredCapabilities: []string{"code"}},
			},
			Items: []swarmdecomp.InputItem{{Path: "spec.md", Content: "Pipeline spec"}},
		},
	})
	if recMP.Code != http.StatusOK || !strings.Contains(recMP.Body.String(), "call_up_schedule") || !strings.Contains(recMP.Body.String(), "shared_host_handoff") {
		t.Fatalf("expected 200 multi-phase plan with call_up_schedule and shared_host_handoff, got %d: %s", recMP.Code, recMP.Body.String())
	}

	recFleet := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/plan", "s-owner", "good", map[string]any{
		"workers": multiWorkers,
		"hosts":   tightHosts,
		"fleet_request": swarmdecomp.FleetSummonRequest{
			JobID: "job-fleet-tight",
			Roles: []swarmdecomp.FleetRoleRequest{
				{RoleName: "coder", Capabilities: []string{"code"}, MinCount: 1, MaxCount: 2, ScaleToHardware: true, MinNCtx: 16384},
				{RoleName: "checker", Capabilities: []string{"checker"}, MinCount: 1, MaxCount: 1, MinNCtx: 16384, CompanionBatchable: true},
			},
			BatchTriggerUnits:  4,
			BatchTriggerTokens: 32768,
		},
		"job": swarmdecomp.JobInput{
			JobID:        "job-fleet-tight",
			Objective:    "Refactor service modules",
			SystemTokens: 200,
			Items:        []swarmdecomp.InputItem{{Path: "svc.go", Content: "package svc\nfunc Run() {}\n"}},
		},
	})
	if recFleet.Code != http.StatusOK || !strings.Contains(recFleet.Body.String(), "\"checker_mode\":\"batched\"") || !strings.Contains(recFleet.Body.String(), "batched_swap_in") {
		t.Fatalf("expected 200 fleet plan with batched checker mode, got %d: %s", recFleet.Code, recFleet.Body.String())
	}

	reviewPlan := swarmdecomp.DecompositionPlan{
		JobID:            "job-rev",
		TaskClass:        swarmdecomp.TaskCode,
		CoordinationMode: swarmdecomp.CoordWhole,
		StitchRule:       swarmdecomp.StitchStrictBoundary,
		Units: []swarmdecomp.WorkUnit{{
			ID: "unit-1",
			VerificationCriteria: []swarmdecomp.VerificationCriterion{
				{Name: "go_test", Required: true},
			},
		}},
	}
	unverified := []swarmdecomp.UnitResult{{UnitID: "unit-1", Content: "package p\nfunc OK() {}\n", FinishReason: "stop"}}
	recRevFail := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/review", "s-owner", "good", map[string]any{
		"plan":    reviewPlan,
		"results": unverified,
	})
	if recRevFail.Code != http.StatusUnprocessableEntity || !strings.Contains(recRevFail.Body.String(), "pre_recombine_review_blocked") {
		t.Fatalf("expected 422 pre_recombine_review_blocked without evidence, got %d: %s", recRevFail.Code, recRevFail.Body.String())
	}

	verified := []swarmdecomp.UnitResult{{
		UnitID:       "unit-1",
		Content:      "package p\nfunc OK() {}\n",
		FinishReason: "stop",
		Verification: []swarmdecomp.VerificationEvidence{{
			CheckName:     "go_test",
			ExitCode:      0,
			OutputDigest:  "sha256:1234",
			OutputSummary: "ok",
			RecordedAt:    time.Now().UTC(),
		}},
	}}
	recRevPass := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/review", "s-owner", "good", map[string]any{
		"plan":    reviewPlan,
		"results": verified,
	})
	if recRevPass.Code != http.StatusOK || !strings.Contains(recRevPass.Body.String(), "\"passed\":true") {
		t.Fatalf("expected 200 review pass with valid evidence, got %d: %s", recRevPass.Code, recRevPass.Body.String())
	}

	recRecombPass := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/recombine", "s-owner", "good", map[string]any{
		"plan":           reviewPlan,
		"results":        verified,
		"enforce_review": true,
	})
	if recRecombPass.Code != http.StatusOK {
		t.Fatalf("expected 200 recombine with enforce_review=true and valid evidence, got %d: %s", recRecombPass.Code, recRecombPass.Body.String())
	}
}
