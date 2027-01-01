// Live skein-node wiring for swarmdecomp: mounts /v1/swarm routes behind the
// node's session proof-of-possession check (matching gate89wire.go), persists
// self-refining tuning profiles under <stateDir>/swarmdecomp, runs the zero-LLM
// prefilter, OpenAI-compatible HTTPPlannerClient, live outcome detectors, and
// deterministic non-agent StallWatchdog. Also mounts the sleep-to-zero agent
// routes: idle agents hold no hardware, wake on demand or ahead of scheduled
// tasks, answer queued callers, and sleep again after reporting.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/swarmboard"
	"skeinworks/shim/internal/node/swarmdecomp"
	"skeinworks/shim/internal/node/swarmoverview"
)

const (
	swarmDecompPrefix  = "/v1/swarm"
	swarmDecompMaxBody = 4 << 20 // 4 MiB bounded request body for multi-file jobs
)

type swarmWiring struct {
	state           func() *fold.State
	sess            gate89Session
	refiner         *swarmdecomp.Refiner
	jobs            *swarmdecomp.JobRunner
	switchboard     *swarmdecomp.RegistrySwitchboard
	planner         swarmdecomp.PlannerClient
	diagClient      swarmdecomp.DiagnosticClient
	watchdog        *swarmdecomp.StallWatchdog
	diagWake        *swarmdecomp.DiagnosticWakeHandler
	recs            *swarmdecomp.RecommendationStore
	lifecycle       *swarmdecomp.ModelLifecycleManager
	sleep           *agentSleepManager
	mu              sync.Mutex
	benchScores     func() []benchRouteScore // read-only local benchmark routing scores, set by registerBench
	refusalDir      string
	refusalState    *refusalState
	boardDir        string
	boardStore      *swarmboard.Store
	proc            *nodeProc // owning process, read lazily for the Overview
	hbMu            sync.Mutex
	peerHeartbeats  map[string]swarmoverview.PeerHeartbeat
	peerProbeClient func(peerNodeID string) (*http.Client, error)
}

func registerSwarmDecomp(p *nodeProc, stateDir string) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/swarm routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "swarmdecomp")
	}
	refiner, err := swarmdecomp.OpenRefiner(dir)
	if err != nil {
		return err
	}
	sb, err := swarmdecomp.NewRegistrySwitchboard(nil, swarmdecomp.PoolConfig{}, nil)
	if err != nil {
		_ = refiner.Close()
		return err
	}
	httpClient := swarmdecomp.NewHTTPPlannerClient(swarmdecomp.HTTPPlannerConfig{})
	recs, err := swarmdecomp.OpenRecommendationStore(dir)
	if err != nil {
		_ = refiner.Close()
		return err
	}
	sb.SetRecommendationStore(recs)
	sw := &swarmWiring{
		recs:        recs,
		lifecycle:   swarmdecomp.NewModelLifecycleManager(swarmdecomp.LifecycleConfig{}),
		state:       p.committer.State,
		sess:        &nodePending{state: p.committer.State, signIns: p.signIns},
		refiner:     refiner,
		switchboard: sb,
		refusalDir:  dir,
		boardDir:    dir,
		planner:     httpClient,
		diagClient:  httpClient,
		watchdog:    swarmdecomp.NewStallWatchdog(swarmdecomp.WatchdogConfig{}, nil),
	}
	sleep, err := NewAgentSleepManager(AgentSleepConfig{
		Clock: func() int64 { return time.Now().UnixMilli() },
		Start: sw.startAgentModel,
		Stop:  sw.stopAgentModel,
	})
	if err != nil {
		_ = refiner.Close()
		return err
	}
	sw.sleep = sleep
	if err := sw.initJobRunner(dir); err != nil {
		_ = refiner.Close()
		return err
	}
	if err := api.Mount(p.api, swarmDecompPrefix, sw); err != nil {
		_ = refiner.Close()
		return err
	}
	sw.proc = p
	p.swarm = sw
	return nil
}

func (s *swarmWiring) Close() {
	if s == nil {
		return
	}
	if s.lifecycle != nil {
		_ = s.lifecycle.Close()
	}
	if s.refiner != nil {
		_ = s.refiner.Close()
	}
}

// startAgentModel loads the agent's model resources through the existing
// lifecycle manager when a launch profile is registered for it.
func (s *swarmWiring) startAgentModel(ctx context.Context, agentID string) error {
	if s == nil || s.lifecycle == nil {
		return nil
	}
	if _, ok := s.lifecycle.Profile(agentID); !ok {
		return nil
	}
	_, err := s.lifecycle.StartModel(ctx, agentID, swarmdecomp.ModelRuntimeSettings{})
	return err
}

// stopAgentModel unloads the agent's model resources through the existing
// lifecycle manager, returning it to zero hardware.
func (s *swarmWiring) stopAgentModel(ctx context.Context, agentID string) error {
	if s == nil || s.lifecycle == nil {
		return nil
	}
	if !s.lifecycle.IsRunning(agentID) {
		return nil
	}
	return s.lifecycle.StopModel(ctx, agentID)
}

func (s *swarmWiring) authenticate(r *http.Request) (*gate89Request, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, swarmDecompMaxBody+1))
	if err != nil || len(raw) > swarmDecompMaxBody {
		return nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	fields := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, refuse(http.StatusBadRequest, "bad_request")
		}
	}
	q := &gate89Request{fields: fields}
	if principal, ok := guiBridgePrincipal(r); ok {
		q.principal = principal
		return q, nil
	}
	sid, nonce, sigB64 := q.str("session"), q.str("nonce"), q.str("sig")
	if sid == "" || nonce == "" || sigB64 == "" {
		return nil, refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "bad_request")
	}
	if err := s.sess.VerifyPoP(sid, nonce, http.MethodPost, r.URL.Path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return nil, refuse(http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return nil, refuse(http.StatusUnauthorized, "session_ended")
		default:
			return nil, refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := s.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return nil, refuse(http.StatusUnauthorized, "unknown_principal")
	}
	q.principal = principal
	return q, nil
}

func (s *swarmWiring) requireAdmin(principal string) error {
	st := s.state()
	if st == nil {
		return refuse(http.StatusServiceUnavailable, "no_state")
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return refuse(http.StatusForbidden, "not_admin")
	}
	if r := rankOf(st, principal); r == "" || !fold.RankAtLeast(r, fold.RankCoOwner) {
		return refuse(http.StatusForbidden, "not_admin")
	}
	return nil
}

func (s *swarmWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.handleRefusalDispatch(w, r) {
		return
	}
	if s.handleRefusal(w, r) {
		return
	}
	if s.handleBoards(w, r) {
		return
	}
	if s.handleSwarmChat(w, r) {
		return
	}
	if s.handleJobRoutes(w, r) {
		return
	}
	if r.URL.Path == swarmDecompPrefix+"/recommendations" {
		s.handleRecommendations(w, r)
		return
	}
	if s.handleLANRoutes(w, r) {
		return
	}
	if s.handleRemoteJobRoutes(w, r) {
		return
	}
	if s.handleRemoteModelRoutes(w, r) {
		return
	}
	if r.URL.Path == swarmOverviewPath {
		s.handleSwarmOverview(w, r)
		return
	}
	if r.URL.Path == swarmOverviewPath+"/telemetry" && r.Method == "GET" {
		tel := readOverviewTelemetry()
		tel.CPUModel = localCPUModel()
		writeGate89(w, 200, tel)
		return
	}
	if r.URL.Path == swarmDecompPrefix+"/agents/status" {
		s.handleAgentSleepStatus(w, r)
		return
	}
	if r.URL.Path == swarmDecompPrefix+"/lifecycle/status" || r.URL.Path == swarmDecompPrefix+"/status" {
		s.handleLifecycleStatus(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	q, err := s.authenticate(r)
	if err != nil {
		writeSwarmErr(w, err)
		return
	}
	switch r.URL.Path {
	case swarmDecompPrefix + "/plan":
		s.handlePlan(w, r, q)
	case swarmDecompPrefix + "/switchboard/workers":
		s.handleSwitchboardWorkers(w, r, q)
	case swarmDecompPrefix + "/review":
		s.handleReview(w, q)
	case swarmDecompPrefix + "/recombine":
		s.handleRecombine(w, q)
	case swarmDecompPrefix + "/tuning":
		s.handleTuning(w, q)
	case swarmDecompPrefix + "/tuning/rollback":
		s.handleRollback(w, q)
	case swarmDecompPrefix + "/watchdog/check":
		s.handleWatchdogCheck(w, r, q)
	case swarmDecompPrefix + "/watchdog/alerts":
		s.handleWatchdogAlerts(w)
	case swarmDecompPrefix + "/lifecycle/profiles":
		s.handleLifecycleProfiles(w, q)
	case swarmDecompPrefix + "/lifecycle/swap":
		s.handleLifecycleSwap(w, r, q)
	case swarmDecompPrefix + "/agents/register":
		s.handleAgentRegister(w, q)
	case swarmDecompPrefix + "/agents/message":
		s.handleAgentMessage(w, r, q)
	case swarmDecompPrefix + "/agents/schedule":
		s.handleAgentSchedule(w, q)
	case swarmDecompPrefix + "/agents/answers":
		s.handleAgentAnswers(w, r, q)
	default:
		writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

func (s *swarmWiring) handlePlan(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	var workers []swarmdecomp.Worker
	if _, ok := q.fields["workers"]; ok {
		if err := q.decode("workers", &workers); err != nil {
			writeSwarmErr(w, err)
			return
		}
	} else if s.switchboard != nil {
		snap := s.switchboard.Snapshot()
		workers = append(workers, snap.AwakeWorkers...)
		workers = append(workers, snap.WakeableWorkers...)
	}
	var job swarmdecomp.JobInput
	if err := q.decode("job", &job); err != nil {
		writeSwarmErr(w, err)
		return
	}
	var cfg swarmdecomp.PoolConfig
	if _, ok := q.fields["pool_config"]; ok {
		if err := q.decode("pool_config", &cfg); err != nil {
			writeSwarmErr(w, err)
			return
		}
	}
	pipe, err := swarmdecomp.NewPipeline(cfg, workers, s.planner, s.refiner)
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_pool", "detail": err.Error()})
		return
	}
	pipe.Switchboard.SetRecommendationStore(s.recs)
	if s.switchboard != nil {
		pipe.Switchboard.SetRecommendationHosts(swarmdecomp.HostBudgetsFromHardware(s.switchboard.Snapshot().Hosts))
	}
	if _, ok := q.fields["hosts"]; ok {
		var hosts []swarmdecomp.HostHardware
		if err := q.decode("hosts", &hosts); err != nil {
			writeSwarmErr(w, err)
			return
		}
		pipe.Switchboard.SetRecommendationHosts(swarmdecomp.HostBudgetsFromHardware(hosts))
		if err := pipe.Switchboard.RegisterHosts(hosts); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_hosts", "detail": err.Error()})
			return
		}
	}

	pf := pipe.CheckPrefilter(job)
	var plan swarmdecomp.DecompositionPlan
	if _, ok := q.fields["fleet_request"]; ok {
		var fleetReq swarmdecomp.FleetSummonRequest
		if err := q.decode("fleet_request", &fleetReq); err != nil {
			writeSwarmErr(w, err)
			return
		}
		plan, err = pipe.PlanWithFleet(r.Context(), job, fleetReq)
	} else {
		plan, err = pipe.PlanAndSize(r.Context(), job)
	}
	if err != nil {
		var gapErr *swarmdecomp.CapabilityGapError
		if errors.As(err, &gapErr) {
			pipe.Switchboard.EnrichGaps(gapErr.Gaps, nil)
			writeGate89(w, http.StatusUnprocessableEntity, map[string]any{
				"error":                  "missing_capability_gap",
				"recommendation_catalog": pipe.Switchboard.RecommendationCatalogInfo(),
				"detail":                 gapErr.Error(),
				"prefilter":              pf,
				"capability_gaps":        gapErr.Gaps,
				"switchboard":            pipe.Switchboard.Snapshot(),
			})
			return
		}
		writeGate89(w, http.StatusUnprocessableEntity, map[string]string{"error": "plan_failed", "detail": err.Error()})
		return
	}
	var hint string
	if _, ok := q.fields["refusal_hint"]; ok {
		_ = q.decode("refusal_hint", &hint)
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"prefilter":       pf,
		"plan":            plan,
		"switchboard":     pipe.Switchboard.Snapshot(),
		"refusal_routing": s.planRefusalRouting(plan, job, hint, q.principal),
	})
}

func (s *swarmWiring) handleSwitchboardWorkers(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	var register bool
	if _, ok := q.fields["register"]; ok {
		_ = q.decode("register", &register)
	}
	sb := s.switchboard
	if register {
		if err := s.requireAdmin(q.principal); err != nil {
			writeSwarmErr(w, err)
			return
		}
		if _, ok := q.fields["workers"]; ok {
			var ws []swarmdecomp.Worker
			if err := q.decode("workers", &ws); err != nil {
				writeSwarmErr(w, err)
				return
			}
			if err := sb.RegisterWorkers(ws); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_workers", "detail": err.Error()})
				return
			}
		}
		if _, ok := q.fields["hosts"]; ok {
			var hosts []swarmdecomp.HostHardware
			if err := q.decode("hosts", &hosts); err != nil {
				writeSwarmErr(w, err)
				return
			}
			if err := sb.RegisterHosts(hosts); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_hosts", "detail": err.Error()})
				return
			}
		}
	} else if _, hasWS := q.fields["workers"]; hasWS {
		var ws []swarmdecomp.Worker
		if err := q.decode("workers", &ws); err != nil {
			writeSwarmErr(w, err)
			return
		}
		var hosts []swarmdecomp.HostHardware
		if _, hasH := q.fields["hosts"]; hasH {
			if err := q.decode("hosts", &hosts); err != nil {
				writeSwarmErr(w, err)
				return
			}
		}
		tmp, err := swarmdecomp.NewRegistrySwitchboardWithHosts(ws, hosts, swarmdecomp.PoolConfig{}, nil)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_workers", "detail": err.Error()})
			return
		}
		sb = tmp
		tmp.SetRecommendationStore(s.recs)
		if len(hosts) == 0 && s.switchboard != nil {
			tmp.SetRecommendationHosts(swarmdecomp.HostBudgetsFromHardware(s.switchboard.Snapshot().Hosts))
		}
	}

	resp := map[string]any{
		"switchboard": sb.Snapshot(),
	}

	if _, ok := q.fields["model_types"]; ok {
		var modelTypes []string
		if err := q.decode("model_types", &modelTypes); err != nil {
			writeSwarmErr(w, err)
			return
		}
		res, err := sb.ResolveJobCapabilities(r.Context(), modelTypes)
		resp["resolution"] = res
		if err != nil {
			var gapErr *swarmdecomp.CapabilityGapError
			if errors.As(err, &gapErr) {
				resp["error"] = "missing_capability_gap"
				resp["detail"] = gapErr.Error()
				resp["capability_gaps"] = gapErr.Gaps
				writeGate89(w, http.StatusUnprocessableEntity, resp)
				return
			}
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "resolve_failed", "detail": err.Error()})
			return
		}
	}

	if _, ok := q.fields["fleet_request"]; ok {
		var fleetReq swarmdecomp.FleetSummonRequest
		if err := q.decode("fleet_request", &fleetReq); err != nil {
			writeSwarmErr(w, err)
			return
		}
		fleet, err := sb.SummonFleet(r.Context(), fleetReq)
		resp["fleet"] = fleet
		if err != nil {
			var gapErr *swarmdecomp.CapabilityGapError
			if errors.As(err, &gapErr) {
				resp["error"] = "missing_capability_gap"
				resp["detail"] = gapErr.Error()
				resp["capability_gaps"] = gapErr.Gaps
				writeGate89(w, http.StatusUnprocessableEntity, resp)
				return
			}
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "fleet_summon_failed", "detail": err.Error()})
			return
		}
	}

	writeGate89(w, http.StatusOK, resp)
}

func (s *swarmWiring) handleReview(w http.ResponseWriter, q *gate89Request) {
	var plan swarmdecomp.DecompositionPlan
	if err := q.decode("plan", &plan); err != nil {
		writeSwarmErr(w, err)
		return
	}
	var results []swarmdecomp.UnitResult
	if err := q.decode("results", &results); err != nil {
		writeSwarmErr(w, err)
		return
	}
	opts := swarmdecomp.ReviewGateOptions{
		RequireVerificationEvidence: true,
	}
	if _, ok := q.fields["require_evidence"]; ok {
		_ = q.decode("require_evidence", &opts.RequireVerificationEvidence)
	}
	if _, ok := q.fields["fail_on_major"]; ok {
		_ = q.decode("fail_on_major", &opts.FailOnMajor)
	}
	if _, ok := q.fields["required_output_markers"]; ok {
		_ = q.decode("required_output_markers", &opts.RequiredOutputMarkers)
	}
	rep, err := swarmdecomp.RunPlanPreRecombineReview(plan, results, opts)
	if err != nil {
		writeGate89(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  "pre_recombine_review_blocked",
			"detail": err.Error(),
			"passed": false,
			"review": rep,
		})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"passed": true,
		"review": rep,
	})
}

func (s *swarmWiring) handleRecombine(w http.ResponseWriter, q *gate89Request) {
	var plan swarmdecomp.DecompositionPlan
	if err := q.decode("plan", &plan); err != nil {
		writeSwarmErr(w, err)
		return
	}
	var results []swarmdecomp.UnitResult
	if err := q.decode("results", &results); err != nil {
		writeSwarmErr(w, err)
		return
	}
	profile := q.str("swarm_profile")
	if profile == "" {
		var workers []swarmdecomp.Worker
		if _, ok := q.fields["workers"]; ok {
			if err := q.decode("workers", &workers); err == nil && len(workers) > 0 {
				profile = swarmdecomp.SwarmProfileKey(workers)
			}
		}
	}
	if profile == "" {
		profile = "default"
	}
	var userOverrides int
	if _, ok := q.fields["user_overrides"]; ok {
		_ = q.decode("user_overrides", &userOverrides)
	}
	var revisionRate float64
	if _, ok := q.fields["revision_rate"]; ok {
		_ = q.decode("revision_rate", &revisionRate)
	}

	var enforceReview bool
	if _, ok := q.fields["enforce_review"]; ok {
		_ = q.decode("enforce_review", &enforceReview)
	}
	if enforceReview {
		reqEv := true
		if _, ok := q.fields["require_evidence"]; ok {
			_ = q.decode("require_evidence", &reqEv)
		}
		reviewRep, revErr := swarmdecomp.RunPlanPreRecombineReview(plan, results, swarmdecomp.ReviewGateOptions{
			RequireVerificationEvidence: reqEv,
		})
		if revErr != nil {
			writeGate89(w, http.StatusUnprocessableEntity, map[string]any{
				"error":  "pre_recombine_review_blocked",
				"detail": revErr.Error(),
				"review": reviewRep,
			})
			return
		}
	}

	merged, rep, sig, err := swarmdecomp.RecombineAndInspect(plan, profile, results, userOverrides, revisionRate)
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "recombine_failed", "detail": err.Error()})
		return
	}
	params, ev, err := s.refiner.RecordOutcome(sig)
	if err != nil {
		writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "refine_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"merged":       merged,
		"detection":    rep,
		"signal":       sig,
		"params":       params,
		"tuning_event": ev,
	})
}

func (s *swarmWiring) handleTuning(w http.ResponseWriter, q *gate89Request) {
	tc := swarmdecomp.TaskClass(q.str("task_class"))
	if tc == "" {
		tc = swarmdecomp.TaskCode
	}
	profile := q.str("swarm_profile")
	if profile == "" {
		profile = "default"
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"invariants": s.refiner.Invariants(),
		"version":    s.refiner.Version(),
		"params":     s.refiner.ParamsFor(tc, profile),
		"history":    s.refiner.History(),
	})
}

func (s *swarmWiring) handleRollback(w http.ResponseWriter, q *gate89Request) {
	if err := s.requireAdmin(q.principal); err != nil {
		writeSwarmErr(w, err)
		return
	}
	tc := swarmdecomp.TaskClass(q.str("task_class"))
	if tc == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_task_class"})
		return
	}
	profile := q.str("swarm_profile")
	if profile == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_swarm_profile"})
		return
	}
	var targetVersion int
	if err := q.decode("target_version", &targetVersion); err != nil {
		writeSwarmErr(w, err)
		return
	}
	params, ev, err := s.refiner.RollbackTo(tc, profile, targetVersion)
	if err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "rollback_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"params":     params,
		"event":      ev,
		"invariants": s.refiner.Invariants(),
	})
}

func (s *swarmWiring) handleWatchdogCheck(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	var snap swarmdecomp.ProjectSnapshot
	if err := q.decode("snapshot", &snap); err != nil {
		writeSwarmErr(w, err)
		return
	}
	now := time.Now().UTC()
	if _, ok := q.fields["now"]; ok {
		var parsed time.Time
		if err := q.decode("now", &parsed); err == nil && !parsed.IsZero() {
			now = parsed
		}
	}
	ev := s.watchdog.Evaluate(snap, now)
	var diagAct *swarmdecomp.DiagnosisAction
	if ev != nil {
		var workers []swarmdecomp.Worker
		if _, ok := q.fields["workers"]; ok {
			if err := q.decode("workers", &workers); err == nil && len(workers) > 0 {
				s.mu.Lock()
				if s.diagWake == nil {
					s.diagWake = swarmdecomp.NewDiagnosticWakeHandler(swarmdecomp.DefaultMaxDiagnosisAttempts, s.diagClient, func() []swarmdecomp.Worker { return workers }, nil)
				}
				dh := s.diagWake
				s.mu.Unlock()
				act := dh.HandleWake(r.Context(), swarmdecomp.DiagnosisSnapshot{
					Wake:    *ev,
					Project: snap,
				})
				diagAct = &act
			}
		}
	} else if snap.Status == swarmdecomp.ProjectCompleted {
		s.mu.Lock()
		if s.diagWake != nil {
			s.diagWake.ResetEpisode(snap.ProjectID)
		}
		s.mu.Unlock()
	}
	writeGate89(w, http.StatusOK, map[string]any{
		"wake_event":       ev,
		"diagnosis_action": diagAct,
		"active_alerts":    s.watchdog.ActiveAlerts(),
	})
}

func (s *swarmWiring) handleWatchdogAlerts(w http.ResponseWriter) {
	writeGate89(w, http.StatusOK, map[string]any{
		"active_alerts": s.watchdog.ActiveAlerts(),
	})
}

func writeSwarmErr(w http.ResponseWriter, err error) {
	var ge *errGate89
	if errors.As(err, &ge) {
		writeGate89(w, ge.status, map[string]string{"error": ge.code})
		return
	}
	writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
}

// swarmPoPHeader* match the X-Skein-* proof-of-possession header convention
// used by the voice routes for bodyless GET requests.
const (
	swarmSessionHeader = "X-Skein-Session"
	swarmNonceHeader   = "X-Skein-Pop-Nonce"
	swarmSigHeader     = "X-Skein-Pop-Sig"
)

func (s *swarmWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := s.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return "", refuse(http.StatusUnauthorized, "session_ended")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := s.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

// handleRecommendations serves the hardware-fit recommendation catalog.
//
//	GET  ?capability=<slug>  lists active catalog entries (optionally filtered)
//	     scored against registered hosts, or against ?host_vram_mb / ?host_ram_mb.
//	POST (admin co-owner+)   submits an Ed25519-signed catalog envelope, which
//	     is verified against locally configured trusted keys and persisted.
//
// Neither method contacts the network.
func (s *swarmWiring) handleRecommendations(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := guiBridgePrincipal(r); ok {
			s.serveRecommendations(w, r)
			return
		}
		principal, err := s.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
			strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
			strings.TrimSpace(r.Header.Get(swarmSigHeader)))
		if err != nil {
			writeSwarmErr(w, err)
			return
		}
		_ = principal
		s.serveRecommendations(w, r)
	case http.MethodPost:
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return
		}
		if err := s.requireAdmin(q.principal); err != nil {
			writeSwarmErr(w, err)
			return
		}
		rawCat, ok := q.fields["catalog"]
		if !ok {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_catalog"})
			return
		}
		if s.recs == nil {
			writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "recommendations_unavailable"})
			return
		}
		if s.recs.TrustedKeyCount() == 0 {
			writeGate89(w, http.StatusUnprocessableEntity, map[string]string{"error": "no_trusted_catalog_keys"})
			return
		}
		c, err := s.recs.Accept(rawCat)
		if err != nil {
			code := "catalog_rejected"
			switch {
			case errors.Is(err, swarmdecomp.ErrCatalogSignature):
				code = "catalog_signature_invalid"
			case errors.Is(err, swarmdecomp.ErrCatalogUnknownKey):
				code = "catalog_unknown_key"
			case errors.Is(err, swarmdecomp.ErrCatalogExpired):
				code = "catalog_expired"
			case errors.Is(err, swarmdecomp.ErrCatalogMalformed):
				code = "catalog_malformed"
			}
			writeGate89(w, http.StatusUnprocessableEntity, map[string]string{"error": code, "detail": err.Error()})
			return
		}
		_, info := s.recs.ActiveCatalog()
		writeGate89(w, http.StatusOK, map[string]any{
			"accepted":               true,
			"version":                c.Version,
			"key_id":                 c.KeyID,
			"recommendation_catalog": info,
		})
	default:
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
}

func (s *swarmWiring) serveRecommendations(w http.ResponseWriter, r *http.Request) {
	if s.recs == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "recommendations_unavailable"})
		return
	}
	qv := r.URL.Query()
	catalog, info := s.recs.ActiveCatalog()
	var hosts []swarmdecomp.HostBudget
	hostSource := "none"
	if s.switchboard != nil {
		hosts = swarmdecomp.HostBudgetsFromHardware(s.switchboard.Snapshot().Hosts)
		if len(hosts) > 0 {
			hostSource = "registered_hosts"
		}
	}
	if qv.Has("host_vram_mb") || qv.Has("host_ram_mb") {
		label := "this computer"
		if strings.TrimSpace(qv.Get("host_label")) == "entered" {
			label = "the hardware you entered"
		}
		h := swarmdecomp.HostBudget{HostID: label}
		for key, dst := range map[string]*int{"host_vram_mb": &h.AvailableVRAMMB, "host_ram_mb": &h.AvailableRAMMB} {
			if qv.Has(key) {
				n, err := strconv.Atoi(qv.Get(key))
				if err != nil || n < 0 {
					writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_" + key})
					return
				}
				*dst = n
			}
		}
		hosts = []swarmdecomp.HostBudget{h}
		hostSource = "query"
	}
	// Optional efficiency-trick declarations for query or registered hosts.
	for key, set := range map[string]func(*swarmdecomp.HostBudget, []string){
		"supported_tricks": func(h *swarmdecomp.HostBudget, v []string) { h.SupportedTricks = v },
		"enabled_tricks":   func(h *swarmdecomp.HostBudget, v []string) { h.EnabledTricks = v },
	} {
		if qv.Has(key) {
			var raw []string
			for _, part := range strings.Split(qv.Get(key), ",") {
				if strings.TrimSpace(part) != "" {
					raw = append(raw, part)
				}
			}
			norm, nErr := swarmdecomp.NormalizeTricks(raw)
			if nErr != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_" + key})
				return
			}
			for i := range hosts {
				set(&hosts[i], norm)
			}
		}
	}
	limit := 0
	if qv.Has("limit") {
		n, err := strconv.Atoi(qv.Get("limit"))
		if err != nil || n <= 0 || n > 50 {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_limit"})
			return
		}
		limit = n
	}
	resp := map[string]any{
		"recommendation_catalog": info,
		"hosts":                  hosts,
		"host_source":            hostSource,
		"trusted_key_count":      s.recs.TrustedKeyCount(),
		"efficiency_tricks":      swarmdecomp.EfficiencyTrickCatalog(),
	}
	if warn := s.recs.LoadWarning(); warn != "" {
		resp["load_warning"] = warn
	}
	if capRaw := strings.TrimSpace(qv.Get("capability")); capRaw != "" {
		capNorm, err := swarmdecomp.NormalizeCapability(capRaw)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_capability"})
			return
		}
		resp["capability"] = capNorm
		resp["recommendations"] = swarmdecomp.RecommendForCapability(capNorm, hosts, catalog, limit)
	} else {
		entries := make([]swarmdecomp.ModelRecommendationEntry, 0, len(catalog))
		entries = append(entries, catalog...)
		resp["entries"] = entries
		if len(hosts) > 0 {
			capSet := map[string]struct{}{}
			for _, e := range catalog {
				for _, c := range e.Capabilities {
					capSet[c] = struct{}{}
				}
			}
			caps := make([]string, 0, len(capSet))
			for c := range capSet {
				caps = append(caps, c)
			}
			sort.Strings(caps)
			byCap := map[string][]swarmdecomp.HardwareFitRecommendation{}
			for _, c := range caps {
				byCap[c] = swarmdecomp.RecommendForCapability(c, hosts, catalog, limit)
			}
			resp["recommendations_by_capability"] = byCap
		}
	}
	writeGate89(w, http.StatusOK, resp)
}

// handleAgentSleepStatus serves GET /v1/swarm/agents/status (PoP via
// X-Skein-* headers): the sleeping/waking/awake state of every registered
// sleep-to-zero agent, for the member list UI.
func (s *swarmWiring) handleAgentSleepStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		if _, err := s.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
			strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
			strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
			writeSwarmErr(w, err)
			return
		}
	}
	if s.sleep == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "agents_unavailable"})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{"agents": s.sleep.Status()})
}

// handleAgentRegister serves POST /v1/swarm/agents/register (admin): adds an
// agent in the sleeping state, holding no hardware.
func (s *swarmWiring) handleAgentRegister(w http.ResponseWriter, q *gate89Request) {
	if err := s.requireAdmin(q.principal); err != nil {
		writeSwarmErr(w, err)
		return
	}
	if s.sleep == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "agents_unavailable"})
		return
	}
	agent := strings.TrimSpace(q.str("agent"))
	if agent == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_agent"})
		return
	}
	if err := s.sleep.Register(agent); err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "register_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{"registered": true, "agents": s.sleep.Status()})
}

// handleAgentMessage serves POST /v1/swarm/agents/message: queues a chat
// message or routed task, waking a sleeping agent, and reports the answers.
func (s *swarmWiring) handleAgentMessage(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	if s.sleep == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "agents_unavailable"})
		return
	}
	agent := strings.TrimSpace(q.str("agent"))
	if agent == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_agent"})
		return
	}
	kind := strings.TrimSpace(q.str("kind"))
	if kind == "" {
		kind = "chat"
	}
	req := AgentRequest{
		ID:      strings.TrimSpace(q.str("request_id")),
		AgentID: agent,
		Kind:    kind,
		Body:    q.str("body"),
	}
	answers, err := s.sleep.Submit(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAgentSleepUnknownAgent) {
			status = http.StatusNotFound
		}
		writeGate89(w, status, map[string]string{"error": "submit_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{"answers": answers, "agents": s.sleep.Status()})
}

// handleAgentSchedule serves POST /v1/swarm/agents/schedule: records the next
// expected call so the node wakes the agent ahead of the scheduled task.
func (s *swarmWiring) handleAgentSchedule(w http.ResponseWriter, q *gate89Request) {
	if s.sleep == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "agents_unavailable"})
		return
	}
	agent := strings.TrimSpace(q.str("agent"))
	if agent == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_agent"})
		return
	}
	var atMs int64
	if _, ok := q.fields["at_ms"]; ok {
		if err := q.decode("at_ms", &atMs); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_at_ms"})
			return
		}
	}
	if err := s.sleep.ScheduleWake(agent, atMs); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAgentSleepUnknownAgent) {
			status = http.StatusNotFound
		}
		writeGate89(w, status, map[string]string{"error": "schedule_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{"scheduled": true, "agents": s.sleep.Status()})
}

// handleAgentAnswers serves POST /v1/swarm/agents/answers: delivers the
// reported answers to a queued caller and sleeps the agent again.
func (s *swarmWiring) handleAgentAnswers(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	if s.sleep == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "agents_unavailable"})
		return
	}
	agent := strings.TrimSpace(q.str("agent"))
	if agent == "" {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_agent"})
		return
	}
	answers, err := s.sleep.TakeAnswers(r.Context(), agent)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAgentSleepUnknownAgent) {
			status = http.StatusNotFound
		}
		writeGate89(w, status, map[string]string{"error": "take_failed", "detail": err.Error()})
		return
	}
	writeGate89(w, http.StatusOK, map[string]any{"answers": answers, "agents": s.sleep.Status()})
}

// handleLifecycleStatus serves GET /v1/swarm/lifecycle/status (PoP via
// X-Skein-* headers): read-only view of registered launch profiles, active
// local model processes, and recent swap audit events.
func (s *swarmWiring) handleLifecycleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		if _, err := s.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
			strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
			strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
			writeSwarmErr(w, err)
			return
		}
	}
	if s.lifecycle == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "lifecycle_unavailable"})
		return
	}
	writeGate89(w, http.StatusOK, s.lifecycle.Status())
}

// handleLifecycleProfiles serves POST /v1/swarm/lifecycle/profiles (co-owner+
// admin rank required): validates and registers an admin-configured
// ModelLaunchProfile.
func (s *swarmWiring) handleLifecycleProfiles(w http.ResponseWriter, q *gate89Request) {
	if err := s.requireAdmin(q.principal); err != nil {
		writeSwarmErr(w, err)
		return
	}
	if s.lifecycle == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "lifecycle_unavailable"})
		return
	}
	var profile swarmdecomp.ModelLaunchProfile
	if err := q.decode("profile", &profile); err != nil {
		writeSwarmErr(w, err)
		return
	}
	if err := s.lifecycle.RegisterProfile(profile); err != nil {
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_profile", "detail": err.Error()})
		return
	}
	stored, _ := s.lifecycle.Profile(strings.TrimSpace(profile.WorkerID))
	writeGate89(w, http.StatusOK, map[string]any{
		"registered": true,
		"profile":    stored,
		"status":     s.lifecycle.Status(),
	})
}

// handleLifecycleSwap serves POST /v1/swarm/lifecycle/swap (co-owner+ admin
// rank required): starts, stops, or swaps admin-configured local models.
func (s *swarmWiring) handleLifecycleSwap(w http.ResponseWriter, r *http.Request, q *gate89Request) {
	if err := s.requireAdmin(q.principal); err != nil {
		writeSwarmErr(w, err)
		return
	}
	if s.lifecycle == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "lifecycle_unavailable"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(q.str("action")))
	startWorkerID := strings.TrimSpace(q.str("start_worker_id"))
	if startWorkerID == "" {
		startWorkerID = strings.TrimSpace(q.str("worker_id"))
	}
	var stopWorkerIDs []string
	if _, ok := q.fields["stop_worker_ids"]; ok {
		if err := q.decode("stop_worker_ids", &stopWorkerIDs); err != nil {
			writeSwarmErr(w, err)
			return
		}
	}
	var settings swarmdecomp.ModelRuntimeSettings
	if _, ok := q.fields["settings"]; ok {
		if err := q.decode("settings", &settings); err != nil {
			writeSwarmErr(w, err)
			return
		}
	}

	switch action {
	case "start":
		if startWorkerID == "" {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_start_worker_id"})
			return
		}
		info, err := s.lifecycle.StartModel(r.Context(), startWorkerID, settings)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, swarmdecomp.ErrLifecycleProfileNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, swarmdecomp.ErrLifecycleAlreadyRunning) {
				status = http.StatusConflict
			} else if errors.Is(err, swarmdecomp.ErrLifecycleStartupTimeout) || errors.Is(err, swarmdecomp.ErrLifecycleProcessExited) {
				status = http.StatusBadGateway
			}
			writeGate89(w, status, map[string]string{"error": "start_failed", "detail": err.Error()})
			return
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"action":  "start",
			"started": info,
			"status":  s.lifecycle.Status(),
		})
	case "stop":
		targets := append([]string(nil), stopWorkerIDs...)
		if len(targets) == 0 && startWorkerID != "" {
			targets = append(targets, startWorkerID)
		}
		if len(targets) == 0 {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_stop_worker_ids"})
			return
		}
		var stopped []string
		for _, id := range targets {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if err := s.lifecycle.StopModel(r.Context(), id); err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, swarmdecomp.ErrLifecycleNotRunning) {
					status = http.StatusNotFound
				}
				writeGate89(w, status, map[string]string{"error": "stop_failed", "detail": err.Error()})
				return
			}
			stopped = append(stopped, id)
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"action":  "stop",
			"stopped": stopped,
			"status":  s.lifecycle.Status(),
		})
	case "swap":
		if startWorkerID == "" {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "missing_start_worker_id"})
			return
		}
		info, stopped, err := s.lifecycle.SwapModels(r.Context(), stopWorkerIDs, startWorkerID, settings)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, swarmdecomp.ErrLifecycleProfileNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, swarmdecomp.ErrLifecycleStartupTimeout) || errors.Is(err, swarmdecomp.ErrLifecycleProcessExited) {
				status = http.StatusBadGateway
			}
			writeGate89(w, status, map[string]string{"error": "swap_failed", "detail": err.Error()})
			return
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"action":  "swap",
			"stopped": stopped,
			"started": info,
			"status":  s.lifecycle.Status(),
		})
	default:
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_action"})
	}
}
