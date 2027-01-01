package main

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/swarmdecomp"
	"skeinworks/shim/internal/workers"
)

const swarmJobsPrefix = swarmDecompPrefix + "/jobs"

// liveRemoteDispatcher delegates to p.remoteJobs.dispatcher when paired
// cross-machine orchestration is active, falling back to HTTPUnitDispatcher.
type liveRemoteDispatcher struct {
	sw       *swarmWiring
	fallback swarmdecomp.UnitDispatcher
}

func (d *liveRemoteDispatcher) Submit(ctx context.Context, req swarmdecomp.UnitDispatchRequest) (swarmdecomp.UnitDispatchResult, error) {
	if d.sw != nil && d.sw.proc != nil && d.sw.proc.remoteJobs != nil && d.sw.proc.remoteJobs.dispatcher != nil {
		adapter := &swarmdecomp.RemoteJobDispatcherAdapter{
			Inner:           d.sw.proc.remoteJobs.dispatcher,
			CallerPrincipal: "swarm-runner",
			CallerRole:      "owner",
		}
		return adapter.Submit(ctx, req)
	}
	return d.fallback.Submit(ctx, req)
}

func (d *liveRemoteDispatcher) Cancel(ctx context.Context, dispatchID string) error {
	if d.sw != nil && d.sw.proc != nil && d.sw.proc.remoteJobs != nil && d.sw.proc.remoteJobs.dispatcher != nil {
		adapter := &swarmdecomp.RemoteJobDispatcherAdapter{
			Inner:           d.sw.proc.remoteJobs.dispatcher,
			CallerPrincipal: "swarm-runner",
			CallerRole:      "owner",
		}
		return adapter.Cancel(ctx, dispatchID)
	}
	return d.fallback.Cancel(ctx, dispatchID)
}

// candidatesToSwarmWorkers converts live paired placement candidates into
// swarmdecomp.Worker entries without hardcoding any machine or model names.
func candidatesToSwarmWorkers(cands []placement.Candidate) []swarmdecomp.Worker {
	hasRemote := false
	for _, c := range cands {
		if !c.Local && c.AcceptsRemoteJobs && c.FreeSlots > 0 && len(c.Models) > 0 {
			hasRemote = true
			break
		}
	}
	var out []swarmdecomp.Worker
	for _, c := range cands {
		if !c.AcceptsRemoteJobs && !c.Local {
			continue
		}
		if c.FreeSlots <= 0 || len(c.Models) == 0 {
			continue
		}
		hostID := strings.TrimSpace(c.Label)
		if hostID == "" {
			hostID = strings.TrimSpace(c.NodeID)
		}
		// Same helper the chat bots use, so both plan with the same numbers.
		budget := workers.SplitterBudgetForWorker(hostID, c.ContextTokens, c.OutputReservation)
		nctx := budget.Window
		outputRes := budget.OutputReservation
		score := 50.0
		if c.TokensPerSec > 0 {
			score += c.TokensPerSec / 4.0
		}
		if nctx >= 65536 {
			score += 20.0
		}
		for _, modelID := range c.Models {
			m := strings.TrimSpace(modelID)
			if m == "" {
				continue
			}
			fam := ""
			if c.ModelFamilies != nil {
				fam = strings.TrimSpace(c.ModelFamilies[m])
			}
			if fam == "" {
				fam = inferModelFamilyOrBase(m)
			}
			role := swarmdecomp.RoleCoder
			if c.Local && hasRemote {
				role = swarmdecomp.RolePlanner
			}
			wID := swarmdecomp.SanitizeBranchSegment(hostID + "-" + m)
			if len(wID) > 32 {
				wID = strings.TrimRight(wID[:32], ".-_")
			}
			out = append(out, swarmdecomp.Worker{
				ID:                wID,
				Model:             m,
				ModelFamily:       fam,
				Role:              role,
				HostID:            hostID,
				MaxConcurrency:    c.FreeSlots,
				VRAMMB:            int(c.VRAMBytes / (1024 * 1024)),
				RAMMB:             int(c.RAMBytes / (1024 * 1024)),
				NCtx:              nctx,
				OutputReservation: outputRes,
				CapabilityScore:   score,
				Endpoint:          "", // routed through paired remotejob.Dispatcher, never direct URLs
				Awake:             true,
			})
		}
	}
	return out
}

func (s *swarmWiring) initJobRunner(dir string) error {
	disp := &liveRemoteDispatcher{
		sw:       s,
		fallback: swarmdecomp.NewHTTPUnitDispatcher(swarmdecomp.HTTPUnitDispatcherConfig{}),
	}
	jr, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{
		StateDir:   dir,
		Planner:    swarmdecomp.NewDispatcherPlannerClient(disp, s.planner),
		Refiner:    s.refiner,
		Watchdog:   s.watchdog,
		Dispatcher: disp,
		ModelBusyProbe: func(ctx context.Context, hostID, _ string) (bool, error) {
			if s.proc == nil || s.proc.models == nil || s.proc.models.engineStore == nil {
				return false, nil
			}
			localName := strings.TrimSpace(LocalNodeNameStore().Name())
			if hostID != "" && localName != "" && !strings.EqualFold(hostID, localName) {
				return false, nil
			}
			cfg := s.proc.models.engineStore.Get()
			ep := s.proc.models.engineStore.EffectiveEndpoint(cfg.Selected)
			return swarmdecomp.ProbeLlamaServerSlotsBusy(ctx, ep)
		},
		WorkerProvider: func(ctx context.Context) []swarmdecomp.Worker {
			if s.proc != nil && s.proc.remoteJobs != nil {
				if ws := candidatesToSwarmWorkers(s.proc.remoteJobs.liveCandidates(ctx)); len(ws) > 0 {
					return ws
				}
			}
			if s.switchboard != nil {
				return s.switchboard.Snapshot().AwakeWorkers
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	s.jobs = jr
	return nil
}

// handleJobRoutes serves /v1/swarm/jobs* routes.
//
//	GET  /v1/swarm/jobs             -> list job summaries
//	GET  /v1/swarm/jobs/<id>        -> full live JobState
//	POST /v1/swarm/jobs/start       -> start a chunked split-do-recombine job
//	POST /v1/swarm/jobs/<id>/cancel -> cancel a running job
func (s *swarmWiring) handleJobRoutes(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if p != swarmJobsPrefix && !strings.HasPrefix(p, swarmJobsPrefix+"/") {
		return false
	}
	if s.jobs == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "job_runner_unavailable"})
		return true
	}

	if r.Method == http.MethodGet {
		if _, ok := guiBridgePrincipal(r); !ok {
			if _, err := s.verifyPoPValues(r.Method, r.URL.Path,
				strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
				strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
				strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
				writeSwarmErr(w, err)
				return true
			}
		}
		if p == swarmJobsPrefix {
			writeGate89(w, http.StatusOK, map[string]any{"jobs": s.jobs.ListJobs()})
			return true
		}
		if p == swarmJobsPrefix+"/workspaces" {
			writeGate89(w, http.StatusOK, map[string]any{"projects": listAllowedJobWorkspaces()})
			return true
		}
		if strings.HasSuffix(p, "/diff") {
			jobID := strings.TrimSuffix(strings.TrimPrefix(p, swarmJobsPrefix+"/"), "/diff")
			if jobID == "" || strings.Contains(jobID, "/") {
				writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return true
			}
			diffRes, err := s.jobs.GetJobDiff(r.Context(), jobID)
			if err != nil {
				writeGate89(w, http.StatusNotFound, map[string]string{"error": "job_not_found", "detail": err.Error()})
				return true
			}
			writeGate89(w, http.StatusOK, diffRes)
			return true
		}
		jobID := strings.TrimPrefix(p, swarmJobsPrefix+"/")
		if jobID == "" || strings.Contains(jobID, "/") {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return true
		}
		st, err := s.jobs.GetJob(jobID)
		if err != nil {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "job_not_found", "detail": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"job": st})
		return true
	}

	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true
	}

	q, err := s.authenticate(r)
	if err != nil {
		writeSwarmErr(w, err)
		return true
	}

	if p == swarmJobsPrefix+"/start" {
		var req swarmdecomp.ChunkedJobRequest
		if err := q.decode("job", &req); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		var intakeRaw bool
		if _, ok := q.fields["intake_raw"]; ok {
			_ = q.decode("intake_raw", &intakeRaw)
		}
		var intakeAnswers []intake.Answer
		if _, ok := q.fields["intake_answers"]; ok {
			_ = q.decode("intake_answers", &intakeAnswers)
		}
		newObj, contract, original, intakeInfo := swarmIntakePrepare(r.Context(), req.Objective, intakeAnswers, intakeRaw)
		if intakeInfo.Brief != nil {
			req.Objective, req.IntakeBrief, req.OriginalObjective = newObj, contract, original
		}
		var waitSync bool
		if _, ok := q.fields["sync"]; ok {
			_ = q.decode("sync", &waitSync)
		}
		st, err := s.jobs.StartJob(r.Context(), req)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "job_start_failed", "detail": err.Error()})
			return true
		}
		if waitSync {
			finalState, wErr := s.jobs.WaitJob(r.Context(), st.JobID)
			if wErr != nil {
				writeGate89(w, http.StatusRequestTimeout, map[string]any{"error": "job_wait_failed", "detail": wErr.Error(), "job": st})
				return true
			}
			writeGate89(w, http.StatusOK, map[string]any{"job": finalState, "intake": intakeInfo})
			return true
		}
		writeGate89(w, http.StatusAccepted, map[string]any{"job": st, "intake": intakeInfo})
		return true
	}

	if strings.HasPrefix(p, swarmJobsPrefix+"/") && strings.HasSuffix(p, "/cancel") {
		jobID := strings.TrimSuffix(strings.TrimPrefix(p, swarmJobsPrefix+"/"), "/cancel")
		if jobID == "" || strings.Contains(jobID, "/") {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return true
		}
		st, err := s.jobs.CancelJob(r.Context(), jobID)
		if err != nil {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "job_not_found", "detail": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"job": st})
		return true
	}

	if strings.HasPrefix(p, swarmJobsPrefix+"/") && strings.HasSuffix(p, "/recheck") {
		jobID := strings.TrimSuffix(strings.TrimPrefix(p, swarmJobsPrefix+"/"), "/recheck")
		if jobID == "" || strings.Contains(jobID, "/") {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return true
		}
		st, err := s.jobs.RecheckJob(r.Context(), jobID)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "recheck_failed", "detail": err.Error()})
			return true
		}
		writeGate89(w, http.StatusAccepted, map[string]any{"job": st})
		return true
	}

	if strings.HasPrefix(p, swarmJobsPrefix+"/") && strings.HasSuffix(p, "/apply") {
		if err := s.requireAdmin(q.principal); err != nil {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "guardian_or_admin_required", "detail": "Only an adult owner or administrator can apply changes. A child account must send this to their guardian."})
			return true
		}
		jobID := strings.TrimSuffix(strings.TrimPrefix(p, swarmJobsPrefix+"/"), "/apply")
		if jobID == "" || strings.Contains(jobID, "/") {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return true
		}
		applyRes, err := s.jobs.ApplyJob(r.Context(), jobID)
		if err != nil {
			writeGate89(w, http.StatusConflict, map[string]string{"error": "apply_refused", "detail": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, applyRes)
		return true
	}

	writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	return true
}

type allowedJobWorkspace struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	RepoDir string   `json:"repo_dir"`
	Files   []string `json:"files"`
}

// listAllowedJobWorkspaces lists read-only allowed workspaces configured via
// SKEIN_JOB_WORKSPACES ("Name=/abs/dir,/abs/other"). Never accepts caller paths.
func listAllowedJobWorkspaces() []allowedJobWorkspace {
	raw := strings.TrimSpace(os.Getenv("SKEIN_JOB_WORKSPACES"))
	if raw == "" {
		return []allowedJobWorkspace{}
	}
	entries := strings.Split(raw, ",")
	out := make([]allowedJobWorkspace, 0, len(entries))
	for idx, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, dir := "", entry
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			name = strings.TrimSpace(entry[:eq])
			dir = strings.TrimSpace(entry[eq+1:])
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			continue
		}
		if name == "" {
			name = filepath.Base(abs)
		}
		var files []string
		_ = filepath.WalkDir(abs, func(fp string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			base := d.Name()
			if d.IsDir() {
				if fp != abs && (strings.HasPrefix(base, ".") || base == "node_modules" || base == "dist" || base == "build" || base == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(base, ".") {
				return nil
			}
			rel, err := filepath.Rel(abs, fp)
			if err == nil && rel != "" {
				files = append(files, filepath.ToSlash(rel))
			}
			if len(files) >= 200 {
				return filepath.SkipAll
			}
			return nil
		})
		sort.Strings(files)
		out = append(out, allowedJobWorkspace{
			ID:      "ws-" + strings.ToLower(swarmdecomp.SanitizeBranchSegment(name)) + "-" + string(rune('1'+idx%9)),
			Name:    name,
			RepoDir: abs,
			Files:   files,
		})
	}
	return out
}
