// Live skein-node wiring for the local Training Suite: mounts /v1/training
// routes behind session proof-of-possession / GUI-bridge checks (matching
// benchwire.go), keeping all training data and adapters strictly local under
// <stateDir>/training with 0700/0600 permissions.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/training"
)

const (
	trainPrefix  = "/v1/training"
	trainMaxBody = 512 << 10
)

type trainWiring struct {
	mgr        *training.Manager
	defaultDir string
	sched      *trainScheduler
	state func() *fold.State
	sess  gate89Session
}

func registerTraining(p *nodeProc, stateDir string) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/training routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "training")
	} else {
		var err error
		dir, err = os.MkdirTemp("", "skein-training-*")
		if err != nil {
			return err
		}
	}
	mgr, err := training.OpenManager(dir)
	if err != nil {
		return err
	}
	mgr.SetHardwareProbe(func() training.HardwareInfo {
		hw := probeLocalHardware()
		return training.HardwareInfo{VRAMGB: hw.VRAMGB, RAMGB: hw.RAMGB}
	})
	mgr.SetCurator(&training.LoopbackLLMCurator{
		Resolve: func() (string, string, bool) {
			return resolveStrongestLocalModel(p)
		},
		Client: benchLoopbackClient(),
	})
	mgr.UseSavedStorageDir(dir)
	tw := &trainWiring{
		mgr:        mgr,
		defaultDir: dir,
		state: p.committer.State,
		sess:  &nodePending{state: p.committer.State, signIns: p.signIns},
	}
	if err := api.Mount(p.api, trainPrefix, tw); err != nil {
		return err
	}
	p.training = tw
	tw.startScheduler()
	if p.turns != nil && p.turns.svc != nil {
		p.turns.svc.training = mgr
	}
	return nil
}

// resolveStrongestLocalModel picks the highest-scoring ready loopback model
// known to Benchmark Lab, or the first ready discovered local model if none
// have benchmark scores yet.
func resolveStrongestLocalModel(p *nodeProc) (string, string, bool) {
	if p == nil || p.bench == nil {
		return "", "", false
	}
	discovered := p.bench.wizardDiscoveredModels()
	if len(discovered) == 0 {
		return "", "", false
	}
	scores := map[string]float64{}
	p.bench.mu.Lock()
	if p.bench.store != nil {
		for _, row := range p.bench.store.Rows() {
			if row.Key.Model != "" && row.SuiteCorrectness.Value > scores[row.Key.Model] {
				scores[row.Key.Model] = row.SuiteCorrectness.Value
			}
		}
	}
	p.bench.mu.Unlock()

	var bestModel, bestEndpoint string
	bestScore := -1.0
	for _, m := range discovered {
		if !m.Ready || strings.TrimSpace(m.ModelID) == "" || strings.TrimSpace(m.Endpoint) == "" {
			continue
		}
		sc := scores[m.ModelID]
		if bestModel == "" || sc > bestScore {
			bestModel = m.ModelID
			bestEndpoint = m.Endpoint
			bestScore = sc
		}
	}
	if bestModel == "" {
		return "", "", false
	}
	return bestModel, bestEndpoint, true
}

func (t *trainWiring) Close() {}

func (t *trainWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if t.sess == nil {
		return "", refuse(http.StatusServiceUnavailable, "no_session_store")
	}
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := t.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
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
	principal, ok := t.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (t *trainWiring) authHeaders(r *http.Request) (string, error) {
	if gp, ok := guiBridgePrincipal(r); ok {
		return gp, nil
	}
	return t.verifyPoPValues(r.Method, r.URL.Path,
		r.Header.Get(benchSessionHeader),
		r.Header.Get(benchNonceHeader),
		r.Header.Get(benchSigHeader),
	)
}

func (t *trainWiring) authJSON(r *http.Request) (string, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, trainMaxBody+1))
	if err != nil {
		return "", nil, refuse(http.StatusBadRequest, "bad_body")
	}
	if len(raw) > trainMaxBody {
		return "", nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	if gp, ok := guiBridgePrincipal(r); ok {
		return gp, raw, nil
	}
	principal, err := t.verifyPoPValues(r.Method, r.URL.Path,
		r.Header.Get(benchSessionHeader),
		r.Header.Get(benchNonceHeader),
		r.Header.Get(benchSigHeader),
	)
	if err != nil {
		return "", nil, err
	}
	return principal, raw, nil
}

func (t *trainWiring) requireAdmin(principal string) error {
	if t.state == nil {
		return refuse(http.StatusServiceUnavailable, "no_state")
	}
	st := t.state()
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

func (t *trainWiring) readRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return false
	}
	if _, err := t.authHeaders(r); err != nil {
		writeBenchErr(w, err)
		return false
	}
	return true
}

func (t *trainWiring) adminRoute(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return nil, false
	}
	principal, raw, err := t.authJSON(r)
	if err != nil {
		writeBenchErr(w, err)
		return nil, false
	}
	if err := t.requireAdmin(principal); err != nil {
		writeBenchErr(w, err)
		return nil, false
	}
	return raw, true
}

func (t *trainWiring) adminDeleteRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodDelete {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return false
	}
	principal, err := t.authHeaders(r)
	if err != nil {
		writeBenchErr(w, err)
		return false
	}
	if err := t.requireAdmin(principal); err != nil {
		writeBenchErr(w, err)
		return false
	}
	return true
}

func (t *trainWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, trainPrefix)
	switch sub {
	case "/policy":
		t.handlePolicy(w, r)
		return
	case "/dataset":
		t.handleDataset(w, r)
		return
	case "/scheduler":
		t.handleScheduler(w, r)
		return
	case "/storage":
		t.handleStorage(w, r)
		return
	case "/storage/move":
		t.handleStorageMove(w, r)
		return
	case "/dataset/purge":
		t.handleDatasetPurge(w, r)
		return
	case "/runs":
		t.handleRuns(w, r)
		return
	case "/adapters":
		t.handleAdapters(w, r)
		return
	}
	if strings.HasPrefix(sub, "/dataset/") {
		id := strings.TrimPrefix(sub, "/dataset/")
		if id != "" && !strings.Contains(id, "/") {
			t.handleDatasetDeleteItem(w, r, id)
			return
		}
	}
	if strings.HasPrefix(sub, "/adapters/") {
		rest := strings.TrimPrefix(sub, "/adapters/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && strings.TrimSpace(parts[0]) != "" {
			id, action := parts[0], parts[1]
			switch action {
			case "promote":
				t.handleAdapterPromote(w, r, id)
				return
			case "rollback":
				t.handleAdapterRollback(w, r, id)
				return
			case "compare":
				t.handleAdapterCompare(w, r, id)
				return
			case "gate":
				t.handleAdapterGate(w, r, id)
				return
			case "community-bundle":
				t.handleAdapterCommunityBundle(w, r, id)
				return
			}
		}
	}
	writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
}

func (t *trainWiring) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !t.readRoute(w, r) {
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{"policy": t.mgr.Policy()})
		return
	}
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var patch training.PolicyPatch
	if err := json.Unmarshal(raw, &patch); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	pol, err := t.mgr.UpdatePolicy(patch)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"policy": pol})
}

type trainDatasetActionReq struct {
	Action string               `json:"action"`
	Model  string               `json:"model,omitempty"`
	Record *training.TaskRecord `json:"record,omitempty"`
}

func (t *trainWiring) handleDataset(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !t.readRoute(w, r) {
			return
		}
		writeBenchJSON(w, http.StatusOK, t.mgr.DatasetOverview())
		return
	}
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var req trainDatasetActionReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	switch strings.TrimSpace(req.Action) {
	case "capture":
		if req.Record == nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "missing_record"))
			return
		}
		rec, err := t.mgr.CaptureTask(*req.Record)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{"captured": rec, "overview": t.mgr.DatasetOverview()})
	case "", "export":
		man, err := t.mgr.ExportDataset(req.Model)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{"manifest": man, "overview": t.mgr.DatasetOverview()})
	case "purge":
		res, err := t.mgr.PurgeDatasetRange(training.PurgeRangeRequest{Range: "all"})
		if err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"purged":          true,
			"deleted":         res.Deleted,
			"remaining":       res.Remaining,
			"bytes_remaining": res.BytesRemaining,
			"overview":        t.mgr.DatasetOverview(),
		})
	default:
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_action"))
	}
}

func (t *trainWiring) handleDatasetPurge(w http.ResponseWriter, r *http.Request) {
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var req training.PurgeRangeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	res, err := t.mgr.PurgeDatasetRange(req)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"deleted":         res.Deleted,
		"remaining":       res.Remaining,
		"bytes_remaining": res.BytesRemaining,
		"overview":        t.mgr.DatasetOverview(),
	})
}

func (t *trainWiring) handleDatasetDeleteItem(w http.ResponseWriter, r *http.Request, id string) {
	if !t.adminDeleteRoute(w, r) {
		return
	}
	res, err := t.mgr.DeleteTask(id)
	if err != nil {
		code := http.StatusInternalServerError
		if err.Error() == "dataset_item_not_found" {
			code = http.StatusNotFound
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"deleted":         res.Deleted,
		"id":              id,
		"remaining":       res.Remaining,
		"bytes_remaining": res.BytesRemaining,
		"overview":        t.mgr.DatasetOverview(),
	})
}

type trainRunStartReq struct {
	Model         string `json:"model"`
	DatasetID     string `json:"dataset_id,omitempty"`
	DatasetPath   string `json:"dataset_path,omitempty"`
	BaseModelPath string `json:"base_model_path,omitempty"`
	BaseQuant     string `json:"base_quant"`
	Rank          int    `json:"rank,omitempty"`
	Alpha         int    `json:"alpha,omitempty"`
	Epochs        int    `json:"epochs,omitempty"`
	PreflightOnly bool   `json:"preflight_only,omitempty"`
}

func (t *trainWiring) handleRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !t.readRoute(w, r) {
			return
		}
		pf := t.mgr.Preflight(training.TrainRequest{BaseQuant: "Q4_K_M"})
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"runs":      t.mgr.Runs(),
			"preflight": pf,
		})
		return
	}
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var req trainRunStartReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	treq := training.TrainRequest{
		Model:         req.Model,
		BaseModelPath: req.BaseModelPath,
		BaseQuant:     req.BaseQuant,
		DatasetPath:   req.DatasetPath,
		Rank:          req.Rank,
		Alpha:         req.Alpha,
		Epochs:        req.Epochs,
	}
	if req.PreflightOnly {
		writeBenchJSON(w, http.StatusOK, map[string]any{"preflight": t.mgr.Preflight(treq)})
		return
	}
	run, ad, err := t.mgr.StartRun(r.Context(), treq, req.DatasetID)
	if err != nil && run.ID == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"run": run, "adapter": ad})
}

func (t *trainWiring) handleAdapters(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !t.readRoute(w, r) {
			return
		}
		ads, act := t.mgr.Adapters()
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"adapters": training.ShareViews(ads),
			"active":   act,
		})
		return
	}
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var ad training.AdapterRecord
	if err := json.Unmarshal(raw, &ad); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	created, err := t.mgr.RegisterAdapter(ad)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	ads, act := t.mgr.Adapters()
	writeBenchJSON(w, http.StatusOK, map[string]any{"adapter": created, "adapters": ads, "active": act})
}

func (t *trainWiring) handleAdapterPromote(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := t.adminRoute(w, r); !ok {
		return
	}
	ad, err := t.mgr.Promote(id)
	if err != nil {
		code := http.StatusConflict
		if err.Error() == "adapter_not_found" {
			code = http.StatusNotFound
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	_, act := t.mgr.Adapters()
	writeBenchJSON(w, http.StatusOK, map[string]any{"adapter": ad, "active": act})
}

func (t *trainWiring) handleAdapterRollback(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := t.adminRoute(w, r); !ok {
		return
	}
	ad, restoredID, err := t.mgr.Rollback(id)
	if err != nil {
		code := http.StatusConflict
		if err.Error() == "adapter_not_found" {
			code = http.StatusNotFound
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	_, act := t.mgr.Adapters()
	writeBenchJSON(w, http.StatusOK, map[string]any{"adapter": ad, "restored_adapter_id": restoredID, "active": act})
}

func (t *trainWiring) handleAdapterCompare(w http.ResponseWriter, r *http.Request, id string) {
	if !t.readRoute(w, r) {
		return
	}
	cmp, err := t.mgr.Compare(id)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusNotFound, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, cmp)
}

type trainGateReq struct {
	Baseline  training.MetricSnapshot `json:"baseline"`
	Candidate training.MetricSnapshot `json:"candidate"`
}

func (t *trainWiring) handleAdapterGate(w http.ResponseWriter, r *http.Request, id string) {
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var req trainGateReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	ad, err := t.mgr.ApplyGateOutcome(id, req.Baseline, req.Candidate)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusNotFound, err.Error()))
		return
	}
	_, act := t.mgr.Adapters()
	writeBenchJSON(w, http.StatusOK, map[string]any{"adapter": ad, "active": act})
}

func (t *trainWiring) handleAdapterCommunityBundle(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := t.adminRoute(w, r); !ok {
		return
	}
	bundle, err := t.mgr.ExportCommunityBundle(id)
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case err.Error() == "adapter_not_found":
			code = http.StatusNotFound
		case errors.Is(err, training.ErrLocalOnlyCannotShare), errors.Is(err, training.ErrGateNotPassedForShare):
			code = http.StatusConflict
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"bundle": bundle})
}

// handleStorage reports the training storage folder and lists sub-folders for the picker.
func (t *trainWiring) handleStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if !t.readRoute(w, r) {
		return
	}
	dir, folders, err := training.ListFolders(r.URL.Query().Get("path"))
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "cannot_list_folder"))
		return
	}
	parent := filepath.Dir(dir)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"storage_dir": t.mgr.StorageDir(),
		"default_dir": t.defaultDir,
		"path":        dir,
		"parent":      parent,
		"folders":     folders,
	})
}

// handleStorageMove copies training data to a folder the user picked and switches to it.
func (t *trainWiring) handleStorageMove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	raw, ok := t.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	dir, err := t.mgr.MoveStorage(t.defaultDir, req.Path)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"storage_dir": dir})
}
