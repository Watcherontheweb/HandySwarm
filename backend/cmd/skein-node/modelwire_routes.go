package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/modelbrowser"
	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/modelsrc"
	"skeinworks/shim/internal/node/modelverify"
	"skeinworks/shim/internal/node/runner"
	"skeinworks/shim/internal/node/sorter"
)

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

func (m *modelWiring) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	report, _ := runner.ProbeWith(m.probeFS, m.lookPath)
	runnerBlocked := report.Blocked()
	runnerBlockers := report.Blockers
	runnerBwrapPath := report.BwrapPath
	if runtime.GOOS == "windows" {
		runnerBlocked = true
		runnerBlockers = windowsRunnerBlockers()
		runnerBwrapPath = ""
	}
	m.mu.Lock()
	pol := m.fetchPolicy
	tor := m.torrentSettings
	nUser := len(m.userSources)
	nMachines := len(m.machines)
	nVerify := len(m.verifyLog)
	catVer := m.categories.Version
	nCats := len(m.categories.Categories)
	nRuns := len(m.runnerLog)
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"notice":             modelbrowser.Notice(),
		"fetch_route":        modelsrc.Route(pol),
		"fetch_policy":       pol,
		"torrent_settings":   tor,
		"torrent_notice":     modelsrc.TorrentNotice(),
		"exposure_notice":    modelsrc.ExposureNotice(),
		"bundled_sources":    modelsrc.BundledModelSources(),
		"user_sources_count": nUser,
		"machines_count":     nMachines,
		"verify_log_count":   nVerify,
		"sorter_version":     catVer,
		"sorter_categories":  nCats,
		"runner_runs_count":  nRuns,
		"runner_blocked":     runnerBlocked,
		"runner_blockers":    runnerBlockers,
		"runner_bwrap_path":  runnerBwrapPath,
		"runner_platform":    runtime.GOOS,
	})
}

// ---------------------------------------------------------------------------
// 1. Model Sources & Policy (modelsrc)
// ---------------------------------------------------------------------------

func (m *modelWiring) handleSourcesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	m.mu.Lock()
	userSrcs := modelsrc.AddedUserSources(m.userReg)
	pol := m.fetchPolicy
	tor := m.torrentSettings
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"notice":           modelbrowser.Notice(),
		"bundled":          modelsrc.BundledModelSources(),
		"user_sources":     userSrcs,
		"fetch_route":      modelsrc.Route(pol),
		"torrent_settings": tor,
	})
}

func (m *modelWiring) handleSourcesAdd(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		ListURL string `json:"list_url"`
		Signed  bool   `json:"signed"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	cfg := modelsrc.UserSourceConfig{
		ID:      strings.TrimSpace(req.ID),
		Name:    strings.TrimSpace(req.Name),
		ListURL: strings.TrimSpace(req.ListURL),
		AddedBy: principal,
		Signed:  req.Signed,
	}
	m.mu.Lock()
	us, err := modelsrc.AddUserSource(m.userReg, cfg, policyListAdapter{mw: m})
	if err != nil {
		m.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	m.userSources[cfg.ID] = us
	m.rebuildBrowserRegistryLocked()
	m.saveSourcesLocked()
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"added": us.Config(),
	})
}

func (m *modelWiring) handleSourcesRemove(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ID     string `json:"id"`
		Signed bool   `json:"signed"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	id := strings.TrimSpace(req.ID)
	m.mu.Lock()
	err := modelsrc.RemoveUserSource(m.userReg, id, modelsrc.UserAction{
		Principal: principal,
		Signed:    req.Signed,
	})
	if err != nil {
		m.mu.Unlock()
		code := http.StatusBadRequest
		if errors.Is(err, modelsrc.ErrUserUnknownSource) {
			code = http.StatusNotFound
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	delete(m.userSources, id)
	m.rebuildBrowserRegistryLocked()
	m.saveSourcesLocked()
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"removed": id,
	})
}

func (m *modelWiring) handlePolicyGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	m.mu.Lock()
	pol := m.fetchPolicy
	tor := m.torrentSettings
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"fetch_policy":     pol,
		"fetch_route":      modelsrc.Route(pol),
		"torrent_settings": tor,
		"torrent_caps":     modelsrc.CapsFor(tor),
		"torrent_notice":   modelsrc.TorrentNotice(),
		"exposure_notice":  modelsrc.ExposureNotice(),
	})
}

func (m *modelWiring) handlePolicyFetch(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Route  string `json:"route"` // "tor" or "direct"
		Signed bool   `json:"signed"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	var next modelsrc.FetchPolicy
	var err error
	switch strings.ToLower(strings.TrimSpace(req.Route)) {
	case modelsrc.RouteTor:
		next = modelsrc.DefaultFetchPolicy()
	case modelsrc.RouteDirect:
		next, err = modelsrc.SetDirect(m.fetchPolicy, req.Signed)
	default:
		m.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_route"))
		return
	}
	if err != nil {
		m.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	m.fetchPolicy = next
	m.savePolicyLocked()
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"fetch_policy": next,
		"fetch_route":  modelsrc.Route(next),
	})
}

func (m *modelWiring) handlePolicyTorrent(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Settings modelsrc.TorrentSettings `json:"settings"`
		Signed   bool                     `json:"signed"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	next, err := modelsrc.ChangeSetting(m.torrentSettings, req.Settings, req.Signed)
	if err != nil {
		m.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	m.torrentSettings = next
	for _, us := range m.userSources {
		us.SetDecentralized(next.Enabled)
	}
	m.savePolicyLocked()
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"torrent_settings": next,
		"torrent_caps":     modelsrc.CapsFor(next),
	})
}

func (m *modelWiring) handleTorrentStart(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Magnet           string `json:"magnet"`
		ApprovalInfoHash string `json:"approval_info_hash"`
		ApprovalSigHex   string `json:"approval_sig_hex"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	var approval *modelsrc.Approval
	if req.ApprovalInfoHash != "" || req.ApprovalSigHex != "" {
		sig, err := hex.DecodeString(strings.TrimSpace(req.ApprovalSigHex))
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_signature_hex"))
			return
		}
		approval = &modelsrc.Approval{
			InfoHash:  strings.TrimSpace(req.ApprovalInfoHash),
			Signature: sig,
		}
	}
	m.mu.Lock()
	settings := m.torrentSettings
	engine := m.torrentEngine
	m.mu.Unlock()

	path, err := modelsrc.StartTorrent(r.Context(), settings, approval, strings.TrimSpace(req.Magnet), engine)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, modelsrc.ErrNoEngine) {
			code = http.StatusNotImplemented
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"path": path,
	})
}

func (m *modelWiring) handleMachinesGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"machines": m.snapshotMachines(),
	})
}

func (m *modelWiring) handleMachinesSet(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Machines []inventory.Record `json:"machines"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	m.machines = append([]inventory.Record(nil), req.Machines...)
	m.saveMachinesLocked()
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"machines": m.snapshotMachines(),
	})
}

// ---------------------------------------------------------------------------
// 2. Model Browser (modelbrowser)
// ---------------------------------------------------------------------------

func (m *modelWiring) handleBrowseSearch(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	sourceID := strings.TrimSpace(r.URL.Query().Get("source"))
	if sourceID == "" {
		sourceID = modelsrc.UserBuiltinSourceID
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var maxBytes int64
	if rawMax := strings.TrimSpace(r.URL.Query().Get("max_bytes")); rawMax != "" {
		v, err := strconv.ParseInt(rawMax, 10, 64)
		if err != nil || v < 0 {
			writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_max_bytes"))
			return
		}
		maxBytes = v
	}

	if _, ferr := m.egressFetcher(); ferr != nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, ferr.Error()))
		return
	}
	results, err := m.browser.Search(r.Context(), sourceID, q)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, modelbrowser.ErrUnknownSource) {
			code = http.StatusNotFound
		} else if errors.Is(err, modelsrc.ErrNoTorFetcher) || errors.Is(err, modelsrc.ErrNoDirectFetcher) {
			code = http.StatusServiceUnavailable
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	if maxBytes > 0 {
		filtered := make([]modelsrc.Result, 0, len(results))
		for _, res := range results {
			if res.SizeBytes <= maxBytes {
				filtered = append(filtered, res)
			}
		}
		results = filtered
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"notice":  modelbrowser.Notice(),
		"source":  sourceID,
		"query":   q,
		"results": results,
	})
}

func (m *modelWiring) handleBrowseDetails(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	sourceID := strings.TrimSpace(r.URL.Query().Get("source"))
	if sourceID == "" {
		sourceID = modelsrc.UserBuiltinSourceID
	}
	modelID := strings.TrimSpace(r.URL.Query().Get("model"))
	if modelID == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
		return
	}
	if _, ferr := m.egressFetcher(); ferr != nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, ferr.Error()))
		return
	}
	details, err := m.browser.Details(r.Context(), sourceID, modelID)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, modelbrowser.ErrUnknownSource) || errors.Is(err, modelsrc.ErrUserNoSuchModel) {
			code = http.StatusNotFound
		} else if errors.Is(err, modelsrc.ErrHFModelID) {
			code = http.StatusBadRequest
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	fitFiles := modelsrc.FilterFits(details.Files, m.snapshotMachines())
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"notice":          modelbrowser.Notice(),
		"source":          sourceID,
		"details":         details,
		"fitting_files":   fitFiles,
		"licence_warning": modelverify.LicenceWarning(details.Licence),
	})
}

func (m *modelWiring) handleBrowseRequest(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := m.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Source string `json:"source"`
		Model  string `json:"model"`
		File   string `json:"file"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	sourceID := strings.TrimSpace(req.Source)
	if sourceID == "" {
		sourceID = modelsrc.UserBuiltinSourceID
	}
	dlReq, err := m.browser.RequestDownload(r.Context(), sourceID, strings.TrimSpace(req.Model), strings.TrimSpace(req.File), principal)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, modelbrowser.ErrUnknownSource) || errors.Is(err, modelsrc.ErrHFNoFile) || errors.Is(err, modelsrc.ErrUserNoSuchModel) || errors.Is(err, modelsrc.ErrUserNoSuchFile) {
			code = http.StatusNotFound
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	reqHash, err := modeldl.ModelRequestHash(dlReq)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"notice":   modelbrowser.Notice(),
		"approved": false,
		"request":  dlReq,
		"hash":     reqHash,
	})
}

// ---------------------------------------------------------------------------
// 3. Model Verification (modelverify)
// ---------------------------------------------------------------------------

type verifyApprovalInput struct {
	FileSHA256     string `json:"file_sha256"`
	ApprovedUnsafe bool   `json:"approved_unsafe"`
	SignerHex      string `json:"signer_hex"`
	SignatureHex   string `json:"signature_hex"`
}

func decodeVerifyApproval(in *verifyApprovalInput) (modelverify.Approval, error) {
	if in == nil {
		return modelverify.Approval{}, nil
	}
	pub, err := hex.DecodeString(strings.TrimSpace(in.SignerHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return modelverify.Approval{}, errors.New("invalid_signer_key")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(in.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return modelverify.Approval{}, errors.New("invalid_approval_signature")
	}
	return modelverify.Approval{
		FileSHA256:     strings.TrimSpace(in.FileSHA256),
		ApprovedUnsafe: in.ApprovedUnsafe,
		Signer:         ed25519.PublicKey(pub),
		Signature:      sig,
	}, nil
}

func (m *modelWiring) handleVerify(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Path           string               `json:"path"`
		ExpectedSHA256 string               `json:"expected_sha256"`
		Licence        string               `json:"licence"`
		Approval       *verifyApprovalInput `json:"approval,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_path"))
		return
	}
	fi, err := os.Lstat(path)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusNotFound, "file_not_found"))
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		writeBenchErr(w, refuse(http.StatusBadRequest, "not_regular_file"))
		return
	}
	approval, err := decodeVerifyApproval(req.Approval)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "file_unreadable"))
		return
	}
	defer f.Close()

	var res modelverify.Result
	var verr error
	if req.Approval != nil {
		res, verr = modelverify.VerifyWith(f, strings.TrimSpace(req.ExpectedSHA256), approval)
	} else {
		res, verr = modelverify.Verify(f, strings.TrimSpace(req.ExpectedSHA256))
	}

	outcome := "verified"
	if !res.Loadable() {
		outcome = "quarantined"
	}
	m.mu.Lock()
	m.appendVerifyLogLocked(modelVerifyLogEntry{
		Path:       filepath.Base(path),
		SHA256:     res.SHA256,
		Format:     res.Format,
		Outcome:    outcome,
		Quarantine: res.Quarantine,
		Reason:     res.Reason,
	})
	m.mu.Unlock()

	status := http.StatusOK
	errMsg := ""
	if verr != nil {
		status = http.StatusUnprocessableEntity
		errMsg = verr.Error()
	}
	writeBenchJSON(w, status, map[string]any{
		"result":          res,
		"loadable":        res.Loadable(),
		"error":           errMsg,
		"licence_warning": modelverify.LicenceWarning(req.Licence),
	})
}

func (m *modelWiring) handleVerifyPostDL(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Path           string               `json:"path"`
		ExpectedSHA256 string               `json:"expected_sha256"`
		Licence        string               `json:"licence"`
		QuarantineDir  string               `json:"quarantine_dir"`
		Approval       *verifyApprovalInput `json:"approval,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	approval, err := decodeVerifyApproval(req.Approval)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	qdir := strings.TrimSpace(req.QuarantineDir)
	if qdir == "" {
		qdir = m.quarantineDir
	}
	plan := modelverify.PlanInfo{
		ExpectedSHA256: strings.TrimSpace(req.ExpectedSHA256),
		Licence:        strings.TrimSpace(req.Licence),
		QuarantineDir:  qdir,
	}
	scan := func(p string) error {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		expected := plan.ExpectedSHA256
		if expected == "" {
			sum, ok, rerr := modelverify.RecordedSHA256(p)
			if rerr == nil && ok {
				expected = sum
			}
		}
		if expected == "" {
			return nil
		}
		if req.Approval != nil {
			_, err = modelverify.VerifyWith(f, expected, approval)
			return err
		}
		_, err = modelverify.Verify(f, expected)
		return err
	}

	outcome, verr := modelverify.VerifyDownloadedTo(strings.TrimSpace(req.Path), qdir, plan, scan)

	m.mu.Lock()
	m.appendVerifyLogLocked(modelVerifyLogEntry{
		Path:       filepath.Base(strings.TrimSpace(req.Path)),
		Outcome:    string(outcome),
		Quarantine: outcome == modelverify.OutcomeQuarantined,
		Reason: func() string {
			if verr != nil {
				return verr.Error()
			}
			return ""
		}(),
	})
	m.mu.Unlock()

	status := http.StatusOK
	errMsg := ""
	if verr != nil {
		status = http.StatusUnprocessableEntity
		errMsg = verr.Error()
	}
	writeBenchJSON(w, status, map[string]any{
		"outcome":         outcome,
		"error":           errMsg,
		"licence_warning": modelverify.LicenceWarning(plan.Licence),
	})
}

func (m *modelWiring) handleVerifyRecord(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_path"))
		return
	}
	sha, exists, err := modelverify.RecordedSHA256(path)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	matches := false
	if exists {
		matches, err = modelverify.RecordMatches(path)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"recorded": exists,
		"sha256":   sha,
		"matches":  matches,
	})
}

// ---------------------------------------------------------------------------
// 4. Job Sorter (sorter)
// ---------------------------------------------------------------------------

func (m *modelWiring) handleSorterConfigGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	m.mu.Lock()
	cats := m.categories
	tree := m.subtypeTree
	counts := make(map[string]int, len(m.subtypeMap))
	for k, v := range m.subtypeMap {
		counts[k] = v
	}
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"categories":     cats,
		"subtype_tree":   tree,
		"subtype_counts": counts,
	})
}

func (m *modelWiring) handleSorterConfigSet(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Categories  *sorter.CategoryList `json:"categories,omitempty"`
		SubtypeTree *sorter.SubtypeTree  `json:"subtype_tree,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if req.Categories != nil && len(req.Categories.Categories) == 0 {
		writeBenchErr(w, refuse(http.StatusBadRequest, sorter.ErrEmptyList.Error()))
		return
	}
	m.mu.Lock()
	if req.Categories != nil {
		m.categories = *req.Categories
	}
	if req.SubtypeTree != nil {
		m.subtypeTree = *req.SubtypeTree
	}
	m.saveSorterLocked()
	cats := m.categories
	tree := m.subtypeTree
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"categories":   cats,
		"subtype_tree": tree,
	})
}

func (m *modelWiring) handleSorterSort(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ModelOutput string   `json:"model_output"`
		Override    []string `json:"override,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	cats := m.categories
	m.mu.Unlock()

	res, err := sorter.Sort(cats, req.ModelOutput, req.Override)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"result": res,
	})
}

func (m *modelWiring) handleSorterRefine(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Category    string `json:"category"`
		ModelOutput string `json:"model_output"`
		RecordCount bool   `json:"record_count"`
		MinCount    int    `json:"min_count"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	tree := m.subtypeTree
	m.mu.Unlock()

	res, err := sorter.RefineSubtype(tree, strings.TrimSpace(req.Category), req.ModelOutput)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}

	minCount := req.MinCount
	if minCount <= 0 {
		minCount = 3
	}
	count := 0
	useSubtype := false
	if res.Subtype != "" {
		m.mu.Lock()
		if req.RecordCount {
			m.subtypeCounts.Add(res.Category, res.Subtype)
			key := res.Category + "/" + res.Subtype
			m.subtypeMap[key] = m.subtypeCounts.Count(res.Category, res.Subtype)
			m.saveSorterLocked()
		}
		count = m.subtypeCounts.Count(res.Category, res.Subtype)
		useSubtype = m.subtypeCounts.UseSubtype(res.Category, res.Subtype, minCount)
		m.mu.Unlock()
	}

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"result":      res,
		"count":       count,
		"use_subtype": useSubtype,
	})
}

// ---------------------------------------------------------------------------
// 5. Sandboxed Tool Runner (runner)
// ---------------------------------------------------------------------------

func (m *modelWiring) handleRunnerProbe(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	if runtime.GOOS == "darwin" {
		path := "/usr/bin/sandbox-exec"
		_, err := os.Stat(path)
		blocked := err != nil
		blockers := []string{}
		if blocked {
			blockers = append(blockers, "sandbox-exec is not available")
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"blocked": blocked, "blockers": blockers, "bwrap_path": path, "platform": "darwin", "backend": "sandbox-exec",
		})
		return
	}
	if runtime.GOOS == "windows" {
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"blocked":    true,
			"blockers":   windowsRunnerBlockers(),
			"bwrap_path": "",
			"platform":   "windows",
		})
		return
	}
	report, err := runner.ProbeWith(m.probeFS, m.lookPath)
	if err != nil && !errors.Is(err, runner.ErrSandboxBlocked) {
		writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"blocked":    report.Blocked(),
		"blockers":   report.Blockers,
		"bwrap_path": report.BwrapPath,
		"platform":   runtime.GOOS,
	})
}

// publicRunnerConfig leaves the workspace path out of API responses when the
// sandbox is unavailable. The stored configuration itself is not changed.
func (m *modelWiring) publicRunnerConfig(cfg modelRunnerConfigFile) modelRunnerConfigFile {
	unavailable := runtime.GOOS == "windows"
	if runtime.GOOS == "darwin" {
		_, err := os.Stat("/usr/bin/sandbox-exec")
		unavailable = err != nil
	} else if !unavailable {
		report, err := runner.ProbeWith(m.probeFS, m.lookPath)
		unavailable = err != nil || report.Blocked()
	}
	if unavailable {
		cfg.WorkspaceRoot = ""
	}
	return cfg
}

func (m *modelWiring) handleRunnerConfigGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	m.mu.Lock()
	cfg := m.runnerCfg
	runs := len(m.runnerLog)
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"config":     m.publicRunnerConfig(cfg),
		"runs_count": runs,
	})
}

func (m *modelWiring) handleRunnerConfigSet(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		WorkspaceRoot       string   `json:"workspace_root"`
		AllowEnv            []string `json:"allow_env"`
		DefaultEgress       *bool    `json:"default_egress,omitempty"`
		DefaultWritableRoot *bool    `json:"default_writable_root,omitempty"`
		Sandboxed           *bool    `json:"sandboxed,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	if strings.TrimSpace(req.WorkspaceRoot) != "" {
		m.runnerCfg.WorkspaceRoot = strings.TrimSpace(req.WorkspaceRoot)
	}
	if req.AllowEnv != nil {
		m.runnerCfg.AllowEnv = append([]string(nil), req.AllowEnv...)
	}
	if req.DefaultEgress != nil {
		m.runnerCfg.DefaultEgress = *req.DefaultEgress
	}
	if req.DefaultWritableRoot != nil {
		m.runnerCfg.DefaultWritableRoot = *req.DefaultWritableRoot
	}
	if req.Sandboxed != nil {
		v := *req.Sandboxed
		m.runnerCfg.Sandboxed = &v
	}
	m.saveRunnerConfigLocked()
	cfg := m.runnerCfg
	m.mu.Unlock()

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"config": m.publicRunnerConfig(cfg),
	})
}

func (m *modelWiring) handleRunnerSandboxPreview(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Argv         []string          `json:"argv"`
		Root         string            `json:"root"`
		HomeDir      string            `json:"home_dir"`
		Egress       *bool             `json:"egress,omitempty"`
		WritableRoot *bool             `json:"writable_root,omitempty"`
		AllowEnv     []string          `json:"allow_env"`
		Env          map[string]string `json:"env"`
		Sandboxed    *bool             `json:"sandboxed,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	m.mu.Lock()
	rcfg := m.runnerCfg
	m.mu.Unlock()

	root := strings.TrimSpace(req.Root)
	if root == "" {
		root = rcfg.WorkspaceRoot
	}
	allowEnv := req.AllowEnv
	if len(allowEnv) == 0 {
		allowEnv = rcfg.AllowEnv
	}
	egress := rcfg.DefaultEgress
	if req.Egress != nil {
		egress = *req.Egress
	}
	writable := rcfg.DefaultWritableRoot
	if req.WritableRoot != nil {
		writable = *req.WritableRoot
	}
	unsandboxed := rcfg.Sandboxed != nil && !*rcfg.Sandboxed
	if req.Sandboxed != nil {
		unsandboxed = !*req.Sandboxed
	}
	if unsandboxed {
		writeBenchJSON(w, http.StatusOK, map[string]any{"argv": req.Argv, "sandboxed": false})
		return
	}
	if runtime.GOOS == "windows" {
		writeBenchErr(w, refuse(http.StatusBadRequest, string(windowsRunnerBlockers()[0])))
		return
	}
	if runtime.GOOS == "darwin" {
		argv := append([]string{"/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"}, req.Argv...)
		writeBenchJSON(w, http.StatusOK, map[string]any{"argv": argv, "platform": "darwin", "backend": "sandbox-exec"})
		return
	}
	argv, err := runner.BuildArgv(runner.SandboxConfig{
		Argv:         req.Argv,
		Root:         root,
		HomeDir:      strings.TrimSpace(req.HomeDir),
		Egress:       egress,
		WritableRoot: writable,
		AllowEnv:     allowEnv,
		Env:          req.Env,
	})
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"argv": argv,
	})
}

func (m *modelWiring) handleRunnerRun(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := m.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ID            string            `json:"id"`
		Token         uint64            `json:"token"`
		ExpectedToken *uint64           `json:"expected_token,omitempty"`
		Argv          []string          `json:"argv"`
		Env           map[string]string `json:"env"`
		Path          string            `json:"path"`
		Outputs       []string          `json:"outputs"`
		Root          string            `json:"root"`
		HomeDir       string            `json:"home_dir"`
		AllowEnv      []string          `json:"allow_env"`
		Sandbox       bool              `json:"sandbox"`
		Egress        *bool             `json:"egress,omitempty"`
		WritableRoot  *bool             `json:"writable_root,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_id"))
		return
	}

	m.mu.Lock()
	rcfg := m.runnerCfg
	launcher := m.runnerLaunch
	m.mu.Unlock()

	root := strings.TrimSpace(req.Root)
	if root == "" {
		root = rcfg.WorkspaceRoot
	}
	if root == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_workspace_root"))
		return
	}
	allowEnv := req.AllowEnv
	if len(allowEnv) == 0 {
		allowEnv = rcfg.AllowEnv
	}

	invToken := req.Token
	if req.ExpectedToken != nil {
		invToken = *req.ExpectedToken
	}

	argv := req.Argv
	if req.Sandbox {
		report, err := runner.ProbeWith(m.probeFS, m.lookPath)
		if err != nil && !errors.Is(err, runner.ErrSandboxBlocked) {
			writeBenchErr(w, refuse(http.StatusInternalServerError, err.Error()))
			return
		}
		if report.Blocked() {
			m.mu.Lock()
			m.appendRunnerLogLocked(modelRunnerLogEntry{
				ID:      id,
				Token:   req.Token,
				Sandbox: true,
				OK:      false,
				Error:   report.Err().Error(),
			})
			m.mu.Unlock()
			writeBenchErr(w, refuse(http.StatusPreconditionFailed, report.Err().Error()))
			return
		}
		egress := rcfg.DefaultEgress
		if req.Egress != nil {
			egress = *req.Egress
		}
		writable := rcfg.DefaultWritableRoot
		if req.WritableRoot != nil {
			writable = *req.WritableRoot
		}
		homeDir := strings.TrimSpace(req.HomeDir)
		if homeDir == "" {
			tmpHome, err := os.MkdirTemp("", "skein-sandbox-home-")
			if err != nil {
				writeBenchErr(w, refuse(http.StatusInternalServerError, "home_dir_failed"))
				return
			}
			defer os.RemoveAll(tmpHome)
			homeDir = tmpHome
		}
		bwrapArgv, err := runner.BuildArgv(runner.SandboxConfig{
			Argv:         req.Argv,
			Root:         root,
			HomeDir:      homeDir,
			Egress:       egress,
			WritableRoot: writable,
			AllowEnv:     allowEnv,
			Env:          req.Env,
		})
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		if len(bwrapArgv) > 0 {
			bwrapArgv[0] = report.BwrapPath
		}
		argv = bwrapArgv
	}

	inv := runner.Invocation{
		ID:      id,
		Token:   invToken,
		Argv:    argv,
		Env:     req.Env,
		Path:    req.Path,
		Outputs: req.Outputs,
	}
	rnr := runner.New(runner.Config{
		Client:   singleInvocationClient{inv: inv},
		Root:     root,
		AllowEnv: allowEnv,
		HomeDir:  strings.TrimSpace(req.HomeDir),
		Launcher: launcher,
	})
	err := rnr.Run(r.Context(), id, req.Token)

	m.mu.Lock()
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	m.appendRunnerLogLocked(modelRunnerLogEntry{
		ID:      id,
		Token:   req.Token,
		Sandbox: req.Sandbox,
		OK:      err == nil,
		Error:   errStr,
	})
	m.mu.Unlock()

	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, runner.ErrStaleToken) {
			code = http.StatusConflict
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}

	writeBenchJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      id,
		"token":   req.Token,
		"sandbox": req.Sandbox,
	})
}

func windowsRunnerBlockers() []runner.Blocker {
	return []runner.Blocker{"The tool sandbox relies on Linux isolation features that Windows does not provide, so sandboxed tool runs stay blocked on this computer."}
}
