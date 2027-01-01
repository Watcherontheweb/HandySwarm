// Model sourcing, catalog browsing, artifact verification, job sorting, and
// sandboxed tool runner wiring: mounts /v1/models/*, /v1/sorter/*, and
// /v1/runner/* on skein-node.
//
// It wires five packages into the live node process:
//   - modelsrc:     Hugging Face / user-added / torrent model source records,
//     hardware fit hints, and Tor-by-default fetch policy
//   - modelbrowser: sanitized catalog search, details with fit hints, and
//     unapproved download request construction (no auto-downloads)
//   - modelverify:  SHA-256 + format verification (GGUF/safetensors/pickle),
//     user-signed Ed25519 unsafe-format approvals, and
//     post-download quarantine + sidecar hash recording
//   - sorter:       bounded category classification and subtype refinement with
//     persisted subtype usage counts
//   - runner:       fencing-token-checked, bytecode-guarded, os.Root-confined
//     tool runner with bwrap sandbox argv builder and host probe
//
// Security boundaries:
//   - D135/D136: no model weights are bundled; the node provides no models.
//   - The server never signs on behalf of a user or node.
//   - Reads require a valid session proof-of-possession.
//   - Privileged mutations (source catalog changes, fetch/torrent policy,
//     machine inventory updates, verification actions, sorter config changes,
//     runner config and execution) require a co-owner+ human session.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/fastswitch"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/memory"
	"skeinworks/shim/internal/node/modelbrowser"
	"skeinworks/shim/internal/node/modelsrc"
	"skeinworks/shim/internal/node/runner"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/sorter"
)

const (
	modelPrefix      = "/v1/models"
	sorterPrefix     = "/v1/sorter"
	runnerPrefix     = "/v1/runner"
	modelMaxBody     = 256 << 10
	modelMaxFetch    = 4 << 20
	modelMaxLogItems = 200
)

// ---------------------------------------------------------------------------
// Persisted state shapes (under <stateDir>/models/)
// ---------------------------------------------------------------------------

type modelPolicyFile struct {
	Fetch   modelsrc.FetchPolicy     `json:"fetch"`
	Torrent modelsrc.TorrentSettings `json:"torrent"`
}

type modelSourcesFile struct {
	UserSources []modelsrc.UserSourceConfig `json:"user_sources"`
}

type modelVerifyLogEntry struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256,omitempty"`
	Format     string `json:"format,omitempty"`
	Outcome    string `json:"outcome"`
	Quarantine bool   `json:"quarantine"`
	Reason     string `json:"reason,omitempty"`
}

type modelSorterFile struct {
	Categories    sorter.CategoryList `json:"categories"`
	SubtypeTree   sorter.SubtypeTree  `json:"subtype_tree"`
	SubtypeCounts map[string]int      `json:"subtype_counts"`
}

type modelRunnerConfigFile struct {
	WorkspaceRoot       string   `json:"workspace_root"`
	AllowEnv            []string `json:"allow_env"`
	DefaultEgress       bool     `json:"default_egress"`
	DefaultWritableRoot bool     `json:"default_writable_root"`
	Sandboxed           *bool    `json:"sandboxed,omitempty"`
}

type modelRunnerLogEntry struct {
	ID      string `json:"id"`
	Token   uint64 `json:"token"`
	Sandbox bool   `json:"sandbox"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// ---------------------------------------------------------------------------
// Fetcher and source adapters
// ---------------------------------------------------------------------------

// httpDirectFetcher performs direct HTTP GET requests when the admin has
// explicitly signed a direct-fetch policy override.
type httpDirectFetcher struct {
	client *http.Client
}

func newHTTPDirectFetcher() *httpDirectFetcher {
	return &httpDirectFetcher{
		client: &http.Client{Timeout: 20 * time.Second},
	}
}

func (f *httpDirectFetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("modelsrc: upstream status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, modelMaxFetch+1))
	if err != nil {
		return nil, err
	}
	if len(body) > modelMaxFetch {
		return nil, errors.New("modelsrc: upstream reply exceeded size cap")
	}
	return body, nil
}

// policyHFAdapter routes HFSource fetches through modelsrc.WrapFetcher so
// Tor-by-default and signed-direct policy are always enforced.
type policyHFAdapter struct {
	mw *modelWiring
}

func (a policyHFAdapter) Get(ctx context.Context, rawURL string, _ map[string]string) ([]byte, error) {
	ef, err := a.mw.egressFetcher()
	if err != nil {
		return nil, err
	}
	return ef.Fetch(ctx, rawURL)
}

// policyListAdapter routes UserSource list fetches through modelsrc.WrapFetcher.
type policyListAdapter struct {
	mw *modelWiring
}

func (a policyListAdapter) Fetch(ctx context.Context, listURL string) ([]byte, error) {
	ef, err := a.mw.egressFetcher()
	if err != nil {
		return nil, err
	}
	return ef.Fetch(ctx, listURL)
}

// userSourceAdapter adapts *modelsrc.UserSource to modelsrc.Source so
// modelbrowser.Browser can search, inspect, and plan downloads across both
// bundled and user-added sources uniformly.
type userSourceAdapter struct {
	src *modelsrc.UserSource
}

func (a userSourceAdapter) ID() string { return a.src.ID() }

func (a userSourceAdapter) Search(ctx context.Context, q modelsrc.Query) ([]modelsrc.Result, error) {
	ms, err := a.src.Search(ctx, q.Text)
	if err != nil {
		return nil, err
	}
	out := make([]modelsrc.Result, 0, len(ms))
	for _, m := range ms {
		var total int64
		for _, f := range m.Files {
			total += f.Size
		}
		out = append(out, modelsrc.Result{
			ModelID:   m.ID,
			Name:      m.ID,
			Summary:   m.Card,
			SizeBytes: total,
		})
	}
	return out, nil
}

func (a userSourceAdapter) Details(ctx context.Context, modelID string) (modelsrc.Details, error) {
	m, err := a.src.Details(ctx, modelID)
	if err != nil {
		return modelsrc.Details{}, err
	}
	files := make([]modelsrc.File, 0, len(m.Files))
	for _, f := range m.Files {
		files = append(files, modelsrc.File{
			Name:      f.Name,
			SizeBytes: f.Size,
			SHA256:    f.SHA256,
		})
	}
	return modelsrc.Details{
		ModelID: m.ID,
		Card:    m.Card,
		Files:   files,
		Licence: m.Licence,
	}, nil
}

func (a userSourceAdapter) Plan(ctx context.Context, modelID, file string) (modelsrc.Plan, error) {
	p, err := a.src.Plan(ctx, modelID, file)
	if err != nil {
		return modelsrc.Plan{}, err
	}
	return modelsrc.Plan{
		URL:            p.URL,
		SizeBytes:      p.Size,
		ExpectedSHA256: p.SHA256,
		Unverified:     p.SHA256 == "",
	}, nil
}

// singleInvocationClient feeds one invocation to runner.Runner.Run.
type singleInvocationClient struct {
	inv runner.Invocation
}

func (c singleInvocationClient) Pull(_ context.Context, id string, _ uint64) (runner.Invocation, error) {
	if c.inv.ID != id {
		return runner.Invocation{}, errors.New("runner: unknown invocation id")
	}
	return c.inv, nil
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

type modelWiring struct {
	state         func() *fold.State
	sess          gate89Session
	engineStore   *engines.Store
	memoryStore   *memory.Store
	frontmanStore *frontman.Store

	setupMu           sync.Mutex
	setupLoaded       bool
	setupProfile      setupProfile
	setupBench        *benchWiring
	setupTrain        *trainWiring
	setupAssistantOff bool
	dir               string
	quarantineDir     string
	torFetcher        modelsrc.EgressFetcher
	directFetcher     modelsrc.EgressFetcher
	torrentEngine     modelsrc.Engine
	runnerLaunch      runner.Launcher
	probeFS           fs.FS
	lookPath          func(string) (string, error)

	mu              sync.Mutex
	userReg         *modelsrc.Registry // tracks user sources via modelsrc.AddUserSource/RemoveUserSource
	userSources     map[string]*modelsrc.UserSource
	hfSource        modelsrc.Source
	browser         *modelbrowser.Browser
	fetchPolicy     modelsrc.FetchPolicy
	torrentSettings modelsrc.TorrentSettings
	machines        []inventory.Record
	verifyLog       []modelVerifyLogEntry

	categories    sorter.CategoryList
	subtypeTree   sorter.SubtypeTree
	subtypeCounts *sorter.SubtypeCounts
	subtypeMap    map[string]int

	runnerCfg modelRunnerConfigFile
	runnerLog []modelRunnerLogEntry

	fastSwitch *fastswitch.Detector
	modelFlow  *modelFlow
}

type modelConfig struct {
	Dir           string
	State         func() *fold.State
	Sess          gate89Session
	TorFetcher    modelsrc.EgressFetcher
	DirectFetcher modelsrc.EgressFetcher
	TorrentEngine modelsrc.Engine
	RunnerLaunch  runner.Launcher
	ProbeFS       fs.FS
	LookPath      func(string) (string, error)
}

func defaultCategories() sorter.CategoryList {
	return sorter.CategoryList{
		Version: "v1",
		Categories: []string{
			"chat",
			"coding",
			"writing",
			"research",
			"planning",
			"math",
			"vision",
		},
	}
}

func defaultSubtypeTree() sorter.SubtypeTree {
	return sorter.SubtypeTree{
		Version: "v1",
		Subtypes: map[string][]string{
			"coding":   {"bugfix", "refactor", "test", "review"},
			"writing":  {"draft", "edit", "summary"},
			"research": {"lookup", "compare", "extract"},
			"planning": {"schedule", "checklist", "estimate"},
		},
	}
}

func registerModels(p *nodeProc, stateDir string) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount model routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "models")
	}
	mw, err := openModelWiring(modelConfig{
		Dir:           dir,
		State:         p.committer.State,
		Sess:          &nodePending{state: p.committer.State, signIns: p.signIns},
		DirectFetcher: newHTTPDirectFetcher(),
	})
	if err != nil {
		return err
	}
	for _, prefix := range []string{modelPrefix, sorterPrefix, runnerPrefix, memoryPrefix, frontmanPrefix, setupPrefix} {
		if err := api.Mount(p.api, prefix, mw); err != nil {
			return err
		}
	}
	p.models = mw
	mw.flow().p = p
	mw.setupBench = p.bench
	mw.setupTrain = p.training
	if p.bench != nil && mw.engineStore != nil {
		p.bench.engineModels = mw.discoverEngineModels
	}
	if p.turns != nil && p.turns.svc != nil {
		p.turns.svc.attachRuntimeStores(mw.engineStore, mw.memoryStore, mw.frontmanStore)
		p.turns.svc.modelsDir = mw.dir
	}
	return nil
}

func openModelWiring(cfg modelConfig) (*modelWiring, error) {
	probeFS := cfg.ProbeFS
	if probeFS == nil {
		probeFS = os.DirFS("/")
	}
	lookPath := cfg.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	quarantineDir := ""
	defaultWorkspace := ""
	if cfg.Dir != "" {
		quarantineDir = filepath.Join(cfg.Dir, "quarantine")
		defaultWorkspace = filepath.Join(cfg.Dir, "workspace")
	}

	mw := &modelWiring{
		state:         cfg.State,
		sess:          cfg.Sess,
		dir:           cfg.Dir,
		quarantineDir: quarantineDir,
		torFetcher:    cfg.TorFetcher,
		directFetcher: cfg.DirectFetcher,
		torrentEngine: cfg.TorrentEngine,
		runnerLaunch:  cfg.RunnerLaunch,
		probeFS:       probeFS,
		lookPath:      lookPath,

		userReg:       modelsrc.NewRegistry(),
		userSources:   map[string]*modelsrc.UserSource{},
		fetchPolicy:   modelsrc.DefaultFetchPolicy(),
		categories:    defaultCategories(),
		subtypeTree:   defaultSubtypeTree(),
		subtypeCounts: sorter.NewSubtypeCounts(),
		subtypeMap:    map[string]int{},
		runnerCfg: modelRunnerConfigFile{
			WorkspaceRoot: defaultWorkspace,
			AllowEnv:      []string{},
		},
	}

	mw.hfSource = modelsrc.Wrap(modelsrc.NewHFSource(policyHFAdapter{mw: mw}, ""))
	mw.browser = &modelbrowser.Browser{
		Machines: mw.snapshotMachines,
	}

	if mw.dir != "" {
		if err := os.MkdirAll(mw.dir, 0o700); err != nil {
			return nil, fmt.Errorf("skein-node: models state directory: %w", err)
		}
		if err := os.MkdirAll(mw.quarantineDir, 0o700); err != nil {
			return nil, fmt.Errorf("skein-node: quarantine directory: %w", err)
		}
		if err := os.MkdirAll(defaultWorkspace, 0o700); err != nil {
			return nil, fmt.Errorf("skein-node: runner workspace directory: %w", err)
		}
		mw.load()
	}
	mw.fastSwitch = fastswitch.New(filepath.Join(cfg.Dir, "fast-switch.json"))

	es, err := openEngineStore(cfg.Dir)
	if err != nil {
		return nil, err
	}
	mw.engineStore = es
	ms, err := openMemoryStore(cfg.Dir)
	if err != nil {
		return nil, err
	}
	mw.memoryStore = ms
	fs, err := openFrontmanStore(cfg.Dir)
	if err != nil {
		return nil, err
	}
	mw.frontmanStore = fs

	mw.rebuildBrowserRegistryLocked()
	return mw, nil
}

func (m *modelWiring) Close() {
	modelFlowInit.Lock()
	f := m.modelFlow
	modelFlowInit.Unlock()
	if f != nil {
		f.close()
	}
}

func (m *modelWiring) egressFetcher() (modelsrc.EgressFetcher, error) {
	m.mu.Lock()
	pol := m.fetchPolicy
	tor := m.torFetcher
	direct := m.directFetcher
	m.mu.Unlock()
	return modelsrc.WrapFetcher(pol, tor, direct)
}

func (m *modelWiring) snapshotMachines() []inventory.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]inventory.Record, len(m.machines))
	copy(out, m.machines)
	return out
}

func (m *modelWiring) rebuildBrowserRegistryLocked() {
	reg := modelsrc.NewRegistry()
	_ = reg.Register(m.hfSource)
	ids := make([]string, 0, len(m.userSources))
	for id := range m.userSources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		us := m.userSources[id]
		us.SetDecentralized(m.torrentSettings.Enabled)
		_ = reg.Register(modelsrc.Wrap(userSourceAdapter{src: us}))
	}
	m.browser.Registry = reg
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

func (m *modelWiring) load() {
	var pol modelPolicyFile
	if benchReadJSON(filepath.Join(m.dir, "policy.json"), &pol) {
		m.fetchPolicy = pol.Fetch
		m.torrentSettings = pol.Torrent
	}
	var srcs modelSourcesFile
	if benchReadJSON(filepath.Join(m.dir, "sources.json"), &srcs) {
		for _, cfg := range srcs.UserSources {
			us, err := modelsrc.AddUserSource(m.userReg, cfg, policyListAdapter{mw: m})
			if err == nil {
				m.userSources[cfg.ID] = us
			}
		}
	}
	var machines []inventory.Record
	if benchReadJSON(filepath.Join(m.dir, "machines.json"), &machines) {
		m.machines = machines
	}
	var vlog []modelVerifyLogEntry
	if benchReadJSON(filepath.Join(m.dir, "verify_log.json"), &vlog) {
		m.verifyLog = vlog
	}
	var sf modelSorterFile
	if benchReadJSON(filepath.Join(m.dir, "sorter.json"), &sf) {
		if len(sf.Categories.Categories) > 0 {
			m.categories = sf.Categories
		}
		if len(sf.SubtypeTree.Subtypes) > 0 {
			m.subtypeTree = sf.SubtypeTree
		}
		for k, n := range sf.SubtypeCounts {
			parts := strings.SplitN(k, "/", 2)
			if len(parts) == 2 && n > 0 {
				for i := 0; i < n; i++ {
					m.subtypeCounts.Add(parts[0], parts[1])
				}
				m.subtypeMap[k] = n
			}
		}
	}
	var rc modelRunnerConfigFile
	if benchReadJSON(filepath.Join(m.dir, "runner.json"), &rc) {
		if strings.TrimSpace(rc.WorkspaceRoot) != "" {
			m.runnerCfg.WorkspaceRoot = rc.WorkspaceRoot
		}
		if rc.AllowEnv != nil {
			m.runnerCfg.AllowEnv = rc.AllowEnv
		}
		m.runnerCfg.DefaultEgress = rc.DefaultEgress
		m.runnerCfg.DefaultWritableRoot = rc.DefaultWritableRoot
		if rc.Sandboxed != nil {
			v := *rc.Sandboxed
			m.runnerCfg.Sandboxed = &v
		}
	}
	var rlog []modelRunnerLogEntry
	if benchReadJSON(filepath.Join(m.dir, "runner_log.json"), &rlog) {
		m.runnerLog = rlog
	}
}

func (m *modelWiring) saveJSON(name string, v any) {
	if m.dir == "" {
		return
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return
	}
	_ = benchWriteAtomic(filepath.Join(m.dir, name), append(raw, '\n'))
}

func (m *modelWiring) savePolicyLocked() {
	m.saveJSON("policy.json", modelPolicyFile{
		Fetch:   m.fetchPolicy,
		Torrent: m.torrentSettings,
	})
}

func (m *modelWiring) saveSourcesLocked() {
	m.saveJSON("sources.json", modelSourcesFile{
		UserSources: modelsrc.AddedUserSources(m.userReg),
	})
}

func (m *modelWiring) saveMachinesLocked() {
	m.saveJSON("machines.json", m.machines)
}

func (m *modelWiring) appendVerifyLogLocked(e modelVerifyLogEntry) {
	m.verifyLog = append(m.verifyLog, e)
	if len(m.verifyLog) > modelMaxLogItems {
		m.verifyLog = m.verifyLog[len(m.verifyLog)-modelMaxLogItems:]
	}
	m.saveJSON("verify_log.json", m.verifyLog)
}

func (m *modelWiring) saveSorterLocked() {
	m.saveJSON("sorter.json", modelSorterFile{
		Categories:    m.categories,
		SubtypeTree:   m.subtypeTree,
		SubtypeCounts: m.subtypeMap,
	})
}

func (m *modelWiring) saveRunnerConfigLocked() {
	m.saveJSON("runner.json", m.runnerCfg)
}

func (m *modelWiring) appendRunnerLogLocked(e modelRunnerLogEntry) {
	m.runnerLog = append(m.runnerLog, e)
	if len(m.runnerLog) > modelMaxLogItems {
		m.runnerLog = m.runnerLog[len(m.runnerLog)-modelMaxLogItems:]
	}
	m.saveJSON("runner_log.json", m.runnerLog)
}

// ---------------------------------------------------------------------------
// Auth & role checks (same PoP + co-owner+ human admin boundary as household)
// ---------------------------------------------------------------------------

func (m *modelWiring) stateOf() *fold.State {
	if m.state == nil {
		return nil
	}
	return m.state()
}

func (m *modelWiring) isAdmin(principal string) bool {
	st := m.stateOf()
	if st == nil {
		return false
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return false
	}
	r := rankOf(st, principal)
	return r != "" && fold.RankAtLeast(r, fold.RankCoOwner)
}

func (m *modelWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if m.sess == nil {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := m.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := m.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (m *modelWiring) readRoute(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", false
	}
	if p, ok := guiBridgePrincipal(r); ok {
		return p, true
	}
	p, err := m.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(benchSessionHeader)),
		strings.TrimSpace(r.Header.Get(benchNonceHeader)),
		strings.TrimSpace(r.Header.Get(benchSigHeader)))
	if err != nil {
		writeBenchErr(w, err)
		return "", false
	}
	return p, true
}

func (m *modelWiring) authPostRoute(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, modelMaxBody+1))
	if err != nil || len(raw) > modelMaxBody {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return "", nil, false
	}
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, raw, true
	}
	sid := strings.TrimSpace(r.Header.Get(benchSessionHeader))
	nonce := strings.TrimSpace(r.Header.Get(benchNonceHeader))
	sigB64 := strings.TrimSpace(r.Header.Get(benchSigHeader))
	if sid == "" && nonce == "" && sigB64 == "" && len(bytes.TrimSpace(raw)) > 0 {
		var env struct {
			Session string `json:"session"`
			Nonce   string `json:"nonce"`
			Sig     string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return "", nil, false
		}
		sid, nonce, sigB64 = env.Session, env.Nonce, env.Sig
	}
	principal, err := m.verifyPoPValues(r.Method, r.URL.Path, sid, nonce, sigB64)
	if err != nil {
		writeBenchErr(w, err)
		return "", nil, false
	}
	return principal, raw, true
}

func (m *modelWiring) adminRoute(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	principal, raw, ok := m.authPostRoute(w, r)
	if !ok {
		return "", nil, false
	}
	if !m.isAdmin(principal) {
		writeBenchErr(w, refuse(http.StatusForbidden, "not_admin"))
		return "", nil, false
	}
	return principal, raw, true
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

func (m *modelWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if m.serveCloudSetup(w, r) {
		return
	}
	if m.serveModelFind(w, r) {
		return
	}
	if m.serveModelFlow(w, r) {
		return
	}
	if m.serveModelScan(w, r) {
		return
	}
	switch p {
	case modelPrefix + "/status":
		m.handleStatus(w, r)
	case fastSwitchPath:
		m.handleFastSwitch(w, r)
	case enginesPath:
		m.handleEnginesList(w, r)
	case enginesConfigPath:
		m.handleEnginesConfig(w, r)
	case enginesDiscoverPath:
		m.handleEnginesDiscover(w, r)
	case enginesModelsPath:
		m.handleEnginesModels(w, r)
	case enginesChatPath:
		m.handleEnginesChat(w, r)
	case enginesCustomPath:
		m.handleEnginesCustom(w, r)
	case enginesCustomRmPath:
		m.handleEnginesCustomRemove(w, r)
	case memoryConfigPath:
		m.handleMemoryConfig(w, r)
	case memoryTestPath:
		m.handleMemoryTest(w, r)
	case frontmanConfigPath:
		m.handleFrontmanConfig(w, r)
	case frontmanPrefix + "/capability-setup/plan":
		m.handleCapabilitySetupPlan(w, r)
	case frontmanPrefix + "/capability-setup/apply":
		m.handleCapabilitySetupApply(w, r)
	case frontmanRoutePath:
		m.handleFrontmanRoute(w, r)
	case setupWizardPath:
		m.handleSetupWizard(w, r)
	case setupPathPath:
		m.handleSetupPath(w, r)
	case setupInterviewPath:
		m.handleSetupInterview(w, r)
	case setupPreviewPath:
		m.handleSetupPreview(w, r)
	case setupApplyPath:
		m.handleSetupApply(w, r)
	case modelPrefix + "/sources":
		m.handleSourcesList(w, r)
	case modelPrefix + "/sources/add":
		m.handleSourcesAdd(w, r)
	case modelPrefix + "/sources/remove":
		m.handleSourcesRemove(w, r)
	case modelPrefix + "/policy":
		m.handlePolicyGet(w, r)
	case modelPrefix + "/policy/fetch":
		m.handlePolicyFetch(w, r)
	case modelPrefix + "/policy/torrent":
		m.handlePolicyTorrent(w, r)
	case modelPrefix + "/torrent/start":
		m.handleTorrentStart(w, r)
	case modelPrefix + "/machines":
		if r.Method == http.MethodGet {
			m.handleMachinesGet(w, r)
		} else {
			m.handleMachinesSet(w, r)
		}
	case modelPrefix + "/browse/search":
		m.handleBrowseSearch(w, r)
	case modelPrefix + "/browse/details":
		m.handleBrowseDetails(w, r)
	case modelPrefix + "/browse/request":
		m.handleBrowseRequest(w, r)
	case modelPrefix + "/verify":
		m.handleVerify(w, r)
	case modelPrefix + "/verify/postdl":
		m.handleVerifyPostDL(w, r)
	case modelPrefix + "/verify/record":
		m.handleVerifyRecord(w, r)
	case sorterPrefix + "/config":
		if r.Method == http.MethodGet {
			m.handleSorterConfigGet(w, r)
		} else {
			m.handleSorterConfigSet(w, r)
		}
	case sorterPrefix + "/sort":
		m.handleSorterSort(w, r)
	case sorterPrefix + "/refine":
		m.handleSorterRefine(w, r)
	case runnerPrefix + "/probe":
		m.handleRunnerProbe(w, r)
	case runnerPrefix + "/config":
		if r.Method == http.MethodGet {
			m.handleRunnerConfigGet(w, r)
		} else {
			m.handleRunnerConfigSet(w, r)
		}
	case runnerPrefix + "/sandbox/preview":
		m.handleRunnerSandboxPreview(w, r)
	case runnerPrefix + "/run":
		m.handleRunnerRun(w, r)
	default:
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}
