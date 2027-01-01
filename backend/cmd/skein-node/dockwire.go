package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/dock/hermes"
	"skeinworks/shim/internal/node/dock/openclaw"
	"skeinworks/shim/internal/node/dockproc"
)

type dockOSFS struct{}

func (dockOSFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }
func (dockOSFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return os.WriteFile(name, data, perm)
}
func (dockOSFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }

type dockDefaultTransport struct{}

func (dockDefaultTransport) RoundTrip(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("dock: no agent gateway transport is connected")
}

// dockDefaultRouter is the fail-closed default router for the OpenAI-compatible
// model endpoint when no external planner/router is wired yet.
type dockDefaultRouter struct{}

func (dockDefaultRouter) Route(context.Context, dock.CompletionRequest) (dock.CompletionResponse, error) {
	return dock.CompletionResponse{}, &dock.PolicyRefusal{Rule: "no_model_router"}
}

func (dockDefaultRouter) Models(context.Context, string) ([]dock.ModelInfo, error) {
	return []dock.ModelInfo{}, nil
}

// dockDefaultPolicy is fail-closed: every tool call is refused unless a signed
// policy proxy lifts it, and no tools are granted by default.
type dockDefaultPolicy struct{}

func (dockDefaultPolicy) Decide(context.Context, string, dock.ToolAction) dock.ToolDecision {
	return dock.ToolDecision{Allow: false, Reason: "default deny: no tool policy grant"}
}

func (dockDefaultPolicy) Granted(string) []string { return nil }

type dockDefaultSource struct{}

func (dockDefaultSource) Tools(string) []dock.MCPTool { return nil }

type dockDefaultRunner struct{}

func (dockDefaultRunner) RunTool(context.Context, string, string, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("dock: no tool runner is configured")
}

// dockNoopNativeUIAdmin refuses all native UI changes by default.
type dockNoopNativeUIAdmin struct{}

func (dockNoopNativeUIAdmin) IsAdmin(string) bool { return false }

// dockMemNativeUIJournal records native UI audit events in memory (no content).
type dockMemNativeUIJournal struct {
	mu      sync.Mutex
	entries []dock.NativeUIAudit
}

func (j *dockMemNativeUIJournal) Append(a dock.NativeUIAudit) error {
	j.mu.Lock()
	j.entries = append(j.entries, a)
	j.mu.Unlock()
	return nil
}

// dockAdapterInfo describes an installed agent adapter available to spawn.
type dockAdapterInfo struct {
	AdapterType string `json:"adapter_type"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// dockWiring holds the node's agent-docking control plane (instance manager,
// mode switch, model pinning), optional loopback listeners, per-agent bearer
// token store, and Hermes/OpenClaw baseline adapters.
// Native UIs and agent messaging are off by default.
type dockWiring struct {
	tokens       *dock.TokenStore
	instances    *dock.InstanceManager
	installer    *dock.InstallManager
	customAgents *dock.CustomAgentStore
	arbiter      *dock.SlotArbiter
	baseRoute    dock.Router

	mu          sync.RWMutex
	agentTokens map[string]string // in-memory per-agent tokens; never logged

	modelLn      net.Listener
	modelSrv     *http.Server
	modelHandler http.Handler

	mcpLn      net.Listener
	mcpSrv     *http.Server
	mcpGateway *dock.Gateway
	mcpHandler http.Handler

	nativeUI        *dock.NativeUIPanel
	hermes          *hermes.Adapter
	openclaw        *openclaw.Adapter
	harnessProfiles map[string]*dock.HarnessSetup
	modelsProvider  func() []string

	supervisor *dockproc.OSSupervisor
	proc       *nodeProc

	lookupStore *lookupGrantStore // saved sandbox lookup grants (survive restarts)
}

func (d *dockWiring) ModelAddr() string {
	if d == nil || d.modelLn == nil {
		return ""
	}
	return d.modelLn.Addr().String()
}

func (d *dockWiring) MCPAddr() string {
	if d == nil || d.mcpLn == nil {
		return ""
	}
	return d.mcpLn.Addr().String()
}

func (d *dockWiring) Tokens() *dock.TokenStore {
	if d == nil {
		return nil
	}
	return d.tokens
}

// Instances returns the dock InstanceManager for multi-agent concurrency.
func (d *dockWiring) Instances() *dock.InstanceManager {
	if d == nil {
		return nil
	}
	return d.instances
}

// TokenFor returns the issued per-agent bearer token for an agent or instance
// ID. Tokens are never logged or written to stdout.
func (d *dockWiring) TokenFor(agentID string) (string, bool) {
	if d == nil {
		return "", false
	}
	if d.instances != nil {
		if tok, ok := d.instances.TokenFor(agentID); ok {
			return tok, true
		}
	}
	d.mu.RLock()
	tok, ok := d.agentTokens[agentID]
	d.mu.RUnlock()
	return tok, ok
}

func (d *dockWiring) Close() {
	if d == nil {
		return
	}
	if d.lookupStore != nil {
		_ = d.lookupStore.Close()
		d.lookupStore = nil
	}
	if d.instances != nil {
		d.instances.CloseSupervisor()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if d.modelSrv != nil {
		_ = d.modelSrv.Shutdown(ctx)
	}
	if d.modelLn != nil {
		_ = d.modelLn.Close()
	}
	if d.mcpSrv != nil {
		_ = d.mcpSrv.Shutdown(ctx)
	}
	if d.mcpLn != nil {
		_ = d.mcpLn.Close()
	}
}

func parseDockAgents(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{hermes.AdapterID, openclaw.ProviderID, "opencode"}
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		id := strings.TrimSpace(part)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// registerDock wires the agent-docking control plane (/v1/dock/*), per-instance
// model pinning manager, and optional loopback model/MCP listeners.
// Non-loopback addresses are refused. Native UIs and messaging are off by
// default.
func registerDock(p *nodeProc, o serveOpts) error {
	return registerDockWith(p, o, dockDefaultRouter{}, dockDefaultPolicy{}, dockDefaultSource{}, dockDefaultRunner{})
}

func registerDockWith(p *nodeProc, o serveOpts, router dock.Router, pol dock.ToolPolicy, src dock.ToolSource, runner dock.ToolRunner) error {
	if o.dockModelListen != "" {
		if err := dock.CheckMCPLoopback(o.dockModelListen); err != nil {
			return err
		}
	}
	if o.dockMCPListen != "" {
		if err := dock.CheckMCPLoopback(o.dockMCPListen); err != nil {
			return err
		}
	}

	tokens := dock.NewTokenStore()
	agentTokens := map[string]string{}
	agents := parseDockAgents(o.dockAgents)
	for _, id := range agents {
		tok, err := tokens.Issue(id)
		if err != nil {
			return err
		}
		agentTokens[id] = tok
	}

	nativeUI, err := dock.NewNativeUIPanel(dockNoopNativeUIAdmin{}, &dockMemNativeUIJournal{}, "127.0.0.1:18790")
	if err != nil {
		return err
	}

	arbiter := dock.NewSlotArbiter(nil)
	var statePath, sandboxRoot string
	if strings.TrimSpace(o.state) != "" {
		statePath = filepath.Join(o.state, "dock", "instances.json")
		sandboxRoot = filepath.Join(o.state, "dock", "sandboxes")
	}
	instMgr, err := dock.NewInstanceManager(dock.InstanceManagerConfig{
		Tokens:      tokens,
		Arbiter:     arbiter,
		SandboxRoot: sandboxRoot,
		StatePath:   statePath,
	})
	if err != nil {
		return err
	}
	sup := dockproc.NewOSSupervisor(sandboxRoot)
	if v := strings.TrimSpace(os.Getenv("SKEIN_DOCK_BWRAP")); v != "" {
		// Test hook: point the sandbox at another bwrap, or "-" to simulate a missing one.
		sup.BwrapOverride = v
	}
	var installRoot, installStatePath string
	if strings.TrimSpace(o.state) != "" {
		installRoot = filepath.Join(o.state, "dock", "adapters")
		installStatePath = filepath.Join(o.state, "dock", "installs.json")
	}
	installMgr, err := dock.NewInstallManager(dock.InstallManagerConfig{
		InstallRoot: installRoot,
		StatePath:   installStatePath,
	})
	if err != nil {
		return err
	}

	w := &dockWiring{
		tokens:      tokens,
		instances:   instMgr,
		installer:   installMgr,
		arbiter:     arbiter,
		baseRoute:   router,
		agentTokens: agentTokens,
		nativeUI:    nativeUI,
		modelsProvider: func() []string {
			return collectAvailableDockModels(p, router, arbiter)
		},
	}
	var customAgentsPath string
	if strings.TrimSpace(o.state) != "" {
		customAgentsPath = filepath.Join(o.state, "dock", "custom-agents.json")
	}
	customStore, err := dock.NewCustomAgentStore(dock.CustomAgentStoreConfig{
		StatePath: customAgentsPath,
		ModelEndpointProvider: func() string {
			if addr := w.ModelAddr(); addr != "" {
				return "http://" + addr + "/v1"
			}
			return ""
		},
		MCPGatewayProvider: func() string {
			if addr := w.MCPAddr(); addr != "" {
				return "http://" + addr
			}
			return ""
		},
	})
	if err != nil {
		return err
	}
	w.customAgents = customStore
	ok := false
	defer func() {
		if !ok {
			w.Close()
		}
	}()

	if o.dockModelListen != "" {
		pinningRouter := dock.NewPinningRouter(router, instMgr)
		mh, err := dock.NewModelEndpoint(dock.ModelEndpointConfig{
			Router: pinningRouter,
			Tokens: tokens,
		})
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", o.dockModelListen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: mh, ReadHeaderTimeout: 10 * time.Second}
		w.modelHandler = mh
		w.modelLn = ln
		w.modelSrv = srv
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return
			}
		}()
	}

	if o.dockMCPListen != "" {
		gw, err := dock.NewGateway(dock.GatewayConfig{
			Policy: pol,
			Source: src,
			Runner: runner,
		})
		if err != nil {
			return err
		}
		mcph, err := dock.NewMCPHandler(dock.MCPHandlerConfig{
			Gateway: gw,
			Tokens:  tokens,
		})
		if err != nil {
			return err
		}
		ln, err := dock.ListenMCP(o.dockMCPListen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: mcph, ReadHeaderTimeout: 10 * time.Second}
		w.mcpGateway = gw
		w.mcpHandler = mcph
		w.mcpLn = ln
		w.mcpSrv = srv
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return
			}
		}()
	}

	// Wire Hermes & OpenClaw baseline adapter hooks over loopback with native
	// UIs off by default and messaging off by default.
	swarmURL := "http://127.0.0.1:0"
	if addr := w.ModelAddr(); addr != "" {
		swarmURL = "http://" + addr
	}
	hAdapter, err := hermes.New(hermes.Config{
		FS:            dockOSFS{},
		Transport:     dockDefaultTransport{},
		SwarmEndpoint: swarmURL,
		Token: func(agent string) (string, error) {
			tok, exists := w.TokenFor(agent)
			if !exists {
				return "", errors.New("dock: unknown agent token")
			}
			return tok, nil
		},
		NativeUIOn: func(agent string) bool {
			return w.nativeUI.Setting(agent).Enabled
		},
	})
	if err != nil {
		return err
	}
	w.hermes = hAdapter

	gwAddr := "127.0.0.1:18789"
	if addr := w.MCPAddr(); addr != "" {
		gwAddr = addr
	}
	ocAdapter, err := openclaw.New(openclaw.Options{
		Config: openclaw.Config{
			AgentID:          openclaw.ProviderID,
			Binary:           "openclaw",
			GatewayAddr:      gwAddr,
			ChatMode:         openclaw.ChatGateway,
			UIKit:            openclaw.UIControl,
			UIAddr:           "127.0.0.1:18791",
			MessagingEnabled: false, // messaging off by default
			WorkRoot:         filepath.Join(o.state, "dock", "openclaw"),
		},
		Reported: openclaw.ProtocolInfo{
			Protocol: openclaw.ChatGateway,
			Version:  "1",
		},
	})
	if err != nil {
		return err
	}
	w.openclaw = ocAdapter

	if err := w.initHarnessProfiles(); err != nil {
		return err
	}
	if p.api != nil {
		if err := api.Mount(p.api, dockAPIPrefix, http.HandlerFunc(w.serveDockHTTP)); err != nil {
			return err
		}
	}

	w.supervisor = sup
	sup.ModelAddr = w.ModelAddr
	sup.LookupAllowed = w.lookupGranted
	sup.LookupAddr = w.lookupAddr
	sup.ToolsAddr = w.MCPAddr
	w.proc = p
	w.openLookupGrants(strings.TrimSpace(o.state))
	instMgr.SetSupervisor(sup, w.resolveAgentCommand)
	p.dock = w
	ok = true
	return nil
}

const (
	dockAPIPrefix     = "/v1/dock"
	dockHarnessPrefix = "/v1/dock/harness"
)

func collectAvailableDockModels(p *nodeProc, router dock.Router, arbiter *dock.SlotArbiter) []string {
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" {
			seen[id] = true
		}
	}
	if router != nil {
		if list, err := router.Models(context.Background(), ""); err == nil {
			for _, m := range list {
				add(m.ID)
			}
		}
	}
	if arbiter != nil {
		for _, s := range arbiter.Snapshot() {
			add(s.ModelID)
		}
	}
	if p != nil && p.swarm != nil && p.swarm.lifecycle != nil {
		st := p.swarm.lifecycle.Status()
		for _, prof := range st.Profiles {
			add(prof.WorkerID)
		}
		for _, run := range st.RunningModels {
			add(run.WorkerID)
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func defaultDockAdapters() []dockAdapterInfo {
	return []dockAdapterInfo{
		{
			AdapterType: hermes.AdapterID,
			Label:       "Hermes",
			Description: "Headless Hermes agent docked over loopback swarm endpoint.",
		},
		{
			AdapterType: openclaw.ProviderID,
			Label:       "OpenClaw",
			Description: "Headless OpenClaw agent docked over loopback MCP gateway.",
		},
		{
			AdapterType: "opencode",
			Label:       "OpenCode",
			Description: "Headless OpenCode agent docked over loopback swarm endpoint.",
		},
	}
}

func (d *dockWiring) initHarnessProfiles() error {
	hooks := dock.DefaultEnforcedHooks()
	defaults := []struct {
		key   string
		label string
		sug   dock.PromptSuggestions
	}{
		{
			key:   "default",
			label: "dock-default-v1",
			sug: dock.PromptSuggestions{
				Instructions: "Operate under node-enforced runtime hooks; never fabricate evidence.",
				ToolNotes:    map[string]string{"policy": "all tool calls pass through node policy proxy"},
			},
		},
		{
			key:   "hermes",
			label: "hermes-baseline-v1",
			sug: dock.PromptSuggestions{
				Instructions: "Docked Hermes adapter using loopback swarm model endpoint.",
				ToolNotes:    map[string]string{"native_ui": "disabled by default"},
			},
		},
		{
			key:   "openclaw",
			label: "openclaw-baseline-v1",
			sug: dock.PromptSuggestions{
				Instructions: "Docked OpenClaw adapter using loopback MCP gateway.",
				ToolNotes:    map[string]string{"messaging": "disabled by default"},
			},
		},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.harnessProfiles = make(map[string]*dock.HarnessSetup, len(defaults))
	for _, item := range defaults {
		hs, err := dock.NewHarnessSetup(item.label, hooks, item.sug)
		if err != nil {
			return err
		}
		d.harnessProfiles[item.key] = hs
	}
	return nil
}

// HarnessProfile returns the HarnessSetup for a docked adapter (e.g. "hermes",
// "openclaw", or "default").
func (d *dockWiring) HarnessProfile(adapter string) (*dock.HarnessSetup, bool) {
	if d == nil {
		return nil, false
	}
	key := strings.ToLower(strings.TrimSpace(adapter))
	d.mu.RLock()
	hs, ok := d.harnessProfiles[key]
	d.mu.RUnlock()
	if ok {
		return hs, true
	}
	if d.customAgents != nil {
		return d.customAgents.Harness(key)
	}
	return nil, false
}

// HarnessSetupProfiles returns de-identified collector.SetupProfile tags for
// every docked adapter profile.
func (d *dockWiring) HarnessSetupProfiles() map[string]collector.SetupProfile {
	out := map[string]collector.SetupProfile{}
	if d == nil {
		return out
	}
	d.mu.RLock()
	for k, hs := range d.harnessProfiles {
		out[k] = hs.SetupProfile()
	}
	d.mu.RUnlock()
	if d.customAgents != nil {
		for k, hs := range d.customAgents.Harnesses() {
			out[k] = hs.SetupProfile()
		}
	}
	return out
}

type dockHarnessDiffReq struct {
	Adapter              string                 `json:"adapter"`
	CandidateLabel       string                 `json:"candidate_label,omitempty"`
	CandidateSuggestions dock.PromptSuggestions `json:"candidate_suggestions"`
}

type dockModeReq struct {
	Mode dock.RoutingMode `json:"mode"`
}

type dockPinReq struct {
	PinnedModel string `json:"pinned_model"`
}

func (d *dockWiring) statusPayload() map[string]any {
	var mode dock.RoutingMode = dock.ModeSingleDynamic
	var instances []dock.Instance
	var slots []dock.ModelSlot
	if d.instances != nil {
		mode = d.instances.Mode()
		instances = d.instances.List()
	}
	if instances == nil {
		instances = []dock.Instance{}
	}
	if d.arbiter != nil {
		slots = d.arbiter.Snapshot()
	}
	if slots == nil {
		slots = []dock.ModelSlot{}
	}
	var models []string
	if d.modelsProvider != nil {
		models = d.modelsProvider()
	}
	if models == nil {
		models = []string{}
	}
	adapters := defaultDockAdapters()
	catalog := []dock.AdapterInstallRecord{}
	if d.installer != nil {
		catalog = d.installer.Catalog()
		for _, rec := range catalog {
			if rec.Kind == "custom" && rec.State == dock.InstallReady {
				adapters = append(adapters, dockAdapterInfo{
					AdapterType: rec.AdapterType,
					Label:       rec.Label,
					Description: rec.Description,
				})
			}
		}
	}
	customAgents := []dock.CustomAgent{}
	if d.customAgents != nil {
		customAgents = d.customAgents.List()
		seen := make(map[string]bool, len(adapters))
		for _, a := range adapters {
			seen[a.AdapterType] = true
		}
		for _, ca := range customAgents {
			if seen[ca.ID] {
				continue
			}
			desc := ca.Notes
			if desc == "" {
				if ca.Mode == dock.CustomAgentModeHTTP {
					desc = "Bring Your Own Agent (Loopback HTTP: " + ca.Endpoint + ")"
				} else {
					desc = "Bring Your Own Agent (Local CLI: " + ca.Command + ")"
				}
			}
			adapters = append(adapters, dockAdapterInfo{
				AdapterType: ca.ID,
				Label:       ca.Name,
				Description: desc,
			})
		}
	}
	var capab dock.SandboxCapability
	if d.supervisor != nil {
		capab = d.supervisor.Capability()
	}
	return map[string]any{
		"sandbox":             capab,
		"mode":                mode,
		"adapters":            adapters,
		"catalog":             catalog,
		"custom_agents":       customAgents,
		"instances":           instances,
		"available_models":    models,
		"model_slots":         slots,
		"policy_enforced":     true,
		"model_endpoint_addr": d.ModelAddr(),
		"mcp_gateway_addr":    d.MCPAddr(),
	}
}

func writeDockErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dock.ErrInvalidMode):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_mode"))
	case errors.Is(err, dock.ErrBadAdapter):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_adapter"))
	case errors.Is(err, dock.ErrBadAgent):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_instance_id"))
	case errors.Is(err, dock.ErrBadMetadata):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_metadata"))
	case errors.Is(err, dock.ErrNonLoopback):
		writeBenchErr(w, refuse(http.StatusBadRequest, "non_loopback_listen"))
	case errors.Is(err, dock.ErrInstanceExists):
		writeBenchErr(w, refuse(http.StatusConflict, "instance_exists"))
	case errors.Is(err, dock.ErrInstanceNotFound):
		writeBenchErr(w, refuse(http.StatusNotFound, "instance_not_found"))
	case errors.Is(err, dock.ErrMultiAgentModeRequired):
		writeBenchErr(w, refuse(http.StatusConflict, "multi_agent_mode_required"))
	case errors.Is(err, dock.ErrModelPinRequired):
		writeBenchErr(w, refuse(http.StatusBadRequest, "model_pin_required"))
	case errors.Is(err, dock.ErrModelUnavailable):
		writeBenchErr(w, refuse(http.StatusConflict, "model_unavailable"))
	case errors.Is(err, dock.ErrNoFreeSlot):
		writeBenchErr(w, refuse(http.StatusTooManyRequests, "no_free_slot"))
	case errors.Is(err, dock.ErrUnknownReferenceAdapter):
		writeBenchErr(w, refuse(http.StatusNotFound, "unknown_reference_adapter"))
	case errors.Is(err, dock.ErrCustomAdapterExists):
		writeBenchErr(w, refuse(http.StatusConflict, "custom_adapter_exists"))
	case errors.Is(err, dock.ErrCustomAdapterNotFound):
		writeBenchErr(w, refuse(http.StatusNotFound, "custom_adapter_not_found"))
	case errors.Is(err, dock.ErrBadEntrypoint):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_entrypoint"))
	case errors.Is(err, dock.ErrBadChecksum):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_checksum"))
	case errors.Is(err, dock.ErrChecksumMismatch):
		writeBenchErr(w, refuse(http.StatusBadGateway, "checksum_mismatch"))
	case errors.Is(err, dock.ErrApprovalSignatureNeeded):
		writeBenchErr(w, refuse(http.StatusBadRequest, "approval_signature_required"))
	case errors.Is(err, dock.ErrAdapterNotPending):
		writeBenchErr(w, refuse(http.StatusConflict, "adapter_not_pending"))
	case errors.Is(err, dock.ErrBadCustomAgent):
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_custom_agent"))
	case errors.Is(err, dock.ErrCustomAgentExists):
		writeBenchErr(w, refuse(http.StatusConflict, "custom_agent_exists"))
	case errors.Is(err, dock.ErrCustomAgentNotFound):
		writeBenchErr(w, refuse(http.StatusNotFound, "custom_agent_not_found"))
	case errors.Is(err, dock.ErrCustomAgentLimit):
		writeBenchErr(w, refuse(http.StatusTooManyRequests, "custom_agent_limit"))
	default:
		writeBenchErr(w, refuse(http.StatusBadRequest, "dock_error"))
	}
}

func (d *dockWiring) serveDockHTTP(w http.ResponseWriter, r *http.Request) {
	if d.sandboxRoutes(w, r) {
		return
	}
	path := r.URL.Path
	if strings.HasPrefix(path, dockHarnessPrefix+"/") || path == dockHarnessPrefix {
		d.serveHarnessHTTP(w, r)
		return
	}

	switch path {
	case dockAPIPrefix + "/catalog":
		if r.Method != http.MethodGet {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		cat := []dock.AdapterInstallRecord{}
		if d.installer != nil {
			cat = d.installer.Catalog()
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"adapters":        cat,
			"policy_enforced": true,
		})
		return

	case dockAPIPrefix + "/install":
		if r.Method != http.MethodPost {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		if d.installer == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		var req struct {
			AdapterType string `json:"adapter_type"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		rec, err := d.installer.InstallReference(r.Context(), req.AdapterType)
		if err != nil {
			writeDockErr(w, err)
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"adapter": rec,
			"catalog": d.installer.Catalog(),
			"status":  d.statusPayload(),
		})
		return

	case dockAPIPrefix + "/custom":
		if r.Method != http.MethodPost {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		if d.installer == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		var req dock.CustomAgentRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		rec, err := d.installer.SubmitCustomAgent(req)
		if err != nil {
			writeDockErr(w, err)
			return
		}
		writeBenchJSON(w, http.StatusCreated, map[string]any{
			"adapter": rec,
			"catalog": d.installer.Catalog(),
			"status":  d.statusPayload(),
		})
		return

	case dockAPIPrefix + "/custom-agents":
		if d.customAgents == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		switch r.Method {
		case http.MethodGet:
			modelURL := ""
			if addr := d.ModelAddr(); addr != "" {
				modelURL = "http://" + addr + "/v1"
			}
			writeBenchJSON(w, http.StatusOK, map[string]any{
				"custom_agents":      d.customAgents.List(),
				"model_endpoint_url": modelURL,
				"policy_enforced":    true,
			})
		case http.MethodPost:
			var req dock.CustomAgentConfig
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
			agent, err := d.customAgents.Register(req)
			if err != nil {
				writeDockErr(w, err)
				return
			}
			writeBenchJSON(w, http.StatusCreated, map[string]any{
				"agent":         agent,
				"custom_agents": d.customAgents.List(),
				"status":        d.statusPayload(),
			})
		default:
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		}
		return

	case dockAPIPrefix + "/badges":
		// Minimal read-only view for chat sandbox badges. It leaves out
		// profile paths, process ids, listeners and other admin details.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		type badge struct {
			InstanceID     string `json:"instance_id"`
			AdapterType    string `json:"adapter_type"`
			DisplayName    string `json:"display_name"`
			State          string `json:"state"`
			VerifiedMode   string `json:"verified_mode,omitempty"`
			LastMode       string `json:"last_mode,omitempty"`
			ProcessStarted bool   `json:"process_started"`
		}
		out := []badge{}
		if d.instances != nil {
			for _, inst := range d.instances.List() {
				out = append(out, badge{
					InstanceID:     inst.InstanceID,
					AdapterType:    inst.AdapterType,
					DisplayName:    inst.DisplayName,
					State:          string(inst.State),
					VerifiedMode:   inst.VerifiedMode,
					LastMode:       inst.LastMode,
					ProcessStarted: inst.ProcessStarted,
				})
			}
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{"instances": out})
		return

	case dockAPIPrefix + "/status":
		if r.Method != http.MethodGet {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		writeBenchJSON(w, http.StatusOK, d.statusPayload())
		return

	case dockAPIPrefix + "/mode":
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		if d.instances == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		var req dockModeReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		if err := d.instances.SetMode(req.Mode); err != nil {
			writeDockErr(w, err)
			return
		}
		writeBenchJSON(w, http.StatusOK, d.statusPayload())
		return

	case dockAPIPrefix + "/instances":
		if d.instances == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeBenchJSON(w, http.StatusOK, map[string]any{
				"mode":      d.instances.Mode(),
				"instances": d.instances.List(),
			})
		case http.MethodPost:
			var req dock.SpawnRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
			inst, err := d.instances.Spawn(req)
			if err != nil {
				writeDockErr(w, err)
				return
			}
			writeBenchJSON(w, http.StatusCreated, map[string]any{
				"instance": inst,
				"status":   d.statusPayload(),
			})
		default:
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		}
		return
	}

	if strings.HasPrefix(path, dockAPIPrefix+"/custom-agents/") {
		if d.customAgents == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		rest := strings.TrimPrefix(path, dockAPIPrefix+"/custom-agents/")
		parts := strings.Split(rest, "/")
		id := parts[0]
		if id == "" {
			writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
			return
		}
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				agent, ok := d.customAgents.Get(id)
				if !ok {
					writeBenchErr(w, refuse(http.StatusNotFound, "custom_agent_not_found"))
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{"agent": agent})
			case http.MethodPut:
				var req dock.CustomAgentConfig
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
					writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
					return
				}
				agent, err := d.customAgents.Update(id, req)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"agent":         agent,
					"custom_agents": d.customAgents.List(),
					"status":        d.statusPayload(),
				})
			case http.MethodDelete:
				if err := d.customAgents.Remove(id); err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"custom_agents": d.customAgents.List(),
					"status":        d.statusPayload(),
				})
			default:
				writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			}
			return
		}
		if len(parts) == 2 && parts[1] == "health" {
			if r.Method != http.MethodPost && r.Method != http.MethodGet {
				writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
				return
			}
			health, err := d.customAgents.HealthCheck(r.Context(), id)
			if err != nil {
				writeDockErr(w, err)
				return
			}
			writeBenchJSON(w, http.StatusOK, map[string]any{"health": health})
			return
		}
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
		return
	}

	if strings.HasPrefix(path, dockAPIPrefix+"/custom/") {
		if d.installer == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		rest := strings.TrimPrefix(path, dockAPIPrefix+"/custom/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && r.Method == http.MethodPost {
			id, action := parts[0], parts[1]
			switch action {
			case "approve":
				var req dock.CustomAgentApprovalRequest
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
					writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
					return
				}
				req.AdapterType = id
				rec, err := d.installer.ApproveCustomAgent(r.Context(), req)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"adapter": rec,
					"catalog": d.installer.Catalog(),
					"status":  d.statusPayload(),
				})
				return
			case "deny":
				var req struct {
					Reason string `json:"reason"`
				}
				_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req)
				rec, err := d.installer.DenyCustomAgent(id, req.Reason)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"adapter": rec,
					"catalog": d.installer.Catalog(),
					"status":  d.statusPayload(),
				})
				return
			}
		}
	}

	if strings.HasPrefix(path, dockAPIPrefix+"/instances/") {
		if d.instances == nil {
			writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
			return
		}
		rest := strings.TrimPrefix(path, dockAPIPrefix+"/instances/")
		parts := strings.Split(rest, "/")
		id := parts[0]
		if id == "" {
			writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
			return
		}

		// DELETE /v1/dock/instances/{id} or GET /v1/dock/instances/{id}
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				inst, ok := d.instances.Get(id)
				if !ok {
					writeBenchErr(w, refuse(http.StatusNotFound, "instance_not_found"))
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{"instance": inst})
			case http.MethodDelete:
				if err := d.instances.Remove(id); err != nil {
					writeDockErr(w, err)
					return
				}
				d.forgetLookupGrant(id)
				writeBenchJSON(w, http.StatusOK, d.statusPayload())
			default:
				writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			}
			return
		}

		if len(parts) == 2 {
			action := parts[1]
			switch action {
			case "start":
				if r.Method != http.MethodPost {
					writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
					return
				}
				inst, err := d.instances.Start(id)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"instance": inst,
					"status":   d.statusPayload(),
				})
				return
			case "stop":
				if r.Method != http.MethodPost {
					writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
					return
				}
				inst, err := d.instances.Stop(id)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"instance": inst,
					"status":   d.statusPayload(),
				})
				return
			case "pin":
				if r.Method != http.MethodPut && r.Method != http.MethodPost {
					writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
					return
				}
				var req dockPinReq
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
					writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
					return
				}
				inst, err := d.instances.PinModel(id, req.PinnedModel)
				if err != nil {
					writeDockErr(w, err)
					return
				}
				writeBenchJSON(w, http.StatusOK, map[string]any{
					"instance": inst,
					"status":   d.statusPayload(),
				})
				return
			}
		}
	}

	writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
}

func (d *dockWiring) serveHarnessHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case dockHarnessPrefix + "/status":
		if r.Method != http.MethodGet {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		d.mu.RLock()
		profiles := make(map[string]any, len(d.harnessProfiles))
		for k, hs := range d.harnessProfiles {
			profiles[k] = map[string]any{
				"setup_profile":  hs.SetupProfile(),
				"enforced_hooks": hs.EnforcedHookSpecs(),
				"suggestions":    hs.Suggestions(),
			}
		}
		d.mu.RUnlock()
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"enforced_hooks_immutable": true,
			"profiles":                 profiles,
		})
	case dockHarnessPrefix + "/diff":
		if r.Method != http.MethodPost {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return
		}
		var req dockHarnessDiffReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		adapter := strings.ToLower(strings.TrimSpace(req.Adapter))
		if adapter == "" {
			adapter = "default"
		}
		base, ok := d.HarnessProfile(adapter)
		if !ok {
			writeBenchErr(w, refuse(http.StatusNotFound, "unknown_adapter"))
			return
		}
		cand, err := base.WithSuggestions(req.CandidateLabel, req.CandidateSuggestions)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_setup_profile"))
			return
		}
		diff, err := dock.DiffHarnessSetup(base, cand)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusConflict, "enforced_hooks_immutable"))
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"adapter":           adapter,
			"candidate_profile": cand.SetupProfile(),
			"diff":              diff,
			"plain":             diff.RenderPlain(),
		})
	default:
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}

// resolveAgentCommand finds the real program for a docked adapter when the
// spawn request does not carry an argv.
func (d *dockWiring) resolveAgentCommand(adapter string, argv []string) ([]string, error) {
	if len(argv) > 0 {
		return argv, nil
	}
	if d.customAgents != nil {
		if ca, ok := d.customAgents.Get(adapter); ok && ca.Mode == dock.CustomAgentModeCLI && strings.TrimSpace(ca.Command) != "" {
			return append([]string{ca.Command}, ca.Args...), nil
		}
	}
	if d.installer != nil {
		for _, rec := range d.installer.Catalog() {
			if rec.AdapterType == adapter && rec.Kind == "custom" && rec.State == dock.InstallReady && rec.Entrypoint != "" {
				if p, err := exec.LookPath(rec.Entrypoint); err == nil {
					return []string{p}, nil
				}
				if rec.InstallDir != "" {
					c := filepath.Join(rec.InstallDir, rec.Entrypoint)
					if st, err := os.Stat(c); err == nil && !st.IsDir() {
						return []string{c}, nil
					}
				}
			}
		}
	}
	var names []string
	switch adapter {
	case "hermes":
		names = []string{"hermes-acp", "hermes-agent"}
	case "openclaw":
		names = []string{"openclaw"}
	case "opencode":
		names = []string{"opencode"}
	default:
		names = []string{adapter}
	}
	home, _ := os.UserHomeDir()
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return adapterArgs(adapter, p), nil
		}
		if home != "" {
			p := filepath.Join(home, ".local", "bin", n)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return adapterArgs(adapter, p), nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %s", dock.ErrNoAgentCommand, adapter)
}

func adapterArgs(adapter, p string) []string {
	if adapter == "opencode" {
		return []string{p, "acp"}
	}
	return []string{p}
}
