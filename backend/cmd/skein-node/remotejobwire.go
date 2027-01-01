package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/policy"
	"skeinworks/shim/internal/node/remotejob"
	"skeinworks/shim/internal/node/swarmoverview"
	"skeinworks/shim/internal/workers"
)

const remoteJobsPrefix = "/v1/swarm/remote-jobs"
const peerJobsPathPrefix = "/sync/v1/jobs"

type remoteJobWiring struct {
	mu          sync.RWMutex
	dir         string
	proc        *nodeProc
	policyStore remotejob.PeerPolicyStore
	server      *remotejob.Server
	client      *remotejob.HTTPClient
	dispatcher  *remotejob.PlacedDispatcher
	nonces      *remotejob.NonceGuard
}

func registerRemoteJobs(p *nodeProc, stateDir string) {
	if p == nil {
		return
	}
	nodeID := ""
	if len(p.nodeKey) > 0 {
		if pub, ok := p.nodeKey.Public().([]byte); ok && len(pub) == 32 {
			nodeID = keystore.NodeID(pub)
		}
	}
	if nodeID == "" && p.lanPeer != nil {
		nodeID = p.lanPeer.nodeID
	}
	w := &remoteJobWiring{
		dir:    stateDir,
		proc:   p,
		nonces: remotejob.NewNonceGuard(10 * time.Minute),
		policyStore: remotejob.PeerPolicyStore{
			Peers:          map[string]remotejob.PeerPermission{},
			MaxPromptBytes: 256 * 1024,
			MaxFileBytes:   2 * 1024 * 1024,
			MaxWallSeconds: 300,
			MaxConcurrent:  1,
		},
	}
	w.loadPolicy()
	label := "model-host-0"
	if p.lanPeer != nil && strings.TrimSpace(p.lanPeer.displayName()) != "" {
		label = p.lanPeer.displayName()
	}
	w.server = remotejob.NewServer(remotejob.ServerConfig{
		MachineID:    nodeID,
		MachineLabel: label,
		PolicyFor: func(peerNodeID string) remotejob.ReceiverPolicy {
			if peerNodeID == nodeID {
				// Local fallback on this machine is always permitted for local callers.
				w.mu.RLock()
				maxC := w.policyStore.MaxConcurrent
				maxW := w.policyStore.MaxWallSeconds
				w.mu.RUnlock()
				return remotejob.ReceiverPolicy{AcceptRemoteJobs: true, MaxConcurrent: maxC, MaxWallSeconds: maxW}.EffectiveDefaults()
			}
			w.mu.RLock()
			defer w.mu.RUnlock()
			return w.policyStore.ForPeer(peerNodeID)
		},
		Execute: w.executeLocalUnit,
	})
	w.client = remotejob.NewHTTPClient(remotejob.HTTPClientConfig{
		LocalNodeID: nodeID,
		LocalServer: w.server,
		DoPeer:      w.doPeerJobHTTP,
	})
	w.dispatcher = remotejob.NewPlacedDispatcher(remotejob.DispatcherConfig{
		Client:       w.client,
		Candidates:   w.liveCandidates,
		Policy:       w.livePolicy,
		PollInterval: 200 * time.Millisecond,
		MaxAttempts:  3,
	})
	p.remoteJobs = w

	// Mount authenticated /sync/v1/jobs/* on household nodelink PeerHandler.
	if p.household != nil {
		p.household.SetJobsHandler(http.HandlerFunc(func(wResp http.ResponseWriter, r *http.Request) {
			caller := strings.TrimSpace(r.Header.Get(nodelink.HeaderNode))
			sub := strings.TrimPrefix(r.URL.Path, peerJobsPathPrefix)
			w.server.ServeSubpath(wResp, r, caller, sub)
		}))
	}

	// Wire gate89.live and gate89.policy so /v1/placement/place and /v1/protocols/plan
	// see real paired machines + this computer instead of empty stubs.
	if g, ok := gate89Of(p); ok {
		g.live = func() []placement.Candidate { return w.liveCandidates(context.Background()) }
		g.policy = w.livePolicy
	}
}

func (w *remoteJobWiring) policyPath() string {
	if w.dir == "" {
		return ""
	}
	return filepath.Join(w.dir, "remote_job_policy.json")
}

func (w *remoteJobWiring) loadPolicy() {
	p := w.policyPath()
	if p == "" {
		return
	}
	var st remotejob.PeerPolicyStore
	if benchReadJSON(p, &st) {
		w.mu.Lock()
		if st.Peers == nil {
			st.Peers = map[string]remotejob.PeerPermission{}
		}
		w.policyStore = st
		w.mu.Unlock()
	}
}

func (w *remoteJobWiring) savePolicyLocked() {
	p := w.policyPath()
	if p == "" {
		return
	}
	if raw, err := json.MarshalIndent(w.policyStore, "", "  "); err == nil {
		_ = benchWriteAtomic(p, append(raw, '\n'))
	}
}

// PermissionFor returns the independent permissions granted to peerNodeID.
func (w *remoteJobWiring) PermissionFor(peerNodeID string) remotejob.PeerPermission {
	if w == nil {
		return remotejob.PeerPermission{}
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.policyStore.PermissionFor(peerNodeID)
}

// FreeSlotsFor returns available job slots for peerNodeID (0 if not permitted).
func (w *remoteJobWiring) FreeSlotsFor(peerNodeID string) int {
	if w == nil {
		return 0
	}
	w.mu.RLock()
	pol := w.policyStore.ForPeer(peerNodeID)
	w.mu.RUnlock()
	if !pol.AcceptRemoteJobs {
		return 0
	}
	free := pol.MaxConcurrent - w.server.ActiveCount()
	if free < 0 {
		return 0
	}
	return free
}

// RevokePeer removes all permissions for peerNodeID and cancels its active jobs immediately.
func (w *remoteJobWiring) RevokePeer(peerNodeID string) {
	if w == nil || strings.TrimSpace(peerNodeID) == "" {
		return
	}
	w.mu.Lock()
	delete(w.policyStore.Peers, peerNodeID)
	w.savePolicyLocked()
	w.mu.Unlock()
	w.server.CancelAllForCaller(peerNodeID)
}

// executeLocalUnit runs a validated unit against a local configured engine using
// local keystore credentials. Keys never leave this machine.
func (w *remoteJobWiring) executeLocalUnit(ctx context.Context, unit remotejob.Unit) (remotejob.ExecOutput, error) {
	if w.proc == nil || w.proc.models == nil {
		return remotejob.ExecOutput{}, errors.New("no local model engine configured")
	}
	m := w.proc.models
	engineID, ep, modelName := w.resolveLocalEngineAndModel(unit.RequiredModel)
	if engineID == "" || strings.TrimSpace(ep) == "" {
		return remotejob.ExecOutput{}, errors.New("no reachable local model engine")
	}
	if modelName == "" {
		modelName = unit.RequiredModel
	}

	var userBuilder strings.Builder
	userBuilder.WriteString(unit.Prompt)
	if unit.PassCondition != "" {
		userBuilder.WriteString("\n\nPass condition: ")
		userBuilder.WriteString(unit.PassCondition)
	}
	for _, f := range unit.Files {
		userBuilder.WriteString("\n\n--- FILE: ")
		userBuilder.WriteString(f.Path)
		userBuilder.WriteString(" ---\n")
		userBuilder.WriteString(f.Content)
	}

	messages := make([]map[string]string, 0, 2)
	if strings.TrimSpace(unit.SystemPrompt) != "" {
		messages = append(messages, map[string]string{"role": "system", "content": unit.SystemPrompt})
	}
	messages = append(messages, map[string]string{"role": "user", "content": userBuilder.String()})
	payload := map[string]any{
		"model":       modelName,
		"messages":    messages,
		"stream":      false,
		"temperature": 0.15,
	}
	if unit.Limits.MaxTokens > 0 {
		payload["max_tokens"] = unit.Limits.MaxTokens
	}
	hasOptional := false
	if unit.DisableThinking {
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
		payload["reasoning_budget"] = 0
		payload["reasoning_format"] = "none"
		hasOptional = true
	}
	if len(unit.ResponseSchema) > 0 {
		payload["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "structured_output",
				"strict": true,
				"schema": unit.ResponseSchema,
			},
		}
		hasOptional = true
	}
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return remotejob.ExecOutput{}, err
	}
	start := time.Now()
	status, rawResp, err := engines.ChatPrefixWithKey(m.withOpenRouter(ctx, engineID), ep, m.enginePrefix(engineID), m.engineAPIKey(engineID), rawReq)
	if err != nil {
		return remotejob.ExecOutput{}, err
	}
	if hasOptional && (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) {
		delete(payload, "chat_template_kwargs")
		delete(payload, "reasoning_budget")
		delete(payload, "reasoning_format")
		delete(payload, "response_format")
		rawReq, err = json.Marshal(payload)
		if err != nil {
			return remotejob.ExecOutput{}, err
		}
		status, rawResp, err = engines.ChatPrefixWithKey(m.withOpenRouter(ctx, engineID), ep, m.enginePrefix(engineID), m.engineAPIKey(engineID), rawReq)
		if err != nil {
			return remotejob.ExecOutput{}, err
		}
	}
	if status < 200 || status >= 300 {
		return remotejob.ExecOutput{}, fmt.Errorf("local engine returned HTTP %d", status)
	}
	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return remotejob.ExecOutput{}, fmt.Errorf("decode local engine response: %w", err)
	}
	outText := ""
	finishReason := ""
	if len(parsed.Choices) > 0 {
		outText = parsed.Choices[0].Message.Content
		finishReason = parsed.Choices[0].FinishReason
	}
	usedModel := modelName
	if strings.TrimSpace(parsed.Model) != "" {
		usedModel = strings.TrimSpace(parsed.Model)
	}
	return remotejob.ExecOutput{
		Output:      outText,
		Model:       usedModel,
		ModelFamily: inferModelFamilyOrBase(usedModel),
		Evidence: remotejob.Evidence{
			PromptTokens:     parsed.Usage.PromptTokens,
			CompletionTokens: parsed.Usage.CompletionTokens,
			DurationMS:       time.Since(start).Milliseconds(),
			FinishReason:     finishReason,
			ChecksPassed:     strings.TrimSpace(outText) != "",
		},
	}, nil
}

func (w *remoteJobWiring) resolveLocalEngineAndModel(requestedModel string) (string, string, string) {
	m := w.proc.models
	req := strings.TrimSpace(requestedModel)
	discovered := m.discoverEngineModels()
	if req != "" {
		for _, dm := range discovered {
			if strings.EqualFold(strings.TrimSpace(dm.ModelID), req) {
				if id, ep, ok := m.resolveEngine(dm.Source); ok {
					return id, ep, dm.ModelID
				}
			}
		}
	}
	if len(discovered) > 0 {
		dm := discovered[0]
		if id, ep, ok := m.resolveEngine(dm.Source); ok {
			return id, ep, dm.ModelID
		}
	}
	id, ep, ok := m.resolveEngine("")
	if !ok {
		return "", "", ""
	}
	return id, ep, req
}

func (w *remoteJobWiring) doPeerJobHTTP(ctx context.Context, target remotejob.Target, method, subpath string, body []byte) (*http.Response, error) {
	if target.Transport == "nodelink" && w.proc != nil && w.proc.household != nil {
		cl, err := w.proc.household.NewPeerJobClient(target.MachineID, nil)
		if err != nil {
			return nil, err
		}
		base := strings.TrimRight(strings.TrimSpace(target.Endpoint), "/")
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			base = "http://" + base
		}
		req, err := http.NewRequestWithContext(ctx, method, base+peerJobsPathPrefix+subpath, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		return cl.Do(req)
	}
	if w.proc == nil || w.proc.lanPeer == nil {
		return nil, errors.New("remotejob: lanPeer manager unavailable")
	}
	base := strings.TrimRight(strings.TrimSpace(target.Endpoint), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	req, err := w.proc.lanPeer.newSignedJobRequest(ctx, method, base+"/lan/v1/jobs"+subpath, body)
	if err != nil {
		return nil, err
	}
	return w.proc.lanPeer.httpClient.Do(req)
}

// liveCandidates builds the live, deduplicated candidate list from all paired
// LAN peers, Tailnet/authority-log peers, and this computer. A machine reached
// both ways appears once.
func (w *remoteJobWiring) liveCandidates(ctx context.Context) []placement.Candidate {
	byNode := map[string]placement.Candidate{}
	// 1) Paired LAN peers (live-probed for up-to-date models, permissions, and online state).
	if w.proc != nil && w.proc.lanPeer != nil {
		for _, rec := range w.proc.lanPeer.PairedPeers() {
			canon := canonicalOverviewNodeID(rec.NodeID)
			if canon == "" {
				canon = rec.NodeID
			}
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			payload, err := w.proc.lanPeer.ProbePeer(probeCtx, rec)
			cancel()
			if err != nil {
				continue
			}
			label := strings.TrimSpace(payload.DisplayName)
			if label == "" {
				label = strings.TrimSpace(rec.DisplayName)
			}
			if label == "" {
				label = canon
			}
			var models []string
			if payload.ModelsVisible {
				for _, mn := range payload.Model.Models {
					if s := strings.TrimSpace(mn); s != "" {
						models = append(models, s)
					}
				}
				if len(models) == 0 && strings.TrimSpace(payload.Model.Name) != "" {
					models = append(models, strings.TrimSpace(payload.Model.Name))
				}
			}
			freeSlots := payload.FreeSlots
			if freeSlots <= 0 && payload.AcceptsRemoteJobs {
				freeSlots = 1
			}
			var vram int64
			if payload.Hardware != nil {
				vram = payload.Hardware.VRAMBytes
			}
			liveState := inventory.StateIdle
			if payload.Workload == swarmoverview.WorkBusy {
				liveState = inventory.StatePersonActive
			}
			peerCtx, peerOut := 0, 0
			if payload.ModelsVisible {
				peerCtx, peerOut = payload.ContextTokens, payload.OutputReservation
			}
			byNode[canon] = placement.Candidate{
				Label:             label,
				Live:              liveState,
				FreeSlots:         freeSlots,
				Models:            models,
				ModelFamilies:     buildModelFamilyMap(models),
				NodeID:            rec.NodeID,
				Endpoint:          rec.Addr,
				Transport:         "lanpeer",
				Local:             false,
				ModelsVisible:     payload.ModelsVisible,
				AcceptsRemoteJobs: payload.AcceptsRemoteJobs,
				ContextTokens:     peerCtx,
				OutputReservation: peerOut,
				VRAMBytes:         vram,
				DeviceClass:       payload.DeviceClass,
			}
		}
	}
	// 2) Tailnet / authority-log peers (deduped by canonical node ID so dual-path peers appear once).
	if w.proc != nil && w.proc.swarm != nil {
		for _, pn := range w.proc.swarm.knownPeers() {
			canon := canonicalOverviewNodeID(pn.NodeID)
			if canon == "" {
				canon = pn.NodeID
			}
			if _, exists := byNode[canon]; exists {
				continue
			}
			hb := w.proc.swarm.peerHeartbeatSnapshot(pn.NodeID)
			if hb == nil || hb.Status != swarmoverview.ConnOnline || pn.Addr == "" {
				continue
			}
			modelsVisible := hb.ModelsVisible != nil && *hb.ModelsVisible
			accepts := hb.AcceptsRemoteJobs != nil && *hb.AcceptsRemoteJobs
			var models []string
			if modelsVisible && hb.Model != nil {
				models = append(models, hb.Model.Models...)
				if len(models) == 0 && hb.Model.Name != "" {
					models = append(models, hb.Model.Name)
				}
			}
			hbCtx, hbOut := 0, 0
			if modelsVisible {
				hbCtx, hbOut = hb.ContextTokens, hb.OutputReservation
			}
			byNode[canon] = placement.Candidate{
				Label:             pn.NodeID,
				Live:              inventory.StateIdle,
				FreeSlots:         hb.FreeSlots,
				Models:            models,
				NodeID:            pn.NodeID,
				Endpoint:          pn.Addr,
				Transport:         "nodelink",
				Local:             false,
				ModelsVisible:     modelsVisible,
				AcceptsRemoteJobs: accepts,
				ContextTokens:     hbCtx,
				OutputReservation: hbOut,
				DeviceClass:       hb.DeviceClass,
			}
		}
	}
	// 3) This computer (fallback when no remote peer fits).
	localID := ""
	localLabel := "this-computer"
	if w.proc != nil && w.proc.lanPeer != nil {
		localID = w.proc.lanPeer.nodeID
		if dn := strings.TrimSpace(w.proc.lanPeer.displayName()); dn != "" {
			localLabel = dn
		}
	}
	var localModels []string
	if w.proc != nil && w.proc.models != nil {
		for _, dm := range w.proc.models.discoverEngineModels() {
			if n := strings.TrimSpace(dm.ModelID); n != "" {
				localModels = append(localModels, n)
			}
		}
	}
	localCanon := canonicalOverviewNodeID(localID)
	if localCanon == "" {
		localCanon = localID
	}
	var localVRAM int64
	if hw := localHardwareSummary(); hw != nil {
		localVRAM = hw.VRAMBytes
	}
	w.mu.RLock()
	maxC := w.policyStore.MaxConcurrent
	w.mu.RUnlock()
	if maxC <= 0 {
		maxC = 1
	}
	localFree := maxC - w.server.ActiveCount()
	if localFree < 0 {
		localFree = 0
	}
	var localBudget workers.ContextBudget
	if w.proc != nil && w.proc.models != nil {
		localBudget = w.proc.models.localContextBudget(ctx)
	}
	byNode[localCanon] = placement.Candidate{
		ContextTokens:     localBudget.Window,
		OutputReservation: localBudget.OutputReservation,
		Label:             localLabel,
		Live:              inventory.StateIdle,
		FreeSlots:         localFree,
		Models:            localModels,
		ModelFamilies:     buildModelFamilyMap(localModels),
		NodeID:            localID,
		Transport:         "local",
		Local:             true,
		ModelsVisible:     true,
		AcceptsRemoteJobs: true,
		VRAMBytes:         localVRAM,
		DeviceClass:       localDeviceClass(),
	}

	out := make([]placement.Candidate, 0, len(byNode))
	for _, c := range byNode {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

func (w *remoteJobWiring) livePolicy() policy.Settings {
	// Build policy dynamically from live enrolled/paired candidates so
	// placement.Place and protocol.PlanRun evaluate against real settings.
	rules := map[string]policy.MachineRule{}
	for _, c := range w.liveCandidates(context.Background()) {
		if c.Label != "" && (c.Local || (c.AcceptsRemoteJobs && c.ModelsVisible)) {
			rules[c.Label] = policy.MachineRule{Allowed: true}
		}
	}
	return policy.Settings{
		Cloud:        policy.CloudOff,
		MachineRules: rules,
	}
}

// inferModelFamilyOrBase returns placement.InferModelFamily(model) when known,
// or a generic normalized base family name derived from the model identifier so
// two machines running versions/quants of the same model share one family without
// hardcoding any private model names.
func inferModelFamilyOrBase(model string) string {
	if fam := placement.InferModelFamily(model); fam != "" {
		return fam
	}
	s := strings.ToLower(strings.TrimSpace(model))
	if s == "" {
		return ""
	}
	if slash := strings.LastIndexByte(s, '/'); slash >= 0 {
		s = s[slash+1:]
	}
	if colon := strings.IndexByte(s, ':'); colon > 0 {
		s = s[:colon]
	}
	for _, ext := range []string{".gguf", ".bin", ".safetensors"} {
		s = strings.TrimSuffix(s, ext)
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	if len(parts) == 0 {
		return s
	}
	return parts[0]
}

func buildModelFamilyMap(models []string) map[string]string {
	if len(models) == 0 {
		return nil
	}
	out := make(map[string]string, len(models))
	for _, m := range models {
		if fam := inferModelFamilyOrBase(m); fam != "" {
			out[m] = fam
		}
	}
	return out
}

func localDeviceClass() string {
	switch runtime.GOOS {
	case "android", "ios":
		return "phone"
	default:
		return "desktop"
	}
}

// handleRemoteJobRoutes serves owner-facing API routes under /v1/swarm/remote-jobs/*.
func (s *swarmWiring) handleRemoteJobRoutes(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, remoteJobsPrefix+"/") {
		return false
	}
	principal := ""
	if p, ok := guiBridgePrincipal(r); ok {
		principal = p
	} else {
		p, err := s.verifyPoPValues(r.Method, r.URL.Path,
			strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
			strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
			strings.TrimSpace(r.Header.Get(swarmSigHeader)))
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		principal = p
	}
	if s.proc == nil || s.proc.remoteJobs == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "remote_jobs_unavailable"})
		return true
	}
	rjw := s.proc.remoteJobs

	switch r.URL.Path {
	case remoteJobsPrefix + "/policy":
		if r.Method == http.MethodGet {
			rjw.mu.RLock()
			st := rjw.policyStore
			peersCopy := make(map[string]remotejob.PeerPermission, len(st.Peers))
			for k, v := range st.Peers {
				peersCopy[k] = v
			}
			st.Peers = peersCopy
			rjw.mu.RUnlock()
			type peerRow struct {
				NodeID      string                   `json:"node_id"`
				DisplayName string                   `json:"display_name"`
				Addr        string                   `json:"addr"`
				Permissions remotejob.PeerPermission `json:"permissions"`
			}
			rows := []peerRow{}
			if s.proc.lanPeer != nil {
				for _, pr := range s.proc.lanPeer.PairedPeers() {
					rows = append(rows, peerRow{
						NodeID:      pr.NodeID,
						DisplayName: pr.DisplayName,
						Addr:        pr.Addr,
						Permissions: st.PermissionFor(pr.NodeID),
					})
				}
			}
			writeGate89(w, http.StatusOK, map[string]any{
				"policy":       st,
				"paired_peers": rows,
				"can_manage":   s.lanPairingManager(r),
			})
			return true
		}
		if r.Method == http.MethodPost {
			if !s.lanPairingManager(r) {
				writeGate89(w, http.StatusForbidden, map[string]string{"error": "admin_required"})
				return true
			}
			var req struct {
				PeerNodeID     string   `json:"peer_node_id,omitempty"`
				SendJobs       *bool    `json:"send_jobs,omitempty"`
				SeeModels      *bool    `json:"see_models,omitempty"`
				ControlModels  *bool    `json:"control_models,omitempty"`
				AllowedModels  []string `json:"allowed_models,omitempty"`
				SetAllowed     bool     `json:"set_allowed_models,omitempty"`
				MaxConcurrent  *int     `json:"max_concurrent,omitempty"`
				MaxWallSeconds *int     `json:"max_wall_seconds,omitempty"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
				return true
			}
			rjw.mu.Lock()
			if rjw.policyStore.Peers == nil {
				rjw.policyStore.Peers = map[string]remotejob.PeerPermission{}
			}
			if pid := strings.TrimSpace(req.PeerNodeID); pid != "" {
				cur := rjw.policyStore.Peers[pid]
				if req.SendJobs != nil {
					cur.SendJobs = *req.SendJobs
				}
				if req.SeeModels != nil {
					cur.SeeModels = *req.SeeModels
				}
				if req.ControlModels != nil {
					cur.ControlModels = *req.ControlModels
				}
				if !cur.ControlModels && s.proc.remoteModels != nil {
					go s.proc.remoteModels.CancelPeer(pid)
				}
				rjw.policyStore.Peers[pid] = cur
				if !cur.SendJobs {
					go rjw.server.CancelAllForCaller(pid)
				}
			}
			if req.SetAllowed {
				clean := make([]string, 0, len(req.AllowedModels))
				for _, m := range req.AllowedModels {
					if s := strings.TrimSpace(m); s != "" {
						clean = append(clean, s)
					}
				}
				rjw.policyStore.AllowedModels = clean
			}
			if req.MaxConcurrent != nil && *req.MaxConcurrent > 0 && *req.MaxConcurrent <= 16 {
				rjw.policyStore.MaxConcurrent = *req.MaxConcurrent
			}
			if req.MaxWallSeconds != nil && *req.MaxWallSeconds >= 10 && *req.MaxWallSeconds <= 3600 {
				rjw.policyStore.MaxWallSeconds = *req.MaxWallSeconds
			}
			rjw.savePolicyLocked()
			st := rjw.policyStore
			rjw.mu.Unlock()
			writeGate89(w, http.StatusOK, map[string]any{"ok": true, "policy": st})
			return true
		}
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true

	case remoteJobsPrefix + "/run":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		var unit remotejob.Unit
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&unit); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		unit.CallerPrincipal = principal
		if s.lanPairingManager(r) {
			unit.CallerRole = "owner"
		} else {
			unit.CallerRole = "minor"
		}
		if unit.RequiredModel != "" && s.proc.remoteModels != nil {
			_, _, _ = s.proc.remoteModels.TryTaskDrivenSwap(r.Context(), unit.RequiredModel, 0)
		}
		res, err := rjw.dispatcher.RunPlaced(r.Context(), unit)
		if err != nil {
			writeGate89(w, http.StatusBadGateway, map[string]string{"error": "dispatch_failed", "detail": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, res)
		return true

	case remoteJobsPrefix + "/audit":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"sent":     rjw.dispatcher.AuditLog(),
			"received": rjw.server.AuditLog(),
		})
		return true

	case remoteJobsPrefix + "/candidates":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"candidates": rjw.liveCandidates(r.Context())})
		return true
	}
	return false
}
