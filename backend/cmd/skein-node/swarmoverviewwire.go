// Overview: serves GET /v1/swarm/overview on the swarm wiring and
// /sync/v1/node/status behind the household nodelink mutual-auth server.
// It reads the node's own live state (local engines, lifecycle-managed models,
// the turn queue, the benchmarker and the Training Suite) plus enrolled,
// registered and inventoried peer nodes, probes registered authenticated peers
// with a bounded short timeout, and combines everything with
// swarmoverview.Build. Raw peer addresses are never exposed in responses.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/swarmoverview"
)

const (
	swarmOverviewPath      = swarmDecompPrefix + "/overview"
	peerNodeStatusPath     = "/sync/v1/node/status"
	peerStatusProbeTimeout = 900 * time.Millisecond
	peerStatusMaxBody      = 64 << 10
	peerStatusMaxParallel  = 8
)

type peerStatusPayload struct {
	NodeID            string                  `json:"node_id"`
	GeneratedAtMs     int64                   `json:"generated_at_ms"`
	Connection        string                  `json:"connection"`
	Workload          string                  `json:"workload"`
	Model             swarmoverview.ModelInfo `json:"model"`
	Activity          string                  `json:"activity"`
	Queue             swarmoverview.QueueInfo `json:"queue"`
	Telemetry         overviewTelemetry       `json:"telemetry"`
	ContextTokens     int                     `json:"context_tokens,omitempty"`
	OutputReservation int                     `json:"output_reservation,omitempty"`
}

// handleSwarmOverview serves GET /v1/swarm/overview for any signed-in
// principal (GUI bridge) or a valid session proof-of-possession.
func (s *swarmWiring) handleSwarmOverview(w http.ResponseWriter, r *http.Request) {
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
	writeGate89(w, http.StatusOK, s.swarmOverview(r))
}

// handleNodeName serves the local-only node display name API for this node:
// GET reads the display name (the user override, or the OS computer name),
// PUT renames it and DELETE resets it to the computer name. Only loopback
// clients are served and the computer name never leaves the node.
func (s *swarmWiring) handleNodeName(w http.ResponseWriter, r *http.Request) {
	NodeNameHandler(LocalNodeNameStore()).ServeHTTP(w, r)
}

// handlePeerNodeStatus serves GET /sync/v1/node/status behind the household
// nodelink mutual-auth server so authenticated peers can collect live status.
func (s *swarmWiring) handlePeerNodeStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	now := time.Now().UnixMilli()
	ov := swarmoverview.Build(now, s.localNodeSnapshot(r.Context()), nil)
	if len(ov.Machines) == 0 {
		writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "local_status_unavailable"})
		return
	}
	lm := ov.Machines[0]
	writeGate89(w, http.StatusOK, peerStatusPayload{
		NodeID:            lm.NodeID,
		GeneratedAtMs:     now,
		Connection:        lm.Connection,
		Workload:          lm.Workload,
		Model:             lm.Model,
		Activity:          lm.Activity,
		Queue:             lm.Queue,
		Telemetry:         readOverviewTelemetry(),
		ContextTokens:     lm.ContextTokens,
		OutputReservation: lm.OutputReservation,
	})
}

// RecordPeerHeartbeat stores the latest observed heartbeat for nodeID,
// preserving LastSeenMs when a previously online peer transitions to offline.
func (s *swarmWiring) RecordPeerHeartbeat(nodeID string, hb swarmoverview.PeerHeartbeat) {
	id := canonicalOverviewNodeID(nodeID)
	if id == "" {
		return
	}
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	if s.peerHeartbeats == nil {
		s.peerHeartbeats = map[string]swarmoverview.PeerHeartbeat{}
	}
	if prev, ok := s.peerHeartbeats[id]; ok && hb.LastSeenMs == nil && prev.LastSeenMs != nil {
		v := *prev.LastSeenMs
		hb.LastSeenMs = &v
	}
	s.peerHeartbeats[id] = hb
}

func (s *swarmWiring) peerHeartbeatSnapshot(nodeID string) *swarmoverview.PeerHeartbeat {
	id := canonicalOverviewNodeID(nodeID)
	if id == "" {
		return nil
	}
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	hb, ok := s.peerHeartbeats[id]
	if !ok {
		return nil
	}
	cp := hb
	if hb.LastSeenMs != nil {
		v := *hb.LastSeenMs
		cp.LastSeenMs = &v
	}
	return &cp
}

func (s *swarmWiring) localNodeID() string {
	p := s.proc
	if p == nil {
		return ""
	}
	if p.household != nil && p.household.nodeID != "" {
		return p.household.nodeID
	}
	if len(p.nodeKey) == ed25519.PrivateKeySize {
		return keystore.NodeID(p.nodeKey.Public().(ed25519.PublicKey))
	}
	return ""
}

func (s *swarmWiring) localNodeSnapshot(ctx context.Context) swarmoverview.LocalNode {
	local := swarmoverview.LocalNode{NodeID: s.localNodeID(), Hardware: localHardwareSummary()}
	p := s.proc

	if s.lifecycle != nil {
		for _, rm := range s.lifecycle.Status().RunningModels {
			local.RunningModels = append(local.RunningModels, swarmoverview.RunningModel{WorkerID: rm.WorkerID, State: string(rm.State)})
		}
	}

	if p != nil && p.models != nil {
		cfg, list := p.models.engineStatuses()
		probes := p.models.engineProbeList(ctx)
		local.EnginesProbed = true
		for i, e := range list {
			info := swarmoverview.EngineInfo{ID: e.ID, Name: e.Name, Endpoint: e.Endpoint, Selected: e.Selected || (cfg.Selected == e.ID), Models: []string{}}
			if i < len(probes) {
				info.Reachable = probes[i].Reachable
				info.LatencyMs = probes[i].LatencyMs
				if len(probes[i].Models) > 0 {
					info.Models = append([]string{}, probes[i].Models...)
				}
			}
			local.Engines = append(local.Engines, info)
		}
		cctx, ccancel := context.WithTimeout(ctx, 500*time.Millisecond)
		b := p.models.localContextBudget(cctx)
		ccancel()
		local.ContextTokens = b.Window
		local.OutputReservation = b.OutputReservation
	}

	if p != nil && p.turns != nil {
		if q := p.turns.Queue(); q != nil && p.turns.Enabled() {
			local.Turns.Enabled = true
			for _, t := range q.Pending() {
				local.Turns.Pending = append(local.Turns.Pending, swarmoverview.QueuedItem{Kind: "turn", ID: t.ID, Label: "Chat turn waiting"})
			}
		}
	}

	if p != nil && p.bench != nil {
		b := p.bench
		local.Bench.Available = true
		b.mu.Lock()
		local.Bench.Running = b.running
		b.mu.Unlock()
		for _, m := range b.unbenchmarkedReadyModels() {
			local.Bench.WaitingBenchmarks = append(local.Bench.WaitingBenchmarks, swarmoverview.QueuedItem{Kind: "benchmark", ID: m.ModelID, Label: "Benchmark " + m.ModelID})
		}
	}

	if p != nil && p.training != nil && p.training.mgr != nil {
		local.Training.Available = true
		for _, run := range p.training.mgr.Runs() {
			if run.Status == "running" {
				local.Training.Running = true
				local.Training.RunID = run.ID
				local.Training.Model = run.Model
				local.Training.StartedAtMs = run.CreatedAtMs
				break
			}
		}
	}

	return local
}

func (s *swarmWiring) swarmOverview(r *http.Request) swarmoverview.Overview {
	return s.buildSwarmOverview(r.Context())
}

func (s *swarmWiring) buildSwarmOverview(ctx context.Context) swarmoverview.Overview {
	local := s.localNodeSnapshot(ctx)
	peers := s.knownPeers()
	s.probeRegisteredPeers(ctx, local.NodeID, peers)
	for i := range peers {
		if hb := s.peerHeartbeatSnapshot(peers[i].NodeID); hb != nil {
			peers[i].Heartbeat = hb
		}
	}
	ov := swarmoverview.Build(time.Now().UnixMilli(), local, peers)
	if len(ov.Machines) > 0 && ov.Machines[0].Local {
		if name := strings.TrimSpace(LocalNodeNameStore().Name()); name != "" {
			ov.Machines[0].Label = name
		}
		ov.Machines[0].Telemetry = telemetryFromOverview(readOverviewTelemetry())
	}
	return ov
}

// SwarmSummaryText returns a concise, live plain-English snapshot of every
// computer and model in this swarm, suitable for a Bot's system prompt.
func (s *swarmWiring) SwarmSummaryText(ctx context.Context) string {
	if s == nil {
		return ""
	}
	ov := s.buildSwarmOverview(ctx)
	if len(ov.Machines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Live HandySwarm computers right now:\n")
	for _, m := range ov.Machines {
		role := "paired peer"
		if m.Local {
			role = "this computer"
		}
		models := "no model loaded"
		if len(m.Model.Models) > 0 {
			models = "models: " + strings.Join(m.Model.Models, ", ")
		} else if m.Model.Name != "" {
			models = "model: " + m.Model.Name
		}
		b.WriteString("- " + m.Label + " (" + role + "): " + m.Connection + ", " + models + "\n")
	}
	return strings.TrimSpace(b.String())
}

func peerStatusURL(addr string) string {
	a := strings.TrimRight(strings.TrimSpace(addr), "/")
	if a == "" {
		return ""
	}
	if !strings.HasPrefix(a, "http://") {
		a = "http://" + a
	}
	return a + peerNodeStatusPath
}

func (s *swarmWiring) clientForPeerProbe(peerNodeID string) (*http.Client, error) {
	if s.peerProbeClient != nil {
		return s.peerProbeClient(peerNodeID)
	}
	if s.proc != nil && s.proc.household != nil {
		c, err := s.proc.household.NewPeerClient(peerNodeID, nil)
		if err != nil {
			return nil, err
		}
		c.Timeout = peerStatusProbeTimeout
		return c, nil
	}
	return nil, io.EOF
}

// probeRegisteredPeers queries each registered, authenticated peer's
// /sync/v1/node/status endpoint concurrently within a bounded short timeout.
func (s *swarmWiring) probeRegisteredPeers(ctx context.Context, localID string, peers []swarmoverview.PeerNode) {
	var targets []swarmoverview.PeerNode
	for _, pn := range peers {
		if !pn.Registered || strings.TrimSpace(pn.Addr) == "" || pn.NodeID == "" || pn.NodeID == localID {
			continue
		}
		targets = append(targets, pn)
	}
	if len(targets) == 0 {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, peerStatusProbeTimeout)
	defer cancel()

	sem := make(chan struct{}, peerStatusMaxParallel)
	var wg sync.WaitGroup
	lanPeers := map[string]lanPeerRecord{}
	if s.proc != nil && s.proc.lanPeer != nil {
		for _, lp := range s.proc.lanPeer.PairedPeers() {
			lanPeers[canonicalOverviewNodeID(lp.NodeID)] = lp
		}
	}
	for _, target := range targets {
		if lp, isLAN := lanPeers[canonicalOverviewNodeID(target.NodeID)]; isLAN && s.proc != nil && s.proc.lanPeer != nil {
			wg.Add(1)
			sem <- struct{}{}
			go func(rec lanPeerRecord) {
				defer wg.Done()
				defer func() { <-sem }()
				s.probeOneLANPeer(pctx, rec)
			}(lp)
			continue
		}
		client, err := s.clientForPeerProbe(target.NodeID)
		if err != nil || client == nil {
			continue
		}
		url := peerStatusURL(target.Addr)
		if url == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(pn swarmoverview.PeerNode, cl *http.Client, targetURL string) {
			defer wg.Done()
			defer func() { <-sem }()
			s.probeOnePeer(pctx, pn.NodeID, cl, targetURL)
		}(target, client, url)
	}
	wg.Wait()
}

func (s *swarmWiring) probeOnePeer(ctx context.Context, peerID string, cl *http.Client, targetURL string) {
	now := time.Now().UnixMilli()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		s.RecordPeerHeartbeat(peerID, swarmoverview.PeerHeartbeat{
			Status:     swarmoverview.ConnOffline,
			ObservedMs: now,
			Note:       "Peer status check could not be built.",
		})
		return
	}
	resp, err := cl.Do(req)
	if err != nil {
		s.RecordPeerHeartbeat(peerID, swarmoverview.PeerHeartbeat{
			Status:     swarmoverview.ConnOffline,
			ObservedMs: now,
			Note:       "Peer did not answer its status check.",
		})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.RecordPeerHeartbeat(peerID, swarmoverview.PeerHeartbeat{
			Status:     swarmoverview.ConnOffline,
			ObservedMs: now,
			Note:       "Peer status check returned HTTP " + http.StatusText(resp.StatusCode) + ".",
		})
		return
	}
	var payload peerStatusPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, peerStatusMaxBody)).Decode(&payload); err != nil {
		s.RecordPeerHeartbeat(peerID, swarmoverview.PeerHeartbeat{
			Status:     swarmoverview.ConnDegraded,
			ObservedMs: now,
			LastSeenMs: &now,
			Note:       "Peer answered with an unreadable status payload.",
		})
		return
	}
	status := payload.Connection
	if status == "" || status == swarmoverview.ConnUnknown {
		status = swarmoverview.ConnOnline
	}
	model := payload.Model
	queue := payload.Queue
	tel := telemetryFromOverview(payload.Telemetry)
	s.RecordPeerHeartbeat(peerID, swarmoverview.PeerHeartbeat{
		Status:            status,
		ObservedMs:        now,
		LastSeenMs:        &now,
		Workload:          payload.Workload,
		Model:             &model,
		Activity:          payload.Activity,
		Queue:             &queue,
		Telemetry:         tel,
		ContextTokens:     payload.ContextTokens,
		OutputReservation: payload.OutputReservation,
	})
}

func (s *swarmWiring) probeOneLANPeer(ctx context.Context, rec lanPeerRecord) {
	now := time.Now().UnixMilli()
	payload, err := s.proc.lanPeer.ProbePeer(ctx, rec)
	if err != nil {
		s.RecordPeerHeartbeat(rec.NodeID, swarmoverview.PeerHeartbeat{
			Status:     swarmoverview.ConnOffline,
			ObservedMs: now,
			Note:       "LAN peer did not answer its status check.",
		})
		return
	}
	status := payload.Connection
	if status == "" || status == swarmoverview.ConnUnknown {
		status = swarmoverview.ConnOnline
	}
	model := payload.Model
	queue := payload.Queue
	tel := telemetryFromOverview(payload.Telemetry)
	mv := payload.ModelsVisible
	aj := payload.AcceptsRemoteJobs
	s.RecordPeerHeartbeat(rec.NodeID, swarmoverview.PeerHeartbeat{
		Status:            status,
		ObservedMs:        now,
		LastSeenMs:        &now,
		Workload:          payload.Workload,
		Model:             &model,
		Activity:          payload.Activity,
		Queue:             &queue,
		Telemetry:         tel,
		Hardware:          payload.Hardware,
		ModelsVisible:     &mv,
		AcceptsRemoteJobs: &aj,
		FreeSlots:         payload.FreeSlots,
		ContextTokens:     payload.ContextTokens,
		OutputReservation: payload.OutputReservation,
		ProtocolVersion:   payload.ProtocolVersion,
		Capabilities:      payload.Capabilities,
		DeviceClass:       payload.DeviceClass,
	})
}

// knownPeers lists every other machine this node knows: enrolled nodes in the
// authority log, registered peer addresses, and inventory records.
func (s *swarmWiring) knownPeers() []swarmoverview.PeerNode {
	byID := map[string]*swarmoverview.PeerNode{}
	get := func(id string) *swarmoverview.PeerNode {
		if pn, ok := byID[id]; ok {
			return pn
		}
		pn := &swarmoverview.PeerNode{NodeID: id}
		byID[id] = pn
		return pn
	}
	var st *fold.State
	if s.state != nil {
		st = s.state()
	}
	if st != nil {
		for id, n := range st.Nodes {
			if n == nil || id == "" {
				continue
			}
			pn := get(canonicalOverviewNodeID(id))
			pn.Enrolled = n.Status == ""
			pn.NodeStatus = n.Status
		}
		for id := range nodelink.Pins(st) {
			get(canonicalOverviewNodeID(id)).Enrolled = true
		}
	}
	p := s.proc
	if p != nil && p.household != nil {
		h := p.household
		h.mu.Lock()
		for id, rec := range h.peers {
			if id == "" {
				continue
			}
			pn := get(canonicalOverviewNodeID(id))
			pn.Registered = true
			pn.Addr = rec.Addr
			pn.TailnetID = rec.TailnetID
		}
		h.mu.Unlock()
	}
	if p != nil && p.lanPeer != nil {
		for _, lp := range p.lanPeer.PairedPeers() {
			if lp.NodeID == "" {
				continue
			}
			pn := get(canonicalOverviewNodeID(lp.NodeID))
			pn.Registered = true
			pn.Addr = lp.Addr
			if lp.DisplayName != "" {
				pn.Label = lp.DisplayName
			}
		}
	}
	if p != nil && p.models != nil {
		for _, rec := range p.models.snapshotMachines() {
			if rec.Node == "" {
				continue
			}
			pn := get(canonicalOverviewNodeID(rec.Node))
			pn.InInventory = true
			pn.Label = rec.Label
			pn.GPUClass = rec.GPUClass
			pn.Runtime = rec.Runtime
			pn.VRAMBytes = rec.VRAMBytes
			pn.RAMBytes = rec.RAMBytes
			pn.CPUCores = rec.CPUCores
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]swarmoverview.PeerNode, 0, len(ids))
	for _, id := range ids {
		pn := byID[id]
		// "dev-..." entries are browser/client device registrations written at
		// init (DeviceRegisterBody node "dev-" + hash), not swarm computers.
		// Hide them unless they are an actual registered peer or inventory machine.
		if strings.HasPrefix(id, "dev-") && !pn.Registered && !pn.InInventory {
			continue
		}
		out = append(out, *pn)
	}
	return out
}

// canonicalOverviewNodeID maps a 64-char hex Ed25519 public key (as stored in
// fold.State.Nodes) to its 32-char keystore.NodeID so the local machine is
// never duplicated as a phantom peer and enrolled peers merge cleanly with
// household peer and inventory records.
func canonicalOverviewNodeID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) == ed25519.PublicKeySize*2 {
		if b, err := hex.DecodeString(id); err == nil && len(b) == ed25519.PublicKeySize {
			return keystore.NodeID(ed25519.PublicKey(b))
		}
	}
	return id
}

var (
	localHWMu   sync.Mutex
	localHWAt   time.Time
	localHWLast *swarmoverview.Hardware
)

// localHardwareSummary reports this computer's GPU, VRAM, RAM and CPU cores for the
// Machines list. It reuses the Setup Wizard's non-identifying probe and caches the
// result for a minute so polling does not keep running nvidia-smi.
func localHardwareSummary() *swarmoverview.Hardware {
	localHWMu.Lock()
	defer localHWMu.Unlock()
	if localHWLast != nil && time.Since(localHWAt) < time.Minute {
		return localHWLast
	}
	hw := probeLocalHardware()
	out := &swarmoverview.Hardware{
		CPUCores: hw.CPUCores,
		CPUModel: localCPUModel(),
		RAMBytes: int64(hw.RAMGB) << 30,
	}
	if hw.GPUCount > 0 {
		if hw.GPUCount > 1 {
			out.GPUClass = fmt.Sprintf("%d x %s", hw.GPUCount, hw.GPUClass)
		} else {
			out.GPUClass = hw.GPUClass
		}
		out.Runtime = "cuda"
		out.VRAMBytes = int64(hw.VRAMGB) << 30
	} else {
		out.GPUClass = "CPU only"
	}
	localHWLast, localHWAt = out, time.Now()
	return out
}

func localCPUModel() string {
	if m := localCPUModelWindows(); m != "" {
		return m
	}
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "model name") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return ""
}
