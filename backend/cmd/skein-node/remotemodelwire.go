package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/remotejob"
	"skeinworks/shim/internal/node/remotemodel"
	"skeinworks/shim/internal/node/swarmdecomp"
)

const (
	remoteModelsPrefix   = "/v1/swarm/remote-models"
	peerModelsPathPrefix = "/sync/v1/models"
)

type remoteModelWiring struct {
	proc   *nodeProc
	nodeID string
	label  string
	server *remotemodel.Server
	client *remotemodel.HTTPClient
	nonces *remotejob.NonceGuard

	mu         sync.Mutex
	sentAudit  []remotemodel.AuditRecord
	swapEvents []remotemodel.SwapDecision
}

func registerRemoteModels(p *nodeProc, _ string) {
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
	label := "model-host-0"
	if p.lanPeer != nil && strings.TrimSpace(p.lanPeer.displayName()) != "" {
		label = p.lanPeer.displayName()
	}

	var lm *swarmdecomp.ModelLifecycleManager
	if p.swarm != nil {
		lm = p.swarm.lifecycle
	}

	w := &remoteModelWiring{
		proc:   p,
		nodeID: nodeID,
		label:  label,
		nonces: remotejob.NewNonceGuard(10 * time.Minute),
	}

	w.server = remotemodel.NewServer(lm, remotemodel.ServerPolicy{
		MachineID:    nodeID,
		MachineLabel: label,
		CanSeeModels: func(callerPeerID string) bool {
			if p.remoteJobs == nil {
				return false
			}
			return p.remoteJobs.PermissionFor(callerPeerID).SeeModels
		},
		CanControlModels: func(callerPeerID string) bool {
			if p.remoteJobs == nil {
				return false
			}
			return p.remoteJobs.PermissionFor(callerPeerID).ControlModels
		},
		IsMinorCaller: func(_, role string) bool {
			return strings.EqualFold(strings.TrimSpace(role), "minor")
		},
		BusyCounts: func() (int, int) {
			if p.remoteJobs == nil || p.remoteJobs.server == nil {
				return 0, 0
			}
			return p.remoteJobs.server.ActiveCount(), 0
		},
		MemoryBudget: func() remotemodel.MemoryBudget {
			var totalVRAM, availVRAM, totalRAM, availRAM int64
			if p.swarm != nil && p.swarm.switchboard != nil {
				for _, h := range p.swarm.switchboard.Snapshot().Hosts {
					totalVRAM += int64(h.AvailableVRAMMB) * 1024 * 1024
					availVRAM += int64(h.AvailableVRAMMB) * 1024 * 1024
					totalRAM += int64(h.AvailableRAMMB) * 1024 * 1024
					availRAM += int64(h.AvailableRAMMB) * 1024 * 1024
				}
			}
			if totalRAM == 0 {
				// Fallback to host /proc/meminfo when available on Linux.
				totalRAM, availRAM = readLinuxMeminfoBytes()
			}
			tel := readOverviewTelemetry()
			if totalVRAM > 0 && tel.VRAMUsedPct != nil {
				freeFrac := 1.0 - (*tel.VRAMUsedPct / 100.0)
				if freeFrac < 0 {
					freeFrac = 0
				}
				availVRAM = int64(float64(totalVRAM) * freeFrac)
			}
			return remotemodel.MemoryBudget{
				TotalVRAMBytes:     totalVRAM,
				AvailableVRAMBytes: availVRAM,
				TotalRAMBytes:      totalRAM,
				AvailableRAMBytes:  availRAM,
			}
		},
		ExternalModels: func() []remotemodel.ExternalModelInfo {
			return w.detectExternalModels()
		},
	})

	w.client = remotemodel.NewHTTPClient(
		&http.Client{Timeout: 90 * time.Second},
		func(req *http.Request, body []byte, transport string) error {
			if transport == "lan" && p.lanPeer != nil {
				signed, err := p.lanPeer.newSignedModelRequest(req.Context(), req.Method, req.URL.String(), body)
				if err != nil {
					return err
				}
				for k, vv := range signed.Header {
					req.Header[k] = vv
				}
			}
			return nil
		},
		func(rec remotemodel.AuditRecord) {
			w.mu.Lock()
			w.sentAudit = append(w.sentAudit, rec)
			if len(w.sentAudit) > 500 {
				w.sentAudit = w.sentAudit[len(w.sentAudit)-500:]
			}
			w.mu.Unlock()
		},
	)

	p.remoteModels = w

	// Mount authenticated /sync/v1/models/* on household nodelink PeerHandler.
	if p.household != nil {
		p.household.SetModelsHandler(http.HandlerFunc(func(wResp http.ResponseWriter, r *http.Request) {
			caller := strings.TrimSpace(r.Header.Get(nodelink.HeaderNode))
			if nonce := strings.TrimSpace(r.Header.Get(lanHeaderNonce)); nonce != "" {
				if !w.nonces.CheckAndRemember(caller, nonce, time.Now()) {
					writeGate89(wResp, http.StatusForbidden, map[string]string{"error": "replay_detected", "reason": "replay_detected"})
					return
				}
			}
			sub := strings.TrimPrefix(r.URL.Path, peerModelsPathPrefix)
			w.server.ServeSubpath(wResp, r, caller, caller, "", sub)
		}))
	}
}

// RevokePeer cancels any in-flight model-control operations for peerID when
// unpaired (remoteJobs.RevokePeer already wipes PeerPermission including ControlModels).
func (w *remoteModelWiring) RevokePeer(peerID string) {
	if w == nil || w.server == nil {
		return
	}
	w.server.CancelAllForCaller(peerID)
}

// CancelPeer cancels any in-flight model-control operations for peerID.
func (w *remoteModelWiring) CancelPeer(peerID string) {
	if w == nil || w.server == nil {
		return
	}
	w.server.CancelAllForCaller(peerID)
}

// detectExternalModels compares running models discovered on configured local
// engines against profiles managed by ModelLifecycleManager. Any running model
// not launched by HandySwarm is reported as "started outside HandySwarm".
func (w *remoteModelWiring) detectExternalModels() []remotemodel.ExternalModelInfo {
	if w == nil || w.proc == nil || w.proc.swarm == nil {
		return nil
	}
	managed := make(map[string]bool)
	if w.proc.swarm.lifecycle != nil {
		for _, rm := range w.proc.swarm.lifecycle.Status().RunningModels {
			managed[strings.ToLower(strings.TrimSpace(rm.WorkerID))] = true
			if prof, ok := w.proc.swarm.lifecycle.Profile(rm.WorkerID); ok && prof.ModelID != "" {
				managed[strings.ToLower(strings.TrimSpace(prof.ModelID))] = true
			}
		}
	}
	// Check live running models reported by local overview / engine probes.
	var out []remotemodel.ExternalModelInfo
	seen := make(map[string]bool)
	if w.proc.swarm.switchboard != nil {
		for _, wk := range w.proc.swarm.switchboard.Snapshot().AwakeWorkers {
			mid := strings.TrimSpace(wk.ID)
			key := strings.ToLower(mid)
			if key == "" || managed[key] || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, remotemodel.ExternalModelInfo{
				ModelID:    mid,
				EngineID:   wk.HostID,
				State:      remotemodel.ExternalStateLabel,
				HandedOver: w.server != nil && w.server.IsHandedOver(mid),
			})
		}
	}
	return out
}

// peerCandidates gathers live model inventories for local + paired LAN peers.
func (w *remoteModelWiring) peerCandidates(ctx context.Context) []remotemodel.PeerCandidate {
	var cands []remotemodel.PeerCandidate
	localInv := w.server.Inventory()
	cands = append(cands, remotemodel.PeerCandidate{
		MachineID:   w.nodeID,
		Label:       w.label,
		Transport:   "local",
		CanControl:  true,
		CanSendJobs: true,
		Online:      true,
		Inventory:   localInv,
	})
	if w.proc == nil || w.proc.lanPeer == nil {
		return cands
	}
	for _, pr := range w.proc.lanPeer.PairedPeers() {
		baseURL := "http://" + strings.TrimSpace(pr.Addr)
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		inv, err := w.client.FetchStatus(pCtx, pr.NodeID, baseURL, "lan")
		cancel()
		if err != nil {
			cands = append(cands, remotemodel.PeerCandidate{
				MachineID:   pr.NodeID,
				Label:       pr.DisplayName,
				Transport:   "lan",
				BaseURL:     baseURL,
				CanControl:  false,
				CanSendJobs: false,
				Online:      false,
				Inventory: remotemodel.InventoryView{
					MachineID:    pr.NodeID,
					MachineLabel: pr.DisplayName,
					Online:       false,
				},
			})
			continue
		}
		cands = append(cands, remotemodel.PeerCandidate{
			MachineID:   pr.NodeID,
			Label:       pr.DisplayName,
			Transport:   "lan",
			BaseURL:     baseURL,
			CanControl:  true, // receiver still enforces its own control_models gate
			CanSendJobs: true,
			Online:      true,
			Inventory:   inv,
		})
	}
	return cands
}

// TryTaskDrivenSwap checks if any idle machine already hosts neededModel; if
// not, finds an idle permitted machine where a matching profile fits, weighs
// load time against estimatedWaitSec, requests the swap, and records the reason.
func (w *remoteModelWiring) TryTaskDrivenSwap(ctx context.Context, neededModel string, estimatedWaitSec int) (remotemodel.SwapDecision, *remotemodel.ControlResult, error) {
	if w == nil || strings.TrimSpace(neededModel) == "" {
		return remotemodel.SwapDecision{}, nil, nil
	}
	cands := w.peerCandidates(ctx)
	reqID := fmt.Sprintf("task-swap-%d", time.Now().UnixNano())
	dec, res, err := remotemodel.ExecuteTaskDrivenSwap(ctx, reqID, neededModel, cands, estimatedWaitSec, w.server, w.client)
	if dec.ShouldSwap {
		w.mu.Lock()
		w.swapEvents = append(w.swapEvents, dec)
		if len(w.swapEvents) > 100 {
			w.swapEvents = w.swapEvents[len(w.swapEvents)-100:]
		}
		w.mu.Unlock()
	}
	return dec, res, err
}

// handleRemoteModelRoutes serves owner-facing API routes under /v1/swarm/remote-models/*.
func (s *swarmWiring) handleRemoteModelRoutes(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, remoteModelsPrefix+"/") {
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
	if s.proc == nil || s.proc.remoteModels == nil {
		writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "remote_models_unavailable"})
		return true
	}
	rmw := s.proc.remoteModels

	switch r.URL.Path {
	case remoteModelsPrefix + "/status":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		type machineRow struct {
			MachineID   string                    `json:"machine_id"`
			Label       string                    `json:"label"`
			IsLocal     bool                      `json:"is_local"`
			Online      bool                      `json:"online"`
			Addr        string                    `json:"addr,omitempty"`
			Permissions *remotejob.PeerPermission `json:"permissions,omitempty"`
			Inventory   remotemodel.InventoryView `json:"inventory"`
			FetchError  string                    `json:"fetch_error,omitempty"`
		}
		rows := []machineRow{
			{
				MachineID: rmw.nodeID,
				Label:     rmw.label,
				IsLocal:   true,
				Online:    true,
				Inventory: rmw.server.Inventory(),
			},
		}
		if s.proc.lanPeer != nil {
			for _, pr := range s.proc.lanPeer.PairedPeers() {
				var perm *remotejob.PeerPermission
				if s.proc.remoteJobs != nil {
					pp := s.proc.remoteJobs.PermissionFor(pr.NodeID)
					perm = &pp
				}
				baseURL := "http://" + strings.TrimSpace(pr.Addr)
				pCtx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
				inv, err := rmw.client.FetchStatus(pCtx, pr.NodeID, baseURL, "lan")
				cancel()
				row := machineRow{
					MachineID:   pr.NodeID,
					Label:       pr.DisplayName,
					IsLocal:     false,
					Online:      err == nil,
					Addr:        pr.Addr,
					Permissions: perm,
					Inventory:   inv,
				}
				if err != nil {
					row.FetchError = err.Error()
					row.Inventory = remotemodel.InventoryView{
						MachineID:    pr.NodeID,
						MachineLabel: pr.DisplayName,
						Online:       false,
					}
				}
				rows = append(rows, row)
			}
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"machines":   rows,
			"can_manage": s.lanPairingManager(r),
		})
		return true

	case remoteModelsPrefix + "/action":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		if !s.lanPairingManager(r) {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "admin_required"})
			return true
		}
		var req struct {
			MachineID      string   `json:"machine_id"`
			Action         string   `json:"action"`
			ProfileID      string   `json:"profile_id,omitempty"`
			StopProfileIDs []string `json:"stop_profile_ids,omitempty"`
			Reason         string   `json:"reason,omitempty"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		ctrlReq := remotemodel.ControlRequest{
			RequestID:      fmt.Sprintf("ui-%d", time.Now().UnixNano()),
			Action:         strings.TrimSpace(req.Action),
			ProfileID:      strings.TrimSpace(req.ProfileID),
			StopProfileIDs: req.StopProfileIDs,
			Reason:         strings.TrimSpace(req.Reason),
		}
		targetID := strings.TrimSpace(req.MachineID)
		if targetID == "" || targetID == rmw.nodeID {
			res, _ := rmw.server.ExecuteControl(r.Context(), rmw.nodeID, principal, "owner", ctrlReq, true)
			writeGate89(w, http.StatusOK, res)
			return true
		}
		// Find paired LAN peer.
		var peerAddr string
		if s.proc.lanPeer != nil {
			for _, pr := range s.proc.lanPeer.PairedPeers() {
				if pr.NodeID == targetID {
					peerAddr = strings.TrimSpace(pr.Addr)
					break
				}
			}
		}
		if peerAddr == "" {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "unknown_paired_machine"})
			return true
		}
		res, err := rmw.client.SendControl(r.Context(), targetID, "http://"+peerAddr, "lan", ctrlReq)
		if err != nil {
			writeGate89(w, http.StatusBadGateway, map[string]string{"error": "peer_request_failed", "reason": err.Error()})
			return true
		}
		// Return 200 with the structured ControlResult so the Swarm UI displays the
		// receiver's exact plain refusal or rollback reason (peer link still returns 4xx/5xx).
		writeGate89(w, http.StatusOK, res)
		return true

	case remoteModelsPrefix + "/handover":
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		if !s.lanPairingManager(r) {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "admin_required"})
			return true
		}
		var req struct {
			ModelID    string `json:"model_id"`
			HandedOver bool   `json:"handed_over"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return true
		}
		rmw.server.HandOverExternal(req.ModelID, req.HandedOver)
		writeGate89(w, http.StatusOK, map[string]any{
			"ok":        true,
			"inventory": rmw.server.Inventory(),
		})
		return true

	case remoteModelsPrefix + "/audit":
		if r.Method != http.MethodGet {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return true
		}
		rmw.mu.Lock()
		sent := make([]remotemodel.AuditRecord, len(rmw.sentAudit))
		copy(sent, rmw.sentAudit)
		swaps := make([]remotemodel.SwapDecision, len(rmw.swapEvents))
		copy(swaps, rmw.swapEvents)
		rmw.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{
			"sent":        sent,
			"received":    rmw.server.AuditRecords(),
			"task_swaps":  swaps,
		})
		return true
	}

	writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	return true
}

func readLinuxMeminfoBytes() (total, avail int64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = kb * 1024
		case "MemAvailable:":
			avail = kb * 1024
		}
	}
	return total, avail
}
