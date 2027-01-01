package remotemodel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/remotejob"
	"skeinworks/shim/internal/node/swarmdecomp"
)

// ServerPolicy authorizes and inspects local state for remote model control.
// Every machine runs its own Server and has the final say over its own models.
type ServerPolicy struct {
	MachineID    string
	MachineLabel string

	// Permission checks (all fail closed when nil).
	CanSeeModels     func(callerPeerID string) bool
	CanControlModels func(callerPeerID string) bool
	IsMinorCaller    func(callerPrincipal, callerRole string) bool

	// Live workload checks: return active and queued job counts on this machine.
	BusyCounts func() (active int, queued int)

	// Memory budget on this machine.
	MemoryBudget func() MemoryBudget

	// ExternalModels returns models currently running on this machine that were
	// started outside HandySwarm's ModelLifecycleManager.
	ExternalModels func() []ExternalModelInfo

	// Rate limit per peer per minute (default DefaultRatePerMin).
	RatePerMin int
}

// Server handles authenticated peer requests on /lan/v1/models/* and
// /sync/v1/models/*, reusing swarmdecomp.ModelLifecycleManager directly.
type resultKey struct { peerID, reqID string }

type Server struct {
	lifecycle *swarmdecomp.ModelLifecycleManager
	policy    ServerPolicy

	mu         sync.Mutex
	handedOver map[string]bool
	inflight   map[string]map[string]context.CancelFunc // peerID -> reqID -> cancel
	results    map[resultKey]ControlResult                 // peerID:reqID -> cached result
	rate       map[string][]time.Time
	audit      []AuditRecord
}

// NewServer constructs a remote model control Server backed by lifecycle.
func NewServer(lifecycle *swarmdecomp.ModelLifecycleManager, policy ServerPolicy) *Server {
	if policy.RatePerMin <= 0 {
		policy.RatePerMin = DefaultRatePerMin
	}
	return &Server{
		lifecycle:  lifecycle,
		policy:     policy,
		handedOver: make(map[string]bool),
		inflight:   make(map[string]map[string]context.CancelFunc),
		results:    make(map[resultKey]ControlResult),
		rate:       make(map[string][]time.Time),
	}
}

// HandOverExternal marks an externally started model ID as handed over to
// HandySwarm by a person on this machine (or revokes handover when false).
func (s *Server) HandOverExternal(modelID string, handedOver bool) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if handedOver {
		s.handedOver[modelID] = true
	} else {
		delete(s.handedOver, modelID)
	}
}

// IsHandedOver reports whether a local owner handed over an externally started model.
func (s *Server) IsHandedOver(modelID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handedOver[strings.TrimSpace(modelID)]
}

// CancelAllForCaller immediately cancels any in-flight model-control request
// initiated by peerID (for example when that peer is unpaired mid-request).
func (s *Server) CancelAllForCaller(peerID string) int {
	s.mu.Lock()
	byReq := s.inflight[peerID]
	delete(s.inflight, peerID)
	s.mu.Unlock()
	for _, cancel := range byReq {
		if cancel != nil {
			cancel()
		}
	}
	return len(byReq)
}

// AuditRecords returns a copy of the audit log (newest last).
func (s *Server) AuditRecords() []AuditRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuditRecord, len(s.audit))
	copy(out, s.audit)
	return out
}

// RecordAudit appends an audit record (used by local callers and client sends).
func (s *Server) RecordAudit(rec AuditRecord) {
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = append(s.audit, rec)
	if len(s.audit) > 500 {
		s.audit = s.audit[len(s.audit)-500:]
	}
}

// Inventory builds the current safe InventoryView for this machine.
func (s *Server) Inventory() InventoryView {
	var mem MemoryBudget
	if s.policy.MemoryBudget != nil {
		mem = s.policy.MemoryBudget()
	}
	active, queued := 0, 0
	if s.policy.BusyCounts != nil {
		active, queued = s.policy.BusyCounts()
	}

	var externals []ExternalModelInfo
	extByModel := make(map[string]ExternalModelInfo)
	if s.policy.ExternalModels != nil {
		for _, em := range s.policy.ExternalModels() {
			if em.State == "" {
				em.State = ExternalStateLabel
			}
			if s.IsHandedOver(em.ModelID) {
				em.HandedOver = true
			}
			externals = append(externals, em)
			extByModel[strings.ToLower(strings.TrimSpace(em.ModelID))] = em
		}
	}

	var profiles []ProfileSummary
	if s.lifecycle != nil {
		for _, p := range s.lifecycle.Profiles() {
			running := s.lifecycle.IsRunning(p.WorkerID)
			state := "stopped"
			if running {
				state = "running"
			}
			extStarted := false
			handed := false
			if !running && p.ModelID != "" {
				if em, ok := extByModel[strings.ToLower(strings.TrimSpace(p.ModelID))]; ok {
					extStarted = true
					handed = em.HandedOver
					if handed {
						state = "handed over (started outside HandySwarm)"
					} else {
						state = ExternalStateLabel
					}
				}
			}
			profiles = append(profiles, ProfileSummary{
				WorkerID:           p.WorkerID,
				ModelID:            p.ModelID,
				ModelFamily:        p.ModelFamily,
				EstimatedVRAMBytes: p.EstimatedVRAMBytes,
				EstimatedRAMBytes:  p.EstimatedRAMBytes,
				EstimatedLoadSec:   p.EstimatedLoadSec,
				Running:            running,
				State:              state,
				ExternallyStarted:  extStarted,
				HandedOver:         handed,
			})
		}
	}

	return InventoryView{
		MachineID:          s.policy.MachineID,
		MachineLabel:       s.policy.MachineLabel,
		Online:             true,
		TotalVRAMBytes:     mem.TotalVRAMBytes,
		AvailableVRAMBytes: mem.AvailableVRAMBytes,
		TotalRAMBytes:      mem.TotalRAMBytes,
		AvailableRAMBytes:  mem.AvailableRAMBytes,
		BusyJobs:           active,
		QueuedJobs:         queued,
		Profiles:           profiles,
		ExternalModels:     externals,
		UpdatedAt:          time.Now().UTC(),
	}
}

// ServeSubpath serves /status, /start, /stop, and /swap after peer
// authentication and replay-nonce checks have already succeeded at the link
// layer (lanpeer / nodelink).
func (s *Server) ServeSubpath(w http.ResponseWriter, r *http.Request, callerPeerID, callerPrincipal, callerRole, subpath string) {
	subpath = strings.TrimPrefix(subpath, "/")
	switch {
	case r.Method == http.MethodGet && subpath == "status":
		s.handleStatus(w, callerPeerID, callerPrincipal, callerRole)
	case r.Method == http.MethodPost && (subpath == ActionStart || subpath == ActionStop || subpath == ActionSwap):
		s.handleControl(w, r, callerPeerID, callerPrincipal, callerRole, subpath)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_model_route"})
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, callerPeerID, callerPrincipal, callerRole string) {
	if s.policy.IsMinorCaller != nil && s.policy.IsMinorCaller(callerPrincipal, callerRole) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "minor_not_permitted"})
		return
	}
	canSee := s.policy.CanSeeModels != nil && s.policy.CanSeeModels(callerPeerID)
	canCtrl := s.policy.CanControlModels != nil && s.policy.CanControlModels(callerPeerID)
	if !canSee && !canCtrl {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "peer_not_permitted_to_see_models"})
		return
	}
	writeJSON(w, http.StatusOK, s.Inventory())
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request, callerPeerID, callerPrincipal, callerRole, action string) {
	start := time.Now()
	if !s.allowRate(callerPeerID, start) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limit_exceeded"})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request_body"})
		return
	}
	if len(body) > MaxRequestBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_too_large"})
		return
	}

	// Reject unknown fields (e.g. if a caller tries to pass binary_path, args,
	// health_url, addresses, or keys).
	var req ControlRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request_fields"})
		return
	}
	req.Action = action
	req.ProfileID = strings.TrimSpace(req.ProfileID)
	req.RequestID = strings.TrimSpace(req.RequestID)
	if req.RequestID == "" {
		req.RequestID = fmt.Sprintf("req-%d", time.Now().UnixNano())
	}

	// Idempotency check.
	cacheKey := resultKey{peerID: callerPeerID, reqID: req.RequestID}
	s.mu.Lock()
	if prev, ok := s.results[cacheKey]; ok {
		s.mu.Unlock()
		writeJSON(w, httpStatusForResult(prev), prev)
		return
	}
	s.mu.Unlock()

	res, code := s.ExecuteControl(r.Context(), callerPeerID, callerPrincipal, callerRole, req, false)

	s.mu.Lock()
	s.results[cacheKey] = res
	if len(s.results) > 200 {
		for k := range s.results {
			delete(s.results, k)
			if len(s.results) <= 150 {
				break
			}
		}
	}
	s.mu.Unlock()

	writeJSON(w, code, res)
}

// ExecuteControl runs a start/stop/swap request on this machine. When
// isLocalOwner is true, peer permission checks are bypassed (the machine's own
// owner is acting on their own machine), while safety checks (known profile,
// busy/queued, externally started without handover, memory fit, rollback) still
// apply.
func (s *Server) ExecuteControl(ctx context.Context, callerPeerID, callerPrincipal, callerRole string, req ControlRequest, isLocalOwner bool) (ControlResult, int) {
	start := time.Now()
	makeRes := func(status, reason string) ControlResult {
		return ControlResult{
			RequestID:    req.RequestID,
			Action:       req.Action,
			Status:       status,
			MachineID:    s.policy.MachineID,
			MachineLabel: s.policy.MachineLabel,
			Reason:       reason,
			DurationMS:   time.Since(start).Milliseconds(),
			Inventory:    s.Inventory(),
		}
	}
	recordAndReturn := func(res ControlResult, code int) (ControlResult, int) {
		s.RecordAudit(AuditRecord{
			Timestamp:      time.Now().UTC(),
			Direction:      "received",
			PeerNodeID:     callerPeerID,
			Caller:         callerPrincipal,
			RequestID:      req.RequestID,
			Action:         req.Action,
			ProfileID:      req.ProfileID,
			StopProfileIDs: append([]string(nil), req.StopProfileIDs...),
			Status:         res.Status,
			Reason:         res.Reason,
			DurationMS:     res.DurationMS,
		})
		return res, code
	}

	// 1. Authorization checks (remote peers only).
	if !isLocalOwner {
		if s.policy.IsMinorCaller != nil && s.policy.IsMinorCaller(callerPrincipal, callerRole) {
			return recordAndReturn(makeRes(StatusRefused, "minor_not_permitted"), http.StatusForbidden)
		}
		if s.policy.CanControlModels == nil || !s.policy.CanControlModels(callerPeerID) {
			return recordAndReturn(makeRes(StatusRefused, "peer_not_permitted_to_control_models"), http.StatusForbidden)
		}
	}

	if s.lifecycle == nil {
		return recordAndReturn(makeRes(StatusRefused, "lifecycle_manager_unavailable"), http.StatusServiceUnavailable)
	}

	// 2. Validate action and profile IDs exist on the receiver.
	if req.Action != ActionStart && req.Action != ActionStop && req.Action != ActionSwap {
		return recordAndReturn(makeRes(StatusRefused, "invalid_action"), http.StatusBadRequest)
	}

	var startProf swarmdecomp.ModelLaunchProfile
	if req.Action == ActionStart || req.Action == ActionSwap {
		if req.ProfileID == "" {
			return recordAndReturn(makeRes(StatusRefused, "missing_profile_id"), http.StatusBadRequest)
		}
		p, ok := s.lifecycle.Profile(req.ProfileID)
		if !ok {
			return recordAndReturn(makeRes(StatusRefused, "unknown_profile"), http.StatusNotFound)
		}
		startProf = p
	}

	// Normalize stop profile list.
	var stopIDs []string
	if req.Action == ActionStop {
		if len(req.StopProfileIDs) > 0 {
			stopIDs = append(stopIDs, req.StopProfileIDs...)
		} else if req.ProfileID != "" {
			stopIDs = append(stopIDs, req.ProfileID)
		}
		if len(stopIDs) == 0 {
			return recordAndReturn(makeRes(StatusRefused, "missing_profile_id"), http.StatusBadRequest)
		}
	} else if req.Action == ActionSwap {
		if len(req.StopProfileIDs) > 0 {
			stopIDs = append(stopIDs, req.StopProfileIDs...)
		} else {
			// Default swap stops all currently running managed profiles other than target.
			for _, p := range s.lifecycle.Profiles() {
				if p.WorkerID != req.ProfileID && s.lifecycle.IsRunning(p.WorkerID) {
					stopIDs = append(stopIDs, p.WorkerID)
				}
			}
		}
	}

	// Check every named stop profile exists on the receiver and is not externally started.
	extMap := s.externalByModelLower()
	for _, id := range stopIDs {
		id = strings.TrimSpace(id)
		prof, ok := s.lifecycle.Profile(id)
		if !ok {
			// If the caller tried to stop an externally started model by model ID,
			// give the clear outside-started refusal.
			if em, ext := extMap[strings.ToLower(id)]; ext && !em.HandedOver {
				return recordAndReturn(makeRes(StatusRefused, ExternalStateLabel+": must be handed over on this machine first"), http.StatusConflict)
			}
			return recordAndReturn(makeRes(StatusRefused, "unknown_profile: "+id), http.StatusNotFound)
		}
		if !s.lifecycle.IsRunning(prof.WorkerID) && prof.ModelID != "" {
			if em, ext := extMap[strings.ToLower(strings.TrimSpace(prof.ModelID))]; ext && !em.HandedOver {
				return recordAndReturn(makeRes(StatusRefused, ExternalStateLabel+": must be handed over on this machine first"), http.StatusConflict)
			}
		}
	}

	// Also refuse swapping onto a machine that has an un-handed-over external model
	// when the target profile's model is already externally started.
	if req.Action == ActionSwap && startProf.ModelID != "" {
		if em, ext := extMap[strings.ToLower(strings.TrimSpace(startProf.ModelID))]; ext && !em.HandedOver {
			return recordAndReturn(makeRes(StatusRefused, ExternalStateLabel+": must be handed over on this machine first"), http.StatusConflict)
		}
	}

	// 3. Busy / queued check for stop or swap.
	if req.Action == ActionStop || req.Action == ActionSwap {
		if s.policy.BusyCounts != nil {
			active, queued := s.policy.BusyCounts()
			if active > 0 || queued > 0 {
				return recordAndReturn(makeRes(StatusRefused, fmt.Sprintf("machine_busy: %d active job(s), %d queued", active, queued)), http.StatusConflict)
			}
		}
	}

	// 4. Memory fit check for start or swap.
	if req.Action == ActionStart || req.Action == ActionSwap {
		if reason := s.checkMemoryFit(startProf, stopIDs); reason != "" {
			return recordAndReturn(makeRes(StatusRefused, reason), http.StatusUnprocessableEntity)
		}
	}

	// 5. Register cancellable context so unpair mid-request aborts cleanly.
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.trackInflight(callerPeerID, req.RequestID, cancel)
	defer s.untrackInflight(callerPeerID, req.RequestID)

	// Re-check permission right before mutating (guards race with concurrent unpair).
	if !isLocalOwner && (s.policy.CanControlModels == nil || !s.policy.CanControlModels(callerPeerID)) {
		return recordAndReturn(makeRes(StatusRefused, "peer_not_permitted_to_control_models"), http.StatusForbidden)
	}

	// 6. Execute via ModelLifecycleManager.
	switch req.Action {
	case ActionStart:
		if _, err := s.lifecycle.StartModel(reqCtx, req.ProfileID, swarmdecomp.ModelRuntimeSettings{}); err != nil {
			if errors.Is(err, context.Canceled) || reqCtx.Err() != nil {
				return recordAndReturn(makeRes(StatusFailed, "request_cancelled"), http.StatusConflict)
			}
			return recordAndReturn(makeRes(StatusFailed, "start_failed: "+err.Error()), http.StatusBadGateway)
		}
		res := makeRes(StatusSucceeded, "")
		res.StartedProfile = req.ProfileID
		return recordAndReturn(res, http.StatusOK)

	case ActionStop:
		var stopped []string
		for _, id := range stopIDs {
			if err := s.lifecycle.StopModel(reqCtx, id); err != nil {
				if errors.Is(err, swarmdecomp.ErrLifecycleNotRunning) {
					continue
				}
				if errors.Is(err, context.Canceled) || reqCtx.Err() != nil {
					return recordAndReturn(makeRes(StatusFailed, "request_cancelled"), http.StatusConflict)
				}
				return recordAndReturn(makeRes(StatusFailed, "stop_failed: "+err.Error()), http.StatusBadGateway)
			}
			stopped = append(stopped, id)
		}
		res := makeRes(StatusSucceeded, "")
		res.StoppedProfiles = stopped
		return recordAndReturn(res, http.StatusOK)

	case ActionSwap:
		swapRes, err := s.lifecycle.SwapModelsWithRollback(reqCtx, stopIDs, req.ProfileID, swarmdecomp.ModelRuntimeSettings{})
		if err != nil {
			status := StatusFailed
			reason := "swap_failed: " + err.Error()
			if len(swapRes.RolledBack) > 0 {
				status = StatusRolledBack
				reason = fmt.Sprintf("start_failed_rolled_back: %v (restored: %s)", err, strings.Join(swapRes.RolledBack, ", "))
			} else if errors.Is(err, context.Canceled) || reqCtx.Err() != nil {
				reason = "request_cancelled"
			}
			res := makeRes(status, reason)
			res.StoppedProfiles = swapRes.Stopped
			res.RolledBackProfiles = swapRes.RolledBack
			return recordAndReturn(res, http.StatusBadGateway)
		}
		res := makeRes(StatusSucceeded, "")
		res.StartedProfile = req.ProfileID
		res.StoppedProfiles = swapRes.Stopped
		return recordAndReturn(res, http.StatusOK)
	}

	return recordAndReturn(makeRes(StatusRefused, "invalid_action"), http.StatusBadRequest)
}

func (s *Server) checkMemoryFit(target swarmdecomp.ModelLaunchProfile, stopIDs []string) string {
	if s.policy.MemoryBudget == nil {
		return ""
	}
	mem := s.policy.MemoryBudget()
	// Account for VRAM/RAM that will be freed by stopping stopIDs during a swap.
	var freedVRAM, freedRAM int64
	for _, id := range stopIDs {
		if s.lifecycle != nil && s.lifecycle.IsRunning(id) {
			if p, ok := s.lifecycle.Profile(id); ok {
				freedVRAM += p.EstimatedVRAMBytes
				freedRAM += p.EstimatedRAMBytes
			}
		}
	}

	if target.EstimatedVRAMBytes > 0 {
		avail := mem.AvailableVRAMBytes + freedVRAM
		if mem.TotalVRAMBytes > 0 && avail > mem.TotalVRAMBytes {
			avail = mem.TotalVRAMBytes
		}
		if avail > 0 && target.EstimatedVRAMBytes > avail {
			return fmt.Sprintf("model_does_not_fit_memory: needs %.1f GiB VRAM, %.1f GiB available",
				float64(target.EstimatedVRAMBytes)/(1024*1024*1024),
				float64(avail)/(1024*1024*1024))
		}
		if mem.TotalVRAMBytes > 0 && target.EstimatedVRAMBytes > mem.TotalVRAMBytes {
			return fmt.Sprintf("model_does_not_fit_memory: needs %.1f GiB VRAM, machine has %.1f GiB total",
				float64(target.EstimatedVRAMBytes)/(1024*1024*1024),
				float64(mem.TotalVRAMBytes)/(1024*1024*1024))
		}
	}
	if target.EstimatedRAMBytes > 0 {
		avail := mem.AvailableRAMBytes + freedRAM
		if mem.TotalRAMBytes > 0 && avail > mem.TotalRAMBytes {
			avail = mem.TotalRAMBytes
		}
		if avail > 0 && target.EstimatedRAMBytes > avail {
			return fmt.Sprintf("model_does_not_fit_memory: needs %.1f GiB RAM, %.1f GiB available",
				float64(target.EstimatedRAMBytes)/(1024*1024*1024),
				float64(avail)/(1024*1024*1024))
		}
	}
	return ""
}

func (s *Server) externalByModelLower() map[string]ExternalModelInfo {
	out := make(map[string]ExternalModelInfo)
	if s.policy.ExternalModels == nil {
		return out
	}
	for _, em := range s.policy.ExternalModels() {
		if s.IsHandedOver(em.ModelID) {
			em.HandedOver = true
		}
		out[strings.ToLower(strings.TrimSpace(em.ModelID))] = em
	}
	return out
}

func (s *Server) trackInflight(peerID, reqID string, cancel context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight[peerID] == nil {
		s.inflight[peerID] = make(map[string]context.CancelFunc)
	}
	s.inflight[peerID][reqID] = cancel
}

func (s *Server) untrackInflight(peerID, reqID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.inflight[peerID]; m != nil {
		delete(m, reqID)
		if len(m) == 0 {
			delete(s.inflight, peerID)
		}
	}
}

func (s *Server) allowRate(peerID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	var kept []time.Time
	for _, ts := range s.rate[peerID] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.policy.RatePerMin {
		s.rate[peerID] = kept
		return false
	}
	s.rate[peerID] = append(kept, now)
	return true
}

func httpStatusForResult(res ControlResult) int {
	switch res.Status {
	case StatusSucceeded:
		return http.StatusOK
	case StatusRefused:
		if strings.Contains(res.Reason, "not_permitted") {
			return http.StatusForbidden
		}
		if strings.Contains(res.Reason, "unknown_profile") {
			return http.StatusNotFound
		}
		if strings.Contains(res.Reason, "does_not_fit") {
			return http.StatusUnprocessableEntity
		}
		return http.StatusConflict
	default:
		return http.StatusBadGateway
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Re-export NonceGuard constructor reference so callers share the exact same
// collision-free nonce guard as remotejob.
var _ = remotejob.NewNonceGuard
var _ = sort.Strings
