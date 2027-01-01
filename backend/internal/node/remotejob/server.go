package remotejob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ExecOutput is returned by the local model executor hooked into Server.
type ExecOutput struct {
	Output       string
	Files        []FileOutput
	Model        string
	ModelFamily  string
	Evidence     Evidence
}

// Executor runs one validated unit of work on the local machine using local
// engines and local keystore credentials (never transmitted over the wire).
type Executor func(ctx context.Context, unit Unit) (ExecOutput, error)

// ServerConfig configures the receiving-side remote job server.
type ServerConfig struct {
	MachineID    string
	MachineLabel string
	PolicyFor    func(peerNodeID string) ReceiverPolicy
	Execute      Executor
	OnAudit      func(AuditRecord)
	Clock        func() time.Time
}

type jobEntry struct {
	callerPeer string
	unit       Unit
	status     StatusView
	result     Result
	cancel     context.CancelFunc
}

// Server manages authenticated remote jobs on a receiving machine.
type Server struct {
	cfg    ServerConfig
	mu     sync.Mutex
	jobs   map[string]*jobEntry
	active int
	audit  []AuditRecord
}

// NewServer constructs a remote job server.
func NewServer(cfg ServerConfig) *Server {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Server{
		cfg:  cfg,
		jobs: make(map[string]*jobEntry),
	}
}

func (s *Server) recordAudit(rec AuditRecord) {
	if rec.Timestamp.IsZero() {
		rec.Timestamp = s.cfg.Clock()
	}
	s.mu.Lock()
	s.audit = append(s.audit, rec)
	if len(s.audit) > 500 {
		s.audit = s.audit[len(s.audit)-500:]
	}
	s.mu.Unlock()
	if s.cfg.OnAudit != nil {
		s.cfg.OnAudit(rec)
	}
}

// AuditLog returns a copy of recent audit entries (no prompts or secrets).
func (s *Server) AuditLog() []AuditRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuditRecord, len(s.audit))
	copy(out, s.audit)
	return out
}

// ActiveCount returns the number of currently running jobs.
func (s *Server) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// Start validates permissions and limits for callerPeer and starts unit asynchronously.
func (s *Server) Start(callerPeer string, unit Unit) (StatusView, int, string, error) {
	now := s.cfg.Clock()
	pol := ReceiverPolicy{}.EffectiveDefaults()
	if s.cfg.PolicyFor != nil {
		pol = s.cfg.PolicyFor(callerPeer).EffectiveDefaults()
	}
	if !pol.AcceptRemoteJobs {
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "peer_not_permitted_to_send_jobs"})
		return StatusView{}, http.StatusForbidden, "peer_not_permitted_to_send_jobs", ErrNotAccepted
	}
	if strings.EqualFold(strings.TrimSpace(unit.CallerRole), "minor") && !pol.AllowMinorCallers {
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "minor_not_permitted"})
		return StatusView{}, http.StatusForbidden, "minor_not_permitted", ErrMinorForbidden
	}
	if strings.TrimSpace(unit.Prompt) == "" {
		return StatusView{}, http.StatusBadRequest, "empty_prompt", ErrInvalidUnit
	}
	promptBytes := len(unit.Prompt) + len(unit.SystemPrompt)
	if promptBytes > pol.MaxPromptBytes {
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "prompt_too_large"})
		return StatusView{}, http.StatusRequestEntityTooLarge, "prompt_too_large", ErrLimitExceeded
	}
	var fileBytes int
	for _, f := range unit.Files {
		fileBytes += len(f.Content)
	}
	if fileBytes > pol.MaxFileBytes {
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "files_too_large"})
		return StatusView{}, http.StatusRequestEntityTooLarge, "files_too_large", ErrLimitExceeded
	}
	if len(pol.AllowedModels) > 0 && strings.TrimSpace(unit.RequiredModel) != "" {
		allowed := false
		for _, m := range pol.AllowedModels {
			if strings.EqualFold(strings.TrimSpace(m), strings.TrimSpace(unit.RequiredModel)) {
				allowed = true
				break
			}
		}
		if !allowed {
			s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "model_not_allowed"})
			return StatusView{}, http.StatusForbidden, "model_not_allowed", ErrModelNotAllowed
		}
	}
	if s.cfg.Execute == nil {
		return StatusView{}, http.StatusServiceUnavailable, "executor_unavailable", errors.New("remotejob: no local executor configured")
	}

	jobID := strings.TrimSpace(unit.JobID)
	if jobID == "" {
		jobID = newJobID()
		unit.JobID = jobID
	}
	key := callerPeer + ":" + jobID

	s.mu.Lock()
	if existing, ok := s.jobs[key]; ok {
		st := existing.status
		s.mu.Unlock()
		return st, http.StatusAccepted, "", nil
	}
	if s.active >= pol.MaxConcurrent {
		s.mu.Unlock()
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Caller: unit.CallerPrincipal, JobID: jobID, Model: unit.RequiredModel, Status: StatusRejected, Reason: "machine_busy"})
		return StatusView{}, http.StatusTooManyRequests, "machine_busy", ErrBusy
	}

	wallSec := pol.MaxWallSeconds
	if unit.Limits.MaxWallSeconds > 0 && unit.Limits.MaxWallSeconds < wallSec {
		wallSec = unit.Limits.MaxWallSeconds
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wallSec)*time.Second)
	sv := StatusView{
		JobID:        jobID,
		Status:       StatusRunning,
		MachineID:    s.cfg.MachineID,
		MachineLabel: s.cfg.MachineLabel,
		Model:        unit.RequiredModel,
		StartedAt:    now,
		UpdatedAt:    now,
	}
	entry := &jobEntry{
		callerPeer: callerPeer,
		unit:       unit,
		status:     sv,
		result: Result{
			JobID:        jobID,
			Status:       StatusRunning,
			MachineID:    s.cfg.MachineID,
			MachineLabel: s.cfg.MachineLabel,
			Model:        unit.RequiredModel,
		},
		cancel: cancel,
	}
	s.jobs[key] = entry
	s.active++
	s.mu.Unlock()

	go s.runJob(ctx, key, entry)
	return sv, http.StatusAccepted, "", nil
}

func (s *Server) runJob(ctx context.Context, key string, entry *jobEntry) {
	start := s.cfg.Clock()
	defer func() {
		entry.cancel()
		s.mu.Lock()
		if s.active > 0 {
			s.active--
		}
		s.mu.Unlock()
	}()

	out, err := s.cfg.Execute(ctx, entry.unit)
	now := s.cfg.Clock()
	dur := now.Sub(start).Milliseconds()
	if dur < 0 {
		dur = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.status.Status == StatusCancelled {
		entry.status.UpdatedAt = now
		entry.status.ElapsedMS = dur
		entry.result.Status = StatusCancelled
		return
	}
	if err != nil {
		st := StatusFailed
		reason := "execution_failed"
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			st = StatusCancelled
			reason = "cancelled"
		} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "timeout"
		}
		entry.status.Status = st
		entry.status.UpdatedAt = now
		entry.status.ElapsedMS = dur
		entry.status.Error = err.Error()
		entry.result.Status = st
		entry.result.Error = err.Error()
		entry.result.Evidence.DurationMS = dur
		go s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: entry.callerPeer, Caller: entry.unit.CallerPrincipal, JobID: entry.unit.JobID, Model: entry.status.Model, Status: st, Reason: reason, DurationMS: dur})
		return
	}

	if out.Model != "" {
		entry.status.Model = out.Model
		entry.result.Model = out.Model
	}
	if out.ModelFamily != "" {
		entry.status.ModelFamily = out.ModelFamily
		entry.result.ModelFamily = out.ModelFamily
	}
	entry.status.Status = StatusSucceeded
	entry.status.UpdatedAt = now
	entry.status.ElapsedMS = dur
	entry.result.Status = StatusSucceeded
	entry.result.Output = out.Output
	entry.result.Files = out.Files
	entry.result.Evidence = out.Evidence
	if entry.result.Evidence.DurationMS == 0 {
		entry.result.Evidence.DurationMS = dur
	}
	go s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: entry.callerPeer, Caller: entry.unit.CallerPrincipal, JobID: entry.unit.JobID, Model: entry.result.Model, Status: StatusSucceeded, DurationMS: dur})
}

// Status returns the live status of a job owned by callerPeer.
func (s *Server) Status(callerPeer, jobID string) (StatusView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.jobs[callerPeer+":"+strings.TrimSpace(jobID)]
	if !ok {
		return StatusView{}, ErrNotFound
	}
	sv := entry.status
	if !sv.Status.Terminal() {
		sv.ElapsedMS = s.cfg.Clock().Sub(sv.StartedAt).Milliseconds()
	}
	return sv, nil
}

// Result returns the result of a job owned by callerPeer.
func (s *Server) Result(callerPeer, jobID string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.jobs[callerPeer+":"+strings.TrimSpace(jobID)]
	if !ok {
		return Result{}, ErrNotFound
	}
	return entry.result, nil
}

// Cancel cancels a running job owned by callerPeer.
func (s *Server) Cancel(callerPeer, jobID string) (StatusView, error) {
	s.mu.Lock()
	entry, ok := s.jobs[callerPeer+":"+strings.TrimSpace(jobID)]
	if !ok {
		s.mu.Unlock()
		return StatusView{}, ErrNotFound
	}
	if !entry.status.Status.Terminal() {
		entry.status.Status = StatusCancelled
		entry.status.UpdatedAt = s.cfg.Clock()
		entry.status.Error = "cancelled"
		entry.result.Status = StatusCancelled
		entry.result.Error = "cancelled"
		entry.cancel()
	}
	sv := entry.status
	s.mu.Unlock()
	s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, JobID: jobID, Model: sv.Model, Status: StatusCancelled, Reason: "cancelled_by_caller"})
	return sv, nil
}

// CancelAllForCaller cancels every active job from callerPeer (called on unpair).
func (s *Server) CancelAllForCaller(callerPeer string) int {
	s.mu.Lock()
	n := 0
	now := s.cfg.Clock()
	for _, entry := range s.jobs {
		if entry.callerPeer == callerPeer && !entry.status.Status.Terminal() {
			entry.status.Status = StatusCancelled
			entry.status.UpdatedAt = now
			entry.status.Error = "peer_unpaired"
			entry.result.Status = StatusCancelled
			entry.result.Error = "peer_unpaired"
			entry.cancel()
			n++
		}
	}
	s.mu.Unlock()
	if n > 0 {
		s.recordAudit(AuditRecord{Direction: "received", PeerNodeID: callerPeer, Status: StatusCancelled, Reason: "peer_unpaired"})
	}
	return n
}

// ServeSubpath handles /start, /status, /result, and /cancel once the caller
// peer has been authenticated by nodelink or lanPeerManager.
func (s *Server) ServeSubpath(w http.ResponseWriter, r *http.Request, callerPeer, subpath string) {
	switch subpath {
	case "/start":
		if r.Method != http.MethodPost {
			writeJSONErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONErr(w, http.StatusBadRequest, "bad_request", "could not read body")
			return
		}
		var unit Unit
		if err := json.Unmarshal(raw, &unit); err != nil {
			writeJSONErr(w, http.StatusBadRequest, "bad_request", "invalid JSON unit")
			return
		}
		sv, code, reason, err := s.Start(callerPeer, unit)
		if err != nil {
			writeJSONErr(w, code, reason, err.Error())
			return
		}
		writeJSON(w, code, sv)
	case "/status":
		if r.Method != http.MethodGet {
			writeJSONErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
		sv, err := s.Status(callerPeer, jobID)
		if err != nil {
			writeJSONErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, sv)
	case "/result":
		if r.Method != http.MethodGet {
			writeJSONErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
		res, err := s.Result(callerPeer, jobID)
		if err != nil {
			writeJSONErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		code := http.StatusOK
		if !res.Status.Terminal() {
			code = http.StatusAccepted
		}
		writeJSON(w, code, res)
	case "/cancel":
		if r.Method != http.MethodPost {
			writeJSONErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		var body struct {
			JobID string `json:"job_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSONErr(w, http.StatusBadRequest, "bad_request", "invalid JSON")
			return
		}
		sv, err := s.Cancel(callerPeer, body.JobID)
		if err != nil {
			writeJSONErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, sv)
	default:
		writeJSONErr(w, http.StatusNotFound, "not_found", "unknown job route")
	}
}

// NonceGuard tracks single-use request nonces to prevent replay attacks on
// signed LAN job requests.
type nonceKey struct {
	peerID string
	nonce  string
}

type NonceGuard struct {
	mu   sync.Mutex
	seen map[nonceKey]time.Time
	ttl  time.Duration
}

// NewNonceGuard constructs a replay-protection guard with the given TTL.
func NewNonceGuard(ttl time.Duration) *NonceGuard {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &NonceGuard{seen: make(map[nonceKey]time.Time), ttl: ttl}
}

// CheckAndRemember returns false if nonce was already seen within TTL.
func (g *NonceGuard) CheckAndRemember(peerID, nonce string, now time.Time) bool {
	peerID = strings.TrimSpace(peerID)
	nonce = strings.TrimSpace(nonce)
	if peerID == "" || len(nonce) < 16 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range g.seen {
		if !now.Before(exp) {
			delete(g.seen, k)
		}
	}
	key := nonceKey{peerID: peerID, nonce: nonce}
	if exp, exists := g.seen[key]; exists && now.Before(exp) {
		return false
	}
	g.seen[key] = now.Add(g.ttl)
	return true
}

func newJobID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "rj-" + hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONErr(w http.ResponseWriter, code int, reason, detail string) {
	writeJSON(w, code, map[string]string{
		"error":  reason,
		"reason": reason,
		"detail": detail,
	})
}

// RemoteError captures a structured refusal from a receiving machine.
type RemoteError struct {
	StatusCode int
	Reason     string
	Detail     string
}

func (e *RemoteError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("remotejob: %s (%s)", e.Reason, e.Detail)
	}
	return fmt.Sprintf("remotejob: %s", e.Reason)
}
