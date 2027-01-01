package remotejob

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/policy"
)

// DispatcherConfig wires placement, policy, and transport into PlacedDispatcher.
type DispatcherConfig struct {
	Client       Client
	Candidates   func(ctx context.Context) []placement.Candidate
	Policy       func() policy.Settings
	PollInterval time.Duration
	MaxAttempts  int
	OnAudit      func(AuditRecord)
	Clock        func() time.Time
}

type trackedJob struct {
	target Target
	status StatusView
	result Result
}

// PlacedDispatcher implements Dispatcher with capability-aware placement,
// remote-first preference, local fallback, and automatic failover.
type PlacedDispatcher struct {
	cfg     DispatcherConfig
	mu      sync.Mutex
	tracked map[string]*trackedJob
	audit   []AuditRecord
}

// NewPlacedDispatcher creates a placement-aware job dispatcher.
func NewPlacedDispatcher(cfg DispatcherConfig) *PlacedDispatcher {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 250 * time.Millisecond
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 3
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &PlacedDispatcher{
		cfg:     cfg,
		tracked: make(map[string]*trackedJob),
	}
}

func (d *PlacedDispatcher) recordAudit(rec AuditRecord) {
	if rec.Timestamp.IsZero() {
		rec.Timestamp = d.cfg.Clock()
	}
	d.mu.Lock()
	d.audit = append(d.audit, rec)
	if len(d.audit) > 500 {
		d.audit = d.audit[len(d.audit)-500:]
	}
	d.mu.Unlock()
	if d.cfg.OnAudit != nil {
		d.cfg.OnAudit(rec)
	}
}

// AuditLog returns recent sender-side audit entries (no prompts or secrets).
func (d *PlacedDispatcher) AuditLog() []AuditRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]AuditRecord, len(d.audit))
	copy(out, d.audit)
	return out
}

func (d *PlacedDispatcher) placeOne(ctx context.Context, unit Unit, excluded map[string]bool) (placement.Candidate, string, error) {
	var cands []placement.Candidate
	if d.cfg.Candidates != nil {
		cands = d.cfg.Candidates(ctx)
	}
	var pol policy.Settings
	if d.cfg.Policy != nil {
		pol = d.cfg.Policy()
	}
	req := placement.UnitRequirement{
		Role:                unit.Role,
		RequiredModel:       unit.RequiredModel,
		RequiredModelFamily: unit.RequiredModelFamily,
		ExcludeModelFamily:  unit.ExcludeModelFamily,
		MinContextTokens:    unit.Limits.MinContextTokens,
		MinVRAMBytes:        unit.Limits.MinVRAMBytes,
		PreferRemote:        true,
	}
	return placement.PlaceUnit(req, cands, pol, unit.CallerPrincipal, d.cfg.Clock().Hour(), excluded)
}

func targetFromCandidate(c placement.Candidate) Target {
	tr := c.Transport
	if tr == "" {
		if c.Local {
			tr = "local"
		} else {
			tr = "lanpeer"
		}
	}
	return Target{
		MachineID:    c.NodeID,
		MachineLabel: c.Label,
		Endpoint:     c.Endpoint,
		Transport:    tr,
	}
}

// SubmitPlaced places unit on the best eligible machine and submits it.
func (d *PlacedDispatcher) SubmitPlaced(ctx context.Context, unit Unit) (StatusView, error) {
	cand, model, err := d.placeOne(ctx, unit, nil)
	if err != nil {
		return StatusView{}, err
	}
	if unit.RequiredModel == "" {
		unit.RequiredModel = model
	}
	if unit.JobID == "" {
		unit.JobID = newJobID()
	}
	if unit.Attempt <= 0 {
		unit.Attempt = 1
	}
	target := targetFromCandidate(cand)
	sv, err := d.cfg.Client.Submit(ctx, target, unit)
	if err != nil {
		d.recordAudit(AuditRecord{Direction: "sent", PeerNodeID: target.MachineID, Caller: unit.CallerPrincipal, JobID: unit.JobID, Model: unit.RequiredModel, Status: StatusFailed, Reason: err.Error()})
		return StatusView{}, err
	}
	d.mu.Lock()
	d.tracked[sv.JobID] = &trackedJob{target: target, status: sv}
	d.mu.Unlock()
	return sv, nil
}

// RunPlaced places unit, polls to completion, validates output, and retries or
// fails over to the next eligible machine on disconnect, timeout, restart, or
// empty/junk output without losing the job or silently double-running.
func (d *PlacedDispatcher) RunPlaced(ctx context.Context, unit Unit) (Result, error) {
	baseID := strings.TrimSpace(unit.JobID)
	if baseID == "" {
		baseID = newJobID()
	}
	excluded := make(map[string]bool)
	var lastErr error
	for attempt := 1; attempt <= d.cfg.MaxAttempts; attempt++ {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		cand, model, err := d.placeOne(ctx, unit, excluded)
		if err != nil {
			if lastErr != nil {
				return Result{}, fmt.Errorf("%w (after failover: %v)", lastErr, err)
			}
			return Result{}, err
		}
		target := targetFromCandidate(cand)
		u := unit
		u.Attempt = attempt
		if attempt == 1 {
			u.JobID = baseID
		} else {
			u.JobID = fmt.Sprintf("%s-a%d", baseID, attempt)
		}
		if u.RequiredModel == "" {
			u.RequiredModel = model
		}
		start := d.cfg.Clock()
		sv, err := d.cfg.Client.Submit(ctx, target, u)
		if err != nil {
			lastErr = err
			d.recordAudit(AuditRecord{Direction: "sent", PeerNodeID: target.MachineID, Caller: unit.CallerPrincipal, JobID: u.JobID, Model: u.RequiredModel, Status: StatusFailed, Reason: err.Error()})
			if cand.NodeID != "" {
				excluded[cand.NodeID] = true
			}
			continue
		}
		d.mu.Lock()
		d.tracked[baseID] = &trackedJob{target: target, status: sv}
		d.tracked[sv.JobID] = &trackedJob{target: target, status: sv}
		d.mu.Unlock()

		res, err := d.waitForResult(ctx, target, sv.JobID)
		dur := d.cfg.Clock().Sub(start).Milliseconds()
		if err == nil && res.Status == StatusSucceeded && strings.TrimSpace(res.Output) != "" {
			d.mu.Lock()
			d.tracked[baseID].result = res
			d.tracked[baseID].status.Status = StatusSucceeded
			d.mu.Unlock()
			d.recordAudit(AuditRecord{Direction: "sent", PeerNodeID: target.MachineID, Caller: unit.CallerPrincipal, JobID: res.JobID, Model: res.Model, Status: StatusSucceeded, DurationMS: dur})
			return res, nil
		}
		if ctx.Err() != nil {
			cancelCtx, cancelFn := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = d.cfg.Client.Cancel(cancelCtx, target, sv.JobID)
			cancelFn()
			d.recordAudit(AuditRecord{Direction: "sent", PeerNodeID: target.MachineID, Caller: unit.CallerPrincipal, JobID: sv.JobID, Model: u.RequiredModel, Status: StatusCancelled, Reason: "caller_cancelled", DurationMS: dur})
			return Result{}, ctx.Err()
		}
		if err == nil && res.Status == StatusSucceeded && strings.TrimSpace(res.Output) == "" {
			err = ErrJunkOutput
		} else if err == nil && res.Status != StatusSucceeded {
			err = fmt.Errorf("remotejob: job ended with status %s: %s", res.Status, res.Error)
		}
		// Best-effort cancel abandoned machine before failing over so work never runs twice.
		cancelCtx, cancelFn := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = d.cfg.Client.Cancel(cancelCtx, target, sv.JobID)
		cancelFn()
		lastErr = err
		d.recordAudit(AuditRecord{Direction: "sent", PeerNodeID: target.MachineID, Caller: unit.CallerPrincipal, JobID: sv.JobID, Model: u.RequiredModel, Status: StatusFailed, Reason: err.Error(), DurationMS: dur})
		if cand.NodeID != "" {
			excluded[cand.NodeID] = true
		}
	}
	if lastErr == nil {
		lastErr = ErrNoMachine
	}
	return Result{}, lastErr
}

func (d *PlacedDispatcher) waitForResult(ctx context.Context, target Target, jobID string) (Result, error) {
	for {
		sv, err := d.cfg.Client.Status(ctx, target, jobID)
		if err != nil {
			return Result{}, err
		}
		if sv.Status.Terminal() {
			return d.cfg.Client.Result(ctx, target, jobID)
		}
		timer := time.NewTimer(d.cfg.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Result{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// Status returns the latest status for a tracked job.
func (d *PlacedDispatcher) Status(ctx context.Context, jobID string) (StatusView, error) {
	d.mu.Lock()
	tj, ok := d.tracked[jobID]
	d.mu.Unlock()
	if !ok {
		return StatusView{}, ErrNotFound
	}
	return d.cfg.Client.Status(ctx, tj.target, tj.status.JobID)
}

// Result returns the result for a tracked job.
func (d *PlacedDispatcher) Result(ctx context.Context, jobID string) (Result, error) {
	d.mu.Lock()
	tj, ok := d.tracked[jobID]
	d.mu.Unlock()
	if !ok {
		return Result{}, ErrNotFound
	}
	return d.cfg.Client.Result(ctx, tj.target, tj.status.JobID)
}

// Cancel cancels a tracked job on its placed machine.
func (d *PlacedDispatcher) Cancel(ctx context.Context, jobID string) (StatusView, error) {
	d.mu.Lock()
	tj, ok := d.tracked[jobID]
	d.mu.Unlock()
	if !ok {
		return StatusView{}, ErrNotFound
	}
	return d.cfg.Client.Cancel(ctx, tj.target, tj.status.JobID)
}
