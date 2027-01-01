package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBatchTriggerUnits is the proposed default cached unit count that
	// triggers a periodic checker swap-in when CheckerModeBatched is selected.
	DefaultBatchTriggerUnits = 4
	// DefaultBatchTriggerTokens is the proposed default cached output token
	// volume that triggers a periodic checker swap-in in CheckerModeBatched.
	DefaultBatchTriggerTokens = 32768
	// DefaultFleetMinNCtx is the proposed default minimum viable context window
	// per summoned worker instance during fleet sizing.
	DefaultFleetMinNCtx = 8192
	// DefaultKVMBPer1KTokens is a conservative fallback KV-cache memory estimate
	// in MB per 1024 context tokens when a worker does not specify one.
	DefaultKVMBPer1KTokens = 0.5
	// DefaultHostMaxSlots is the proposed default concurrent model slot limit on
	// a host when HostHardware.MaxSlots is omitted.
	DefaultHostMaxSlots = 4
)

// HostHardware describes the available hardware headroom on one physical host
// or GPU node managed by The Switchboard.
type HostHardware struct {
	HostID          string `json:"host_id"`
	AvailableVRAMMB int    `json:"available_vram_mb"`
	AvailableRAMMB  int    `json:"available_ram_mb,omitempty"`
	MaxSlots        int    `json:"max_slots,omitempty"`
	Offline         bool   `json:"offline,omitempty"`

	// SupportedTricks / EnabledTricks optionally declare runtime efficiency
	// tricks (see efficiency.go) the host runtime supports / has enabled.
	SupportedTricks []string `json:"supported_tricks,omitempty"`
	EnabledTricks   []string `json:"enabled_tricks,omitempty"`
}

// PhaseWorkerRequest asks The Switchboard for a specialist worker matching one
// phase or WorkUnit.
type PhaseWorkerRequest struct {
	JobID                string         `json:"job_id,omitempty"`
	UnitID               string         `json:"unit_id,omitempty"`
	Phase                string         `json:"phase,omitempty"`
	RoleFilter           WorkerRole     `json:"role_filter,omitempty"`
	RequiredCapabilities []string       `json:"required_capabilities"`
	PayloadTokens        int            `json:"payload_tokens,omitempty"`
	Overhead             BudgetOverhead `json:"overhead,omitempty"`
	WholeJobUtilization  float64        `json:"whole_job_utilization,omitempty"`
	AllowWake            bool           `json:"allow_wake,omitempty"`
}

// WorkerAllocationStatus indicates whether a specialist worker is already awake
// or has been queued for wake-up by The Switchboard.
type WorkerAllocationStatus string

const (
	AllocationAwake         WorkerAllocationStatus = "awake"
	AllocationWakeRequested WorkerAllocationStatus = "wake_requested"
)

// WorkerAllocation is The Switchboard's concrete worker assignment for a phase.
type WorkerAllocation struct {
	Worker        Worker                 `json:"worker"`
	Status        WorkerAllocationStatus `json:"status"`
	Phase         string                 `json:"phase,omitempty"`
	UnitID        string                 `json:"unit_id,omitempty"`
	WakeRequestID string                 `json:"wake_request_id,omitempty"`
}

// MissingCapabilityGap records a fail-closed specialty gap detected before
// execution starts.
type MissingCapabilityGap struct {
	UnitID               string   `json:"unit_id,omitempty"`
	Phase                string   `json:"phase,omitempty"`
	RequiredCapabilities []string `json:"required_capabilities"`
	AwakeCandidates      int      `json:"awake_candidates"`
	WakeableCandidates   int      `json:"wakeable_candidates"`
	Reason               string   `json:"reason"`

	// Recommendations are hardware-fit model suggestions for each missing
	// capability, scored against the user's reported hosts. Keys are the
	// normalized capability slugs.
	Recommendations map[string][]HardwareFitRecommendation `json:"recommendations,omitempty"`
	// RecommendationCatalog identifies which catalog the suggestions came from.
	RecommendationCatalog *RecommendationCatalogInfo `json:"recommendation_catalog,omitempty"`
}

// CapabilityGapError is returned fail-closed when one or more requested model
// types or phases cannot be satisfied by any awake or wakeable worker on
// available hardware.
type CapabilityGapError struct {
	Gaps []MissingCapabilityGap
}

func (e *CapabilityGapError) Error() string {
	if e == nil || len(e.Gaps) == 0 {
		return "missing_capability_gap"
	}
	parts := make([]string, 0, len(e.Gaps))
	for _, g := range e.Gaps {
		label := g.Phase
		if label == "" {
			label = g.UnitID
		}
		if label == "" {
			label = strings.Join(g.RequiredCapabilities, "+")
		}
		parts = append(parts, fmt.Sprintf("%s(%s: %s)", label, strings.Join(g.RequiredCapabilities, ","), g.Reason))
	}
	return "missing_capability_gap: " + strings.Join(parts, "; ")
}

// ModelBestSettings is The Switchboard's hardware-aware best-settings report
// for one requested model type. The chunker sizes phase chunks strictly against
// these returned settings.
type ModelBestSettings struct {
	ModelType          string  `json:"model_type"`
	WorkerID           string  `json:"worker_id"`
	HostID             string  `json:"host_id,omitempty"`
	NCtx               int     `json:"n_ctx"`
	OutputReservation  int     `json:"output_reservation"`
	CapabilityScore    float64 `json:"capability_score"`
	MaxConcurrency     int     `json:"max_concurrency"`
	Awake              bool    `json:"awake"`
	Wakeable           bool    `json:"wakeable"`
	EstimatedWarmupSec int     `json:"estimated_warmup_sec"`
	VRAMMB             int     `json:"vram_mb,omitempty"`
	RAMMB              int     `json:"ram_mb,omitempty"`
}

// JobCapabilityResolution is the response to a batch model-type query from the
// chunker ("I need model types [X, Y, Z] — what are the best models on
// available hardware and their best settings?").
type JobCapabilityResolution struct {
	RequestedTypes []string                     `json:"requested_types"`
	BestModels     map[string]ModelBestSettings `json:"best_models,omitempty"`
	Gaps           []MissingCapabilityGap       `json:"gaps,omitempty"`
}

// CheckerMode records whether a companion checker stays resident alongside
// coding workers or swaps in periodically to drain cached review batches.
type CheckerMode string

const (
	CheckerModeLive    CheckerMode = "live"
	CheckerModeBatched CheckerMode = "batched"
)

// FleetRoleRequest requests one or more instances of a model role/specialty
// during a fleet-summoning negotiation.
type FleetRoleRequest struct {
	RoleName           string   `json:"role_name"`
	Capabilities       []string `json:"capabilities"`
	MinCount           int      `json:"min_count,omitempty"`
	MaxCount           int      `json:"max_count,omitempty"`
	ScaleToHardware    bool     `json:"scale_to_hardware,omitempty"`
	MinNCtx            int      `json:"min_n_ctx,omitempty"`
	PreferredNCtx      int      `json:"preferred_n_ctx,omitempty"`
	TargetTotalTokens  int      `json:"target_total_tokens,omitempty"`
	CompanionBatchable bool     `json:"companion_batchable,omitempty"`
}

// FleetSummonRequest asks The Switchboard to compute an optimal multi-instance
// fleet layout on available hardware before the chunker splits a large job.
type FleetSummonRequest struct {
	JobID              string             `json:"job_id,omitempty"`
	Roles              []FleetRoleRequest `json:"roles"`
	BatchTriggerUnits  int                `json:"batch_trigger_units,omitempty"`
	BatchTriggerTokens int                `json:"batch_trigger_tokens,omitempty"`

	// EnabledTricks optionally restricts fleet sizing to these efficiency
	// tricks (intersected with each host's declared tricks). It can never
	// enable a trick a host has not declared.
	EnabledTricks []string `json:"enabled_tricks,omitempty"`
}

// BatchSchedulePolicy describes when a batched companion model (such as a
// checker on tight VRAM) is swapped in to drain cached units.
type BatchSchedulePolicy struct {
	RoleName           string `json:"role_name"`
	WorkerID           string `json:"worker_id"`
	HostID             string `json:"host_id,omitempty"`
	BatchTriggerUnits  int    `json:"batch_trigger_units"`
	BatchTriggerTokens int    `json:"batch_trigger_tokens"`
	FlushAtWaveEnd     bool   `json:"flush_at_wave_end"`
	Reason             string `json:"reason"`
}

// SummonedInstance is one concrete worker instance planned by The Switchboard
// with its exact allocated context window and host assignment.
type SummonedInstance struct {
	InstanceID         string   `json:"instance_id"`
	RoleName           string   `json:"role_name"`
	WorkerID           string   `json:"worker_id"`
	HostID             string   `json:"host_id,omitempty"`
	Capabilities       []string `json:"capabilities"`
	NCtx               int      `json:"n_ctx"`
	OutputReservation  int      `json:"output_reservation"`
	CapabilityScore    float64  `json:"capability_score"`
	Awake              bool     `json:"awake"`
	Wakeable           bool     `json:"wakeable"`
	EstimatedWarmupSec int      `json:"estimated_warmup_sec"`
	ReservedVRAMMB     int      `json:"reserved_vram_mb,omitempty"`
	Mode               string   `json:"mode"` // "live" or "batched"

	// AppliedTricks lists the runtime efficiency tricks credited when sizing
	// this instance (empty = conservative baseline).
	AppliedTricks []string `json:"applied_tricks,omitempty"`
}

// FleetProfile is the summoned worker layout returned to the chunker before
// splitting so chunks match the exact instance count and per-instance NCtx.
type FleetProfile struct {
	JobID         string                 `json:"job_id,omitempty"`
	CheckerMode   CheckerMode            `json:"checker_mode,omitempty"`
	BatchPolicies []BatchSchedulePolicy  `json:"batch_policies,omitempty"`
	Instances     []SummonedInstance     `json:"instances"`
	Gaps          []MissingCapabilityGap `json:"gaps,omitempty"`

	// AppliedTricks is the sorted union of AppliedTricks across Instances.
	AppliedTricks []string `json:"applied_tricks,omitempty"`
}

// LiveWorkers converts the live instances of a FleetProfile into Worker specs
// sized to their exact summoned NCtx so the chunker splits directly against them.
func (fp FleetProfile) LiveWorkers() []Worker {
	out := make([]Worker, 0, len(fp.Instances))
	for _, inst := range fp.Instances {
		if inst.Mode == "batched" {
			continue
		}
		role := RoleGeneral
		switch strings.ToLower(inst.RoleName) {
		case "coder", "code":
			role = RoleCoder
		case "checker":
			role = RoleChecker
		case "planner":
			role = RolePlanner
		}
		out = append(out, Worker{
			ID:                 inst.InstanceID,
			Role:               role,
			Capabilities:       append([]string(nil), inst.Capabilities...),
			HostID:             inst.HostID,
			MaxConcurrency:     1,
			EstimatedWarmupSec: inst.EstimatedWarmupSec,
			VRAMMB:             inst.ReservedVRAMMB,
			NCtx:               inst.NCtx,
			OutputReservation:  inst.OutputReservation,
			CapabilityScore:    inst.CapabilityScore,
			Awake:              true,
		})
	}
	return out
}

// CallUpAction describes the Switchboard action for one step of a job's ordered
// call-up schedule.
type CallUpAction string

const (
	CallUpUseAwake      CallUpAction = "use_awake"
	CallUpWakeModel     CallUpAction = "wake_model"
	CallUpStandby       CallUpAction = "standby"
	CallUpBatchedSwapIn CallUpAction = "batched_swap_in"
)

// CallUpStep is one ordered step in a job's phased model call-up schedule.
type CallUpStep struct {
	Wave                 int          `json:"wave"`
	Order                int          `json:"order"`
	Phase                string       `json:"phase,omitempty"`
	UnitIDs              []string     `json:"unit_ids,omitempty"`
	WorkerID             string       `json:"worker_id"`
	HostID               string       `json:"host_id,omitempty"`
	RequiredCapabilities []string     `json:"required_capabilities,omitempty"`
	Action               CallUpAction `json:"action"`
	EstimatedWarmupSec   int          `json:"estimated_warmup_sec,omitempty"`
	DependsOnWaves       []int        `json:"depends_on_waves,omitempty"`
	StandbyWorkerIDs     []string     `json:"standby_worker_ids,omitempty"`
	SharedHostHandoff    bool         `json:"shared_host_handoff,omitempty"`
	BatchTriggerUnits    int          `json:"batch_trigger_units,omitempty"`
	BatchTriggerTokens   int          `json:"batch_trigger_tokens,omitempty"`
	FlushAtWaveEnd       bool         `json:"flush_at_wave_end,omitempty"`
}

// CallUpSchedule is the deterministic, DAG-ordered model wake/handoff schedule
// produced by The Switchboard for a validated DecompositionPlan.
type CallUpSchedule struct {
	JobID                   string       `json:"job_id"`
	TotalWaves              int          `json:"total_waves"`
	TotalEstimatedWarmupSec int          `json:"total_estimated_warmup_sec"`
	CheckerMode             CheckerMode  `json:"checker_mode,omitempty"`
	Steps                   []CallUpStep `json:"steps"`
}

// WakeDispatchRecord logs a wake request issued by RegistrySwitchboard.
type WakeDispatchRecord struct {
	WakeRequestID string             `json:"wake_request_id"`
	WorkerID      string             `json:"worker_id"`
	HostID        string             `json:"host_id,omitempty"`
	Request       PhaseWorkerRequest `json:"request"`
	RequestedAt   time.Time          `json:"requested_at"`
}

// SwitchboardStatus summarizes the Switchboard's current worker and capability
// inventory.
type SwitchboardStatus struct {
	AwakeWorkers         []Worker       `json:"awake_workers"`
	WakeableWorkers      []Worker       `json:"wakeable_workers"`
	OfflineWorkers       []Worker       `json:"offline_workers,omitempty"`
	AwakeCapabilities    []string       `json:"awake_capabilities"`
	WakeableCapabilities []string       `json:"wakeable_capabilities"`
	Hosts                []HostHardware `json:"hosts,omitempty"`
	PendingWakes         int            `json:"pending_wakes"`
}

// Switchboard is the contract between the splitter/chunker and the model router
// for specialty queries, hardware-aware fleet summoning, per-phase worker
// allocation, and ordered call-up scheduling.
type Switchboard interface {
	QueryWorkers(ctx context.Context, requiredCapabilities []string) (awake []Worker, wakeable []Worker, err error)
	RequestWorker(ctx context.Context, req PhaseWorkerRequest) (WorkerAllocation, error)
	CheckPlanCapabilities(ctx context.Context, reqs []PhaseWorkerRequest) ([]WorkerAllocation, []MissingCapabilityGap, error)
	ResolveJobCapabilities(ctx context.Context, modelTypes []string) (JobCapabilityResolution, error)
	SummonFleet(ctx context.Context, req FleetSummonRequest) (FleetProfile, error)
	ScheduleCallUps(plan DecompositionPlan, fleet *FleetProfile) (*CallUpSchedule, error)
	Snapshot() SwitchboardStatus
}

// WakeHook is an optional callback invoked when RegistrySwitchboard dispatches
// a wake request for a configured-but-asleep specialist worker.
type WakeHook func(ctx context.Context, w Worker, req PhaseWorkerRequest) error

// RegistrySwitchboard is a thread-safe in-memory Switchboard implementation
// suitable for live skein-node wiring and deterministic testing.
type RegistrySwitchboard struct {
	mu      sync.RWMutex
	cfg     PoolConfig
	workers map[string]Worker
	hosts   map[string]HostHardware
	onWake  WakeHook
	wakeSeq int
	wakeLog []WakeDispatchRecord

	recs     *RecommendationStore
	recHosts []HostBudget
	recLimit int
}

// NewRegistrySwitchboard constructs a RegistrySwitchboard from a validated
// worker slice.
func NewRegistrySwitchboard(workers []Worker, cfg PoolConfig, onWake WakeHook) (*RegistrySwitchboard, error) {
	return NewRegistrySwitchboardWithHosts(workers, nil, cfg, onWake)
}

// NewRegistrySwitchboardWithHosts constructs a RegistrySwitchboard with both
// workers and explicit host hardware budgets.
func NewRegistrySwitchboardWithHosts(
	workers []Worker,
	hosts []HostHardware,
	cfg PoolConfig,
	onWake WakeHook,
) (*RegistrySwitchboard, error) {
	if len(workers) > 0 {
		if err := ValidateWorkers(workers, cfg); err != nil {
			return nil, err
		}
	}
	sb := &RegistrySwitchboard{
		cfg:     cfg.normalized(),
		workers: make(map[string]Worker, len(workers)),
		hosts:   make(map[string]HostHardware, len(hosts)),
		onWake:  onWake,
	}
	for _, w := range workers {
		sb.workers[w.ID] = normalizeWorkerCopy(w)
	}
	for _, h := range hosts {
		if stringsTrimNonEmpty(h.HostID) {
			h.SupportedTricks, _ = NormalizeTricks(h.SupportedTricks)
			h.EnabledTricks, _ = NormalizeTricks(h.EnabledTricks)
			if h.MaxSlots <= 0 {
				h.MaxSlots = DefaultHostMaxSlots
			}
			sb.hosts[h.HostID] = h
		}
	}
	return sb, nil
}

func normalizeWorkerCopy(w Worker) Worker {
	cp := w
	if len(w.Capabilities) > 0 {
		if norm, err := NormalizeCapabilities(w.Capabilities); err == nil {
			cp.Capabilities = norm
		}
	}
	if cp.MaxConcurrency <= 0 {
		cp.MaxConcurrency = 1
	}
	return cp
}

// RegisterWorkers replaces or adds workers in the registry after fail-closed
// validation.
func (s *RegistrySwitchboard) RegisterWorkers(ws []Worker) error {
	if err := ValidateWorkers(ws, s.cfg); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range ws {
		s.workers[w.ID] = normalizeWorkerCopy(w)
	}
	return nil
}

// RegisterHosts registers or updates host hardware inventory entries.
func (s *RegistrySwitchboard) RegisterHosts(hosts []HostHardware) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range hosts {
		if !stringsTrimNonEmpty(h.HostID) {
			return errors.New("host_id is required")
		}
		var err error
		if h.SupportedTricks, err = NormalizeTricks(h.SupportedTricks); err != nil {
			return fmt.Errorf("host %q: %w", h.HostID, err)
		}
		if h.EnabledTricks, err = NormalizeTricks(h.EnabledTricks); err != nil {
			return fmt.Errorf("host %q: %w", h.HostID, err)
		}
		if h.AvailableVRAMMB < 0 || h.AvailableRAMMB < 0 {
			return fmt.Errorf("host %q: negative memory budget", h.HostID)
		}
		if h.MaxSlots <= 0 {
			h.MaxSlots = DefaultHostMaxSlots
		}
		s.hosts[h.HostID] = h
	}
	return nil
}

// SetWorkerAwake updates a registered worker's awake state.
func (s *RegistrySwitchboard) SetWorkerAwake(workerID string, awake bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.workers[workerID]
	if !ok {
		return fmt.Errorf("unknown worker %q", workerID)
	}
	w.Awake = awake
	s.workers[workerID] = w
	return nil
}

// WakeLog returns a copy of all wake dispatch records issued so far.
func (s *RegistrySwitchboard) WakeLog() []WakeDispatchRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]WakeDispatchRecord, len(s.wakeLog))
	copy(out, s.wakeLog)
	return out
}

func (s *RegistrySwitchboard) workerHardwareAvailableLocked(w Worker) bool {
	if w.HardwareOffline {
		return false
	}
	if w.HostID != "" {
		if h, ok := s.hosts[w.HostID]; ok && h.Offline {
			return false
		}
	}
	return true
}

// QueryWorkers returns awake and configured-but-asleep (wakeable) workers on
// available hardware that satisfy all requiredCapabilities.
func (s *RegistrySwitchboard) QueryWorkers(ctx context.Context, requiredCapabilities []string) ([]Worker, []Worker, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	normCaps, err := NormalizeCapabilities(requiredCapabilities)
	if err != nil {
		return nil, nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var awake, wakeable []Worker
	for _, w := range s.workers {
		if !s.workerHardwareAvailableLocked(w) {
			continue
		}
		if !WorkerSatisfiesCapabilities(w, normCaps) {
			continue
		}
		if w.Awake {
			awake = append(awake, w)
		} else {
			wakeable = append(wakeable, w)
		}
	}
	sortWorkersByQuality(awake)
	sortWorkersByQuality(wakeable)
	return awake, wakeable, nil
}

func sortWorkersByQuality(ws []Worker) {
	sort.Slice(ws, func(i, j int) bool {
		if ws[i].CapabilityScore != ws[j].CapabilityScore {
			return ws[i].CapabilityScore > ws[j].CapabilityScore
		}
		if ws[i].Awake != ws[j].Awake {
			return ws[i].Awake
		}
		if ws[i].NCtx != ws[j].NCtx {
			return ws[i].NCtx > ws[j].NCtx
		}
		if ws[i].EstimatedWarmupSec != ws[j].EstimatedWarmupSec {
			return ws[i].EstimatedWarmupSec < ws[j].EstimatedWarmupSec
		}
		return ws[i].ID < ws[j].ID
	})
}

func filterFittingWorkers(ws []Worker, req PhaseWorkerRequest) []Worker {
	util := req.WholeJobUtilization
	if util <= 0 {
		util = DefaultWholeJobUtilization
	}
	out := make([]Worker, 0, len(ws))
	for _, w := range ws {
		if req.RoleFilter != "" && w.Role != req.RoleFilter && w.Role != RoleGeneral && len(req.RequiredCapabilities) == 0 {
			continue
		}
		if req.PayloadTokens > 0 {
			if TargetPayloadBudget(w, req.Overhead, util) < req.PayloadTokens {
				continue
			}
		}
		out = append(out, w)
	}
	return out
}

// RequestWorker allocates an awake matching worker, dispatches a wake request
// for a sleeping matching worker (if AllowWake is true), or fails closed with
// *CapabilityGapError.
func (s *RegistrySwitchboard) RequestWorker(ctx context.Context, req PhaseWorkerRequest) (WorkerAllocation, error) {
	normCaps, err := NormalizeCapabilities(req.RequiredCapabilities)
	if err != nil {
		return WorkerAllocation{}, err
	}
	req.RequiredCapabilities = normCaps

	awake, wakeable, err := s.QueryWorkers(ctx, normCaps)
	if err != nil {
		return WorkerAllocation{}, err
	}

	awakeFit := filterFittingWorkers(awake, req)
	if len(awakeFit) > 0 {
		chosen := pickBestFitWorker(awakeFit, req)
		return WorkerAllocation{
			Worker: chosen,
			Status: AllocationAwake,
			Phase:  req.Phase,
			UnitID: req.UnitID,
		}, nil
	}

	wakeableFit := filterFittingWorkers(wakeable, req)
	if req.AllowWake && len(wakeableFit) > 0 {
		chosen := pickBestFitWorker(wakeableFit, req)
		if s.onWake != nil {
			if wakeErr := s.onWake(ctx, chosen, req); wakeErr != nil {
				return WorkerAllocation{}, &CapabilityGapError{
					Gaps: []MissingCapabilityGap{{
						UnitID:               req.UnitID,
						Phase:                req.Phase,
						RequiredCapabilities: normCaps,
						AwakeCandidates:      len(awake),
						WakeableCandidates:   len(wakeable),
						Reason:               "wake_dispatch_failed: " + wakeErr.Error(),
					}},
				}
			}
		}
		s.mu.Lock()
		s.wakeSeq++
		wakeID := fmt.Sprintf("wake-%d", s.wakeSeq)
		s.wakeLog = append(s.wakeLog, WakeDispatchRecord{
			WakeRequestID: wakeID,
			WorkerID:      chosen.ID,
			HostID:        chosen.HostID,
			Request:       req,
			RequestedAt:   time.Now().UTC(),
		})
		s.mu.Unlock()
		return WorkerAllocation{
			Worker:        chosen,
			Status:        AllocationWakeRequested,
			Phase:         req.Phase,
			UnitID:        req.UnitID,
			WakeRequestID: wakeID,
		}, nil
	}

	reason := "no_configured_worker_for_specialty"
	if len(awake)+len(wakeable) > 0 {
		if !req.AllowWake && len(wakeableFit) > 0 {
			reason = "matching_worker_asleep_and_wake_disabled"
		} else {
			reason = "matching_workers_insufficient_context_budget"
		}
	}
	return WorkerAllocation{}, &CapabilityGapError{
		Gaps: []MissingCapabilityGap{{
			UnitID:               req.UnitID,
			Phase:                req.Phase,
			RequiredCapabilities: normCaps,
			AwakeCandidates:      len(awake),
			WakeableCandidates:   len(wakeable),
			Reason:               reason,
		}},
	}
}

func pickBestFitWorker(cands []Worker, req PhaseWorkerRequest) Worker {
	cp := append([]Worker(nil), cands...)
	if req.PayloadTokens > 0 {
		util := req.WholeJobUtilization
		if util <= 0 {
			util = DefaultWholeJobUtilization
		}
		sort.Slice(cp, func(i, j int) bool {
			ui := TargetPayloadBudget(cp[i], req.Overhead, util)
			uj := TargetPayloadBudget(cp[j], req.Overhead, util)
			if ui != uj {
				return ui < uj
			}
			if cp[i].CapabilityScore != cp[j].CapabilityScore {
				return cp[i].CapabilityScore > cp[j].CapabilityScore
			}
			return cp[i].ID < cp[j].ID
		})
		return cp[0]
	}
	sortWorkersByQuality(cp)
	return cp[0]
}

// CheckPlanCapabilities validates all phase/unit worker requests up front and
// collects every MissingCapabilityGap before execution starts.
func (s *RegistrySwitchboard) CheckPlanCapabilities(
	ctx context.Context,
	reqs []PhaseWorkerRequest,
) ([]WorkerAllocation, []MissingCapabilityGap, error) {
	allocs := make([]WorkerAllocation, 0, len(reqs))
	var gaps []MissingCapabilityGap
	for _, req := range reqs {
		alloc, err := s.RequestWorker(ctx, req)
		if err != nil {
			var gapErr *CapabilityGapError
			if errors.As(err, &gapErr) {
				s.EnrichGaps(gapErr.Gaps, nil)
				gaps = append(gaps, gapErr.Gaps...)
				continue
			}
			return nil, nil, err
		}
		allocs = append(allocs, alloc)
	}
	if len(gaps) > 0 {
		return allocs, gaps, &CapabilityGapError{Gaps: gaps}
	}
	return allocs, nil, nil
}

// ResolveJobCapabilities implements Step 1 & Step 2 of the Chunker <-> Switchboard
// handshake: given the model types needed for a job, returns the best available
// model per type on available hardware along with its exact settings, or fails
// closed with *CapabilityGapError if any type has no viable model/hardware.
func (s *RegistrySwitchboard) ResolveJobCapabilities(ctx context.Context, modelTypes []string) (JobCapabilityResolution, error) {
	normTypes, err := NormalizeCapabilities(modelTypes)
	if err != nil {
		return JobCapabilityResolution{}, err
	}
	res := JobCapabilityResolution{
		RequestedTypes: normTypes,
		BestModels:     make(map[string]ModelBestSettings, len(normTypes)),
	}
	for _, mt := range normTypes {
		awake, wakeable, qErr := s.QueryWorkers(ctx, []string{mt})
		if qErr != nil {
			return JobCapabilityResolution{}, qErr
		}
		all := make([]Worker, 0, len(awake)+len(wakeable))
		all = append(all, awake...)
		all = append(all, wakeable...)
		if len(all) == 0 {
			res.Gaps = append(res.Gaps, MissingCapabilityGap{
				Phase:                mt,
				RequiredCapabilities: []string{mt},
				AwakeCandidates:      0,
				WakeableCandidates:   0,
				Reason:               "no_available_model_on_available_hardware",
			})
			continue
		}
		sortWorkersByQuality(all)
		best := all[0]
		mc := best.MaxConcurrency
		if mc <= 0 {
			mc = 1
		}
		res.BestModels[mt] = ModelBestSettings{
			ModelType:          mt,
			WorkerID:           best.ID,
			HostID:             best.HostID,
			NCtx:               best.NCtx,
			OutputReservation:  best.OutputReservation,
			CapabilityScore:    best.CapabilityScore,
			MaxConcurrency:     mc,
			Awake:              best.Awake,
			Wakeable:           !best.Awake,
			EstimatedWarmupSec: best.EstimatedWarmupSec,
			VRAMMB:             best.VRAMMB,
			RAMMB:              best.RAMMB,
		}
	}
	if len(res.Gaps) > 0 {
		s.EnrichGaps(res.Gaps, nil)
		return res, &CapabilityGapError{Gaps: res.Gaps}
	}
	return res, nil
}

// SummonFleet negotiates a concrete multi-instance fleet layout across
// available hardware (e.g., "how many coders + 1 checker can you summon?"),
// balancing instance count vs per-instance NCtx without OOM, and automatically
// selecting CheckerModeBatched when tight VRAM would starve primary workers.
// The returned capability gaps are enriched with hardware-fit model
// recommendations for the missing specialties.
func (s *RegistrySwitchboard) SummonFleet(ctx context.Context, req FleetSummonRequest) (FleetProfile, error) {
	profile, err := s.summonFleetUnenriched(ctx, req)
	if err != nil {
		var gapErr *CapabilityGapError
		if errors.As(err, &gapErr) {
			s.EnrichGaps(gapErr.Gaps, nil)
			s.EnrichGaps(profile.Gaps, nil)
		}
	}
	return profile, err
}

func (s *RegistrySwitchboard) summonFleetUnenriched(ctx context.Context, req FleetSummonRequest) (FleetProfile, error) {
	if err := ctx.Err(); err != nil {
		return FleetProfile{}, err
	}
	if len(req.Roles) == 0 {
		return FleetProfile{}, errors.New("fleet summon request has no roles")
	}
	triggerUnits := req.BatchTriggerUnits
	if triggerUnits <= 0 {
		triggerUnits = DefaultBatchTriggerUnits
	}
	triggerTokens := req.BatchTriggerTokens
	if triggerTokens <= 0 {
		triggerTokens = DefaultBatchTriggerTokens
	}

	s.mu.RLock()
	workers := make([]Worker, 0, len(s.workers))
	for _, w := range s.workers {
		if s.workerHardwareAvailableLocked(w) {
			workers = append(workers, w)
		}
	}
	hosts := make(map[string]HostHardware, len(s.hosts))
	for k, h := range s.hosts {
		if !h.Offline {
			hosts[k] = h
		}
	}
	s.mu.RUnlock()

	var primaryRoles, companionRoles []FleetRoleRequest
	for _, r := range req.Roles {
		if r.CompanionBatchable || strings.EqualFold(r.RoleName, "checker") {
			companionRoles = append(companionRoles, r)
		} else {
			primaryRoles = append(primaryRoles, r)
		}
	}
	// Attempt 1: Live companion layout (reserve companion roles concurrently alongside primary roles).
	liveProfile, liveOK := s.tryFleetLayout(req, primaryRoles, companionRoles, workers, hosts, false, triggerUnits, triggerTokens)
	if liveOK {
		if len(companionRoles) > 0 {
			liveProfile.CheckerMode = CheckerModeLive
		}
		return liveProfile, nil
	}

	// Attempt 2: If companion roles exist, try CheckerModeBatched so primary
	// roles get full VRAM and companions swap in periodically on thresholds.
	if len(companionRoles) > 0 {
		batchedProfile, batchedOK := s.tryFleetLayout(req, primaryRoles, companionRoles, workers, hosts, true, triggerUnits, triggerTokens)
		if batchedOK {
			batchedProfile.CheckerMode = CheckerModeBatched
			return batchedProfile, nil
		}
		if len(batchedProfile.Gaps) > 0 {
			return batchedProfile, &CapabilityGapError{Gaps: batchedProfile.Gaps}
		}
	}

	if len(liveProfile.Gaps) > 0 {
		return liveProfile, &CapabilityGapError{Gaps: liveProfile.Gaps}
	}
	return liveProfile, &CapabilityGapError{
		Gaps: []MissingCapabilityGap{{
			Phase:  "fleet_summon",
			Reason: "insufficient_hardware_for_requested_fleet",
		}},
	}
}

// hostFleetTricks returns the efficiency tricks usable on host h for req.
func hostFleetTricks(h HostHardware, req FleetSummonRequest) []string {
	t := EffectiveTricks(h.SupportedTricks, h.EnabledTricks)
	if len(req.EnabledTricks) > 0 {
		var out []string
		for _, x := range t {
			if hasTrick(req.EnabledTricks, x) {
				out = append(out, x)
			}
		}
		t = out
	}
	return t
}

func (s *RegistrySwitchboard) tryFleetLayout(
	req FleetSummonRequest,
	primaryRoles []FleetRoleRequest,
	companionRoles []FleetRoleRequest,
	workers []Worker,
	hosts map[string]HostHardware,
	batchCompanions bool,
	triggerUnits int,
	triggerTokens int,
) (FleetProfile, bool) {
	remVRAM := make(map[string]int, len(hosts))
	remSlots := make(map[string]int, len(hosts))
	remRAM := make(map[string]int, len(hosts))
	for id, h := range hosts {
		remVRAM[id] = h.AvailableVRAMMB
		remRAM[id] = h.AvailableRAMMB
		slots := h.MaxSlots
		if slots <= 0 {
			slots = DefaultHostMaxSlots
		}
		remSlots[id] = slots
	}

	profile := FleetProfile{JobID: req.JobID}

	// Reserve live companions first when !batchCompanions.
	if !batchCompanions {
		for _, cr := range companionRoles {
			insts, gap := allocateRoleInstances(cr, workers, hosts, remVRAM, remRAM, remSlots, "live", req)
			if gap != nil {
				profile.Gaps = append(profile.Gaps, *gap)
				return profile, false
			}
			profile.Instances = append(profile.Instances, insts...)
		}
	}

	// Allocate primary roles on remaining hardware.
	for _, pr := range primaryRoles {
		insts, gap := allocateRoleInstances(pr, workers, hosts, remVRAM, remRAM, remSlots, "live", req)
		if gap != nil {
			profile.Gaps = append(profile.Gaps, *gap)
			return profile, false
		}
		profile.Instances = append(profile.Instances, insts...)
	}

	// In batched mode, verify each companion can fit when swapped in on its host's full budget.
	if batchCompanions {
		for _, cr := range companionRoles {
			fullVRAM := make(map[string]int, len(hosts))
			fullSlots := make(map[string]int, len(hosts))
			fullRAM := make(map[string]int, len(hosts))
			for id, h := range hosts {
				fullVRAM[id] = h.AvailableVRAMMB
				fullRAM[id] = h.AvailableRAMMB
				slots := h.MaxSlots
				if slots <= 0 {
					slots = DefaultHostMaxSlots
				}
				fullSlots[id] = slots
			}
			insts, gap := allocateRoleInstances(cr, workers, hosts, fullVRAM, fullRAM, fullSlots, "batched", req)
			if gap != nil {
				profile.Gaps = append(profile.Gaps, *gap)
				return profile, false
			}
			profile.Instances = append(profile.Instances, insts...)
			if len(insts) > 0 {
				profile.BatchPolicies = append(profile.BatchPolicies, BatchSchedulePolicy{
					RoleName:           cr.RoleName,
					WorkerID:           insts[0].WorkerID,
					HostID:             insts[0].HostID,
					BatchTriggerUnits:  triggerUnits,
					BatchTriggerTokens: triggerTokens,
					FlushAtWaveEnd:     true,
					Reason:             "tight_vram_companion_batched_swap_in",
				})
			}
		}
	}

	var all []string
	for _, inst := range profile.Instances {
		all = append(all, inst.AppliedTricks...)
	}
	profile.AppliedTricks = sortedUniqueStrings(all)
	return profile, true
}

func allocateRoleInstances(
	roleReq FleetRoleRequest,
	workers []Worker,
	hosts map[string]HostHardware,
	remVRAM map[string]int,
	remRAM map[string]int,
	remSlots map[string]int,
	mode string,
	req FleetSummonRequest,
) ([]SummonedInstance, *MissingCapabilityGap) {
	caps := roleReq.Capabilities
	if len(caps) == 0 && stringsTrimNonEmpty(roleReq.RoleName) {
		caps = []string{roleReq.RoleName}
	}
	normCaps, err := NormalizeCapabilities(caps)
	if err != nil {
		return nil, &MissingCapabilityGap{
			Phase:                roleReq.RoleName,
			RequiredCapabilities: caps,
			Reason:               err.Error(),
		}
	}
	minCount := roleReq.MinCount
	if minCount <= 0 {
		minCount = 1
	}
	maxCount := roleReq.MaxCount
	if maxCount <= 0 {
		if roleReq.ScaleToHardware {
			maxCount = 64
		} else {
			maxCount = minCount
		}
	}
	minNCtx := roleReq.MinNCtx
	if minNCtx <= 0 {
		minNCtx = DefaultFleetMinNCtx
	}

	cands := make([]Worker, 0, len(workers))
	for _, w := range workers {
		if WorkerSatisfiesCapabilities(w, normCaps) {
			cands = append(cands, w)
		}
	}
	if len(cands) == 0 {
		return nil, &MissingCapabilityGap{
			Phase:                roleReq.RoleName,
			RequiredCapabilities: normCaps,
			Reason:               "no_matching_model_for_role",
		}
	}
	sortWorkersByQuality(cands)

	var allocated []SummonedInstance
	seq := 0
	for _, w := range cands {
		if len(allocated) >= maxCount {
			break
		}
		prefNCtx := roleReq.PreferredNCtx
		if prefNCtx <= 0 || prefNCtx > w.NCtx {
			prefNCtx = w.NCtx
		}
		if prefNCtx < minNCtx {
			if w.NCtx < minNCtx {
				continue
			}
			prefNCtx = w.NCtx
		}

		host, hasHost := hosts[w.HostID]
		if !hasHost || host.AvailableVRAMMB <= 0 {
			// No explicit host VRAM cap: use worker's MaxConcurrency up to remaining need.
			slots := w.MaxConcurrency
			if slots <= 0 {
				slots = 1
			}
			need := maxCount - len(allocated)
			take := minInt(slots, need)
			for i := 0; i < take; i++ {
				seq++
				allocated = append(allocated, buildSummonedInstance(roleReq.RoleName, w, seq, prefNCtx, w.VRAMMB, mode))
			}
			continue
		}

		availVRAM := remVRAM[w.HostID]
		availSlots := remSlots[w.HostID]
		if availSlots <= 0 || availVRAM <= 0 {
			continue
		}
		maxHere := minInt(availSlots, maxCount-len(allocated))
		if w.MaxConcurrency > 0 {
			maxHere = minInt(maxHere, w.MaxConcurrency)
		}

		// Efficiency tricks declared by this host (optionally restricted by the
		// fleet request). Undeclared hosts keep the conservative baseline.
		tricks := hostFleetTricks(host, req)
		weights := w.VRAMMB
		moeApplied := false
		if mv, mram := EffectiveModelVRAM(MoEProfile{IsMoE: w.IsMoE, MoEActiveVRAMMB: w.MoEActiveVRAMMB, MoEOffloadRAMMB: w.MoEOffloadRAMMB, FullMinVRAMMB: w.VRAMMB}, tricks); mram > 0 {
			if remRAM[w.HostID] >= mram {
				weights, moeApplied = mv, true
			}
		}

		// Choose best (count, nCtx) pair on this host:
		// maximize count when ScaleToHardware is true while keeping nCtx >= minNCtx,
		// otherwise favor larger nCtx for minCount.
		bestCount, bestNCtx, bestVRAM := 0, 0, 0
		for count := maxHere; count >= 1; count-- {
			nCtx, usedVRAM := maxSafeNCtxForInstancesTricked(w, weights, count, availVRAM, minNCtx, prefNCtx, tricks)
			if nCtx >= minNCtx {
				bestCount, bestNCtx, bestVRAM = count, nCtx, usedVRAM
				break
			}
		}
		if bestCount == 0 {
			continue
		}
		applied := AppliedKVTricks(tricks, bestCount)
		if moeApplied {
			applied = append(applied, TrickMoEExpertOffload)
			remRAM[w.HostID] -= w.MoEOffloadRAMMB
		}

		perInstVRAM := bestVRAM / bestCount
		remVRAM[w.HostID] -= bestVRAM
		remSlots[w.HostID] -= bestCount
		for i := 0; i < bestCount; i++ {
			seq++
			inst := buildSummonedInstance(roleReq.RoleName, w, seq, bestNCtx, perInstVRAM, mode)
			inst.AppliedTricks = append([]string(nil), applied...)
			allocated = append(allocated, inst)
		}
	}

	if len(allocated) < minCount {
		return nil, &MissingCapabilityGap{
			Phase:                roleReq.RoleName,
			RequiredCapabilities: normCaps,
			Reason:               fmt.Sprintf("hardware_insufficient_for_min_count(%d<%d)_at_min_n_ctx(%d)", len(allocated), minCount, minNCtx),
		}
	}
	return allocated, nil
}

func maxSafeNCtxForInstances(w Worker, count int, availVRAM int, minNCtx int, maxNCtx int) (int, int) {
	if count <= 0 || availVRAM <= 0 {
		return 0, 0
	}
	kvPer1K := w.KVMBPer1KTokens
	if kvPer1K <= 0 {
		kvPer1K = DefaultKVMBPer1KTokens
	}
	// Shared model weights are loaded once per host; KV cache scales per instance.
	baseWeights := w.VRAMMB
	if baseWeights >= availVRAM {
		return 0, 0
	}
	kvBudget := availVRAM - baseWeights
	// Compute largest clean context size <= maxNCtx (stepped down in 4096-token increments).
	maxByKV := int(math.Floor((float64(kvBudget) / (float64(count) * kvPer1K)) * 1024.0))
	if maxByKV < minNCtx {
		return 0, 0
	}
	chosen := maxNCtx
	if maxByKV < chosen {
		chosen = (maxByKV / 4096) * 4096
		if chosen < minNCtx {
			chosen = minNCtx
		}
	}
	if chosen > w.NCtx {
		chosen = w.NCtx
	}
	usedKV := int(math.Ceil(float64(count) * (float64(chosen) / 1024.0) * kvPer1K))
	totalUsed := baseWeights + usedKV
	if totalUsed > availVRAM {
		return 0, 0
	}
	return chosen, totalUsed
}

// maxSafeNCtxForInstancesTricked is maxSafeNCtxForInstances with runtime
// efficiency tricks applied to weights (MoE offload) and KV cache. With no
// tricks and weights == w.VRAMMB it is identical to the baseline.
func maxSafeNCtxForInstancesTricked(w Worker, weights int, count int, availVRAM int, minNCtx int, maxNCtx int, tricks []string) (int, int) {
	if len(tricks) == 0 && weights == w.VRAMMB {
		return maxSafeNCtxForInstances(w, count, availVRAM, minNCtx, maxNCtx)
	}
	if count <= 0 || availVRAM <= 0 {
		return 0, 0
	}
	kvPer1K := w.KVMBPer1KTokens
	if kvPer1K <= 0 {
		kvPer1K = DefaultKVMBPer1KTokens
	}
	kvUnits := TotalKVUnits(tricks, count)
	kvMult := KVMultiplierForTricks(tricks)
	baseWeights := weights
	if hasTrick(tricks, TrickFlashAttention) {
		// Small conservative credit for reduced attention scratch overhead.
		baseWeights = int(math.Ceil(float64(weights) * (1 - AssumedOverheadShareOfMinVRAM*FlashAttentionOverheadCredit)))
	}
	if baseWeights >= availVRAM {
		return 0, 0
	}
	kvBudget := availVRAM - baseWeights
	effKV := kvPer1K * kvMult
	maxByKV := int(math.Floor((float64(kvBudget) / (kvUnits * effKV)) * 1024.0))
	if maxByKV < minNCtx {
		return 0, 0
	}
	chosen := maxNCtx
	if maxByKV < chosen {
		chosen = (maxByKV / 4096) * 4096
		if chosen < minNCtx {
			chosen = minNCtx
		}
	}
	if chosen > w.NCtx {
		chosen = w.NCtx
	}
	usedKV := int(math.Ceil(kvUnits * (float64(chosen) / 1024.0) * effKV))
	totalUsed := baseWeights + usedKV
	if totalUsed > availVRAM {
		return 0, 0
	}
	return chosen, totalUsed
}

func buildSummonedInstance(roleName string, w Worker, seq int, nCtx int, reservedVRAM int, mode string) SummonedInstance {
	outRes := w.OutputReservation
	if outRes >= nCtx {
		outRes = nCtx / 4
		if outRes < 512 {
			outRes = 512
		}
	}
	instID := fmt.Sprintf("%s-%d", w.ID, seq)
	if len(instID) > 32 {
		instID = instID[:32]
	}
	return SummonedInstance{
		InstanceID:         instID,
		RoleName:           roleName,
		WorkerID:           w.ID,
		HostID:             w.HostID,
		Capabilities:       WorkerEffectiveCapabilities(w),
		NCtx:               nCtx,
		OutputReservation:  outRes,
		CapabilityScore:    w.CapabilityScore,
		Awake:              w.Awake,
		Wakeable:           !w.Awake,
		EstimatedWarmupSec: w.EstimatedWarmupSec,
		ReservedVRAMMB:     reservedVRAM,
		Mode:               mode,
	}
}

// ScheduleCallUps implements Step 3 of the Chunker <-> Switchboard handshake:
// computes a deterministic DAG-ordered phased call-up schedule so models are
// woken strictly in the order needed, never waking later-phase models
// prematurely on shared hardware, and emitting batched checker swap-in steps
// when CheckerModeBatched is active.
func (s *RegistrySwitchboard) ScheduleCallUps(plan DecompositionPlan, fleet *FleetProfile) (*CallUpSchedule, error) {
	if len(plan.Units) == 0 {
		return nil, errors.New("cannot schedule call-ups for empty plan")
	}

	s.mu.RLock()
	workerMap := make(map[string]Worker, len(s.workers))
	for id, w := range s.workers {
		workerMap[id] = w
	}
	s.mu.RUnlock()

	if fleet != nil {
		for _, inst := range fleet.Instances {
			if _, ok := workerMap[inst.InstanceID]; !ok {
				workerMap[inst.InstanceID] = Worker{
					ID:                 inst.InstanceID,
					HostID:             inst.HostID,
					Capabilities:       inst.Capabilities,
					NCtx:               inst.NCtx,
					OutputReservation:  inst.OutputReservation,
					CapabilityScore:    inst.CapabilityScore,
					Awake:              inst.Awake,
					EstimatedWarmupSec: inst.EstimatedWarmupSec,
				}
			}
		}
	}

	// Compute topological wave depth per unit (Kahn's algorithm).
	unitByID := make(map[string]WorkUnit, len(plan.Units))
	inDeg := make(map[string]int, len(plan.Units))
	children := make(map[string][]string, len(plan.Units))
	for _, u := range plan.Units {
		unitByID[u.ID] = u
		inDeg[u.ID] = len(u.DependsOn)
		for _, dep := range u.DependsOn {
			children[dep] = append(children[dep], u.ID)
		}
	}

	waveOf := make(map[string]int, len(plan.Units))
	queue := make([]string, 0, len(plan.Units))
	for _, u := range plan.Units {
		if inDeg[u.ID] == 0 {
			waveOf[u.ID] = 0
			queue = append(queue, u.ID)
		}
	}
	sort.Strings(queue)

	visited := 0
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		visited++
		nextWave := waveOf[curr] + 1
		for _, ch := range children[curr] {
			if nextWave > waveOf[ch] {
				waveOf[ch] = nextWave
			}
			inDeg[ch]--
			if inDeg[ch] == 0 {
				queue = append(queue, ch)
			}
		}
		sort.Strings(queue)
	}
	if visited != len(plan.Units) {
		return nil, errors.New("dependency_cycle: cannot build call-up schedule")
	}

	maxWave := 0
	unitsByWave := make(map[int][]WorkUnit)
	for _, u := range plan.Units {
		wv := waveOf[u.ID]
		if wv > maxWave {
			maxWave = wv
		}
		unitsByWave[wv] = append(unitsByWave[wv], u)
	}

	// Track active worker per host across waves so shared-host handoffs are explicit.
	activeOnHost := make(map[string]string) // hostID -> workerID currently loaded
	wokenWorkers := make(map[string]bool)
	for _, w := range workerMap {
		if w.Awake {
			wokenWorkers[w.ID] = true
			if w.HostID != "" {
				activeOnHost[w.HostID] = w.ID
			}
		}
	}

	sched := &CallUpSchedule{
		JobID:      plan.JobID,
		TotalWaves: maxWave + 1,
	}
	if fleet != nil {
		sched.CheckerMode = fleet.CheckerMode
	}

	order := 0
	for wv := 0; wv <= maxWave; wv++ {
		waveUnits := unitsByWave[wv]
		// Group units in this wave by TargetWorkerID in deterministic order.
		type workerGroup struct {
			workerID string
			phase    string
			unitIDs  []string
			caps     []string
			depWaves map[int]struct{}
		}
		groupMap := make(map[string]*workerGroup)
		groupOrder := make([]string, 0)
		for _, u := range waveUnits {
			g, ok := groupMap[u.TargetWorkerID]
			if !ok {
				g = &workerGroup{
					workerID: u.TargetWorkerID,
					phase:    u.Phase,
					depWaves: make(map[int]struct{}),
				}
				groupMap[u.TargetWorkerID] = g
				groupOrder = append(groupOrder, u.TargetWorkerID)
			}
			g.unitIDs = append(g.unitIDs, u.ID)
			g.caps = append(g.caps, u.RequiredCapabilities...)
			for _, dep := range u.DependsOn {
				g.depWaves[waveOf[dep]] = struct{}{}
			}
		}

		for _, wid := range groupOrder {
			g := groupMap[wid]
			w := workerMap[wid]
			normCaps, _ := NormalizeCapabilities(g.caps)
			depWaves := make([]int, 0, len(g.depWaves))
			for dw := range g.depWaves {
				depWaves = append(depWaves, dw)
			}
			sort.Ints(depWaves)

			var standbyIDs []string
			sharedHandoff := false
			if w.HostID != "" {
				if prev, occupied := activeOnHost[w.HostID]; occupied && prev != wid {
					standbyIDs = append(standbyIDs, prev)
					sharedHandoff = true
					delete(wokenWorkers, prev)
				}
			}

			action := CallUpUseAwake
			warmup := 0
			if !wokenWorkers[wid] {
				action = CallUpWakeModel
				warmup = w.EstimatedWarmupSec
				wokenWorkers[wid] = true
			}
			if w.HostID != "" {
				activeOnHost[w.HostID] = wid
			}

			order++
			sched.TotalEstimatedWarmupSec += warmup
			sched.Steps = append(sched.Steps, CallUpStep{
				Wave:                 wv,
				Order:                order,
				Phase:                g.phase,
				UnitIDs:              g.unitIDs,
				WorkerID:             wid,
				HostID:               w.HostID,
				RequiredCapabilities: normCaps,
				Action:               action,
				EstimatedWarmupSec:   warmup,
				DependsOnWaves:       depWaves,
				StandbyWorkerIDs:     standbyIDs,
				SharedHostHandoff:    sharedHandoff,
			})
		}
	}

	// If CheckerModeBatched is active, append explicit batched swap-in steps
	// so cached units are drained whenever thresholds fire and at wave end.
	if fleet != nil && fleet.CheckerMode == CheckerModeBatched {
		for _, bp := range fleet.BatchPolicies {
			w := workerMap[bp.WorkerID]
			order++
			var standbyIDs []string
			sharedHandoff := false
			if bp.HostID != "" {
				if prev, ok := activeOnHost[bp.HostID]; ok && prev != bp.WorkerID {
					standbyIDs = append(standbyIDs, prev)
					sharedHandoff = true
				}
			}
			sched.TotalEstimatedWarmupSec += w.EstimatedWarmupSec
			sched.Steps = append(sched.Steps, CallUpStep{
				Wave:                 maxWave + 1,
				Order:                order,
				Phase:                bp.RoleName + "_batch_drain",
				WorkerID:             bp.WorkerID,
				HostID:               bp.HostID,
				RequiredCapabilities: []string{bp.RoleName},
				Action:               CallUpBatchedSwapIn,
				EstimatedWarmupSec:   w.EstimatedWarmupSec,
				DependsOnWaves:       []int{maxWave},
				StandbyWorkerIDs:     standbyIDs,
				SharedHostHandoff:    sharedHandoff,
				BatchTriggerUnits:    bp.BatchTriggerUnits,
				BatchTriggerTokens:   bp.BatchTriggerTokens,
				FlushAtWaveEnd:       bp.FlushAtWaveEnd,
			})
		}
		sched.TotalWaves = maxWave + 2
	}

	return sched, nil
}

// Snapshot returns a point-in-time inventory of awake, wakeable, and offline
// workers plus capability unions and host budgets.
func (s *RegistrySwitchboard) Snapshot() SwitchboardStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var awake, wakeable, offline []Worker
	awakeCapSet := make(map[string]struct{})
	wakeCapSet := make(map[string]struct{})

	for _, w := range s.workers {
		if !s.workerHardwareAvailableLocked(w) {
			offline = append(offline, w)
			continue
		}
		eff := WorkerEffectiveCapabilities(w)
		if w.Awake {
			awake = append(awake, w)
			for _, c := range eff {
				awakeCapSet[c] = struct{}{}
			}
		} else {
			wakeable = append(wakeable, w)
			for _, c := range eff {
				wakeCapSet[c] = struct{}{}
			}
		}
	}
	sortWorkersByQuality(awake)
	sortWorkersByQuality(wakeable)
	sortWorkersByQuality(offline)

	hosts := make([]HostHardware, 0, len(s.hosts))
	for _, h := range s.hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].HostID < hosts[j].HostID })

	return SwitchboardStatus{
		AwakeWorkers:         awake,
		WakeableWorkers:      wakeable,
		OfflineWorkers:       offline,
		AwakeCapabilities:    sortedKeys(awakeCapSet),
		WakeableCapabilities: sortedKeys(wakeCapSet),
		Hosts:                hosts,
		PendingWakes:         len(s.wakeLog),
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SetRecommendationStore attaches the recommendation catalog store used to
// enrich capability gaps. A nil store uses the built-in offline baseline.
func (s *RegistrySwitchboard) SetRecommendationStore(store *RecommendationStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = store
}

// SetRecommendationHosts records host budgets reported by the user for
// hardware-fit scoring when no hosts are registered on the Switchboard.
func (s *RegistrySwitchboard) SetRecommendationHosts(hosts []HostBudget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recHosts = append([]HostBudget(nil), hosts...)
}

// RecommendationCatalogInfo reports the active recommendation catalog.
func (s *RegistrySwitchboard) RecommendationCatalogInfo() RecommendationCatalogInfo {
	s.mu.RLock()
	store := s.recs
	s.mu.RUnlock()
	if store == nil {
		b := BaselineRecommendationCatalog()
		return RecommendationCatalogInfo{Source: BaselineCatalogSource, EntryCount: len(b)}
	}
	_, info := store.ActiveCatalog()
	return info
}

// RecommendForCapability scores the active catalog for one capability against
// hosts (or, when hosts is nil, the Switchboard's registered/reported hosts).
func (s *RegistrySwitchboard) RecommendForCapability(capability string, hosts []HostBudget, limit int) []HardwareFitRecommendation {
	s.mu.RLock()
	store := s.recs
	if hosts == nil {
		hosts = s.recommendationHostsLocked()
	}
	lim := limit
	if lim <= 0 {
		lim = s.recLimit
	}
	s.mu.RUnlock()
	catalog := BaselineRecommendationCatalog()
	if store != nil {
		catalog, _ = store.ActiveCatalog()
	}
	return RecommendForCapability(capability, hosts, catalog, lim)
}

func (s *RegistrySwitchboard) recommendationHostsLocked() []HostBudget {
	if len(s.hosts) > 0 {
		hs := make([]HostHardware, 0, len(s.hosts))
		for _, h := range s.hosts {
			hs = append(hs, h)
		}
		return HostBudgetsFromHardware(hs)
	}
	return append([]HostBudget(nil), s.recHosts...)
}

// EnrichGaps attaches hardware-fit recommendations to every gap. hosts, when
// non-nil, overrides the Switchboard's registered/reported hosts. A gap with
// no required capabilities (a generic fleet shortfall) is matched against the
// "code" and "checker" fleet specialties.
func (s *RegistrySwitchboard) EnrichGaps(gaps []MissingCapabilityGap, hosts []HostBudget) {
	if len(gaps) == 0 {
		return
	}
	s.mu.RLock()
	store := s.recs
	if hosts == nil {
		hosts = s.recommendationHostsLocked()
	}
	lim := s.recLimit
	s.mu.RUnlock()
	catalog := BaselineRecommendationCatalog()
	info := RecommendationCatalogInfo{Source: BaselineCatalogSource, EntryCount: len(catalog)}
	if store != nil {
		catalog, info = store.ActiveCatalog()
	}
	for i := range gaps {
		caps := gaps[i].RequiredCapabilities
		if norm, err := NormalizeCapabilities(caps); err == nil {
			caps = norm
		}
		if len(caps) == 0 {
			caps = []string{"code", "checker"}
		}
		m := make(map[string][]HardwareFitRecommendation, len(caps))
		for _, c := range caps {
			if recs := RecommendForCapability(c, hosts, catalog, lim); len(recs) > 0 {
				m[c] = recs
			}
		}
		if len(m) > 0 {
			gaps[i].Recommendations = m
			ci := info
			gaps[i].RecommendationCatalog = &ci
		}
	}
}
