package swarmdecomp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// SeamStrategy controls seam-placement granularity hints.
type SeamStrategy string

const (
	SeamStructural   SeamStrategy = "structural"
	SeamCoarseModule SeamStrategy = "coarse_module"
	SeamFineSection  SeamStrategy = "fine_section"
)

// Hard bounds for tunable pipeline parameters (proposed defaults).
const (
	MinWholeJobUtilization = 0.55
	MaxWholeJobUtilization = 0.92
	MinContractBudgetRatio = 0.05
	MaxContractBudgetRatio = 0.30
	MinOverlapLines        = 0
	MaxOverlapLines        = 60
)

// SafetyInvariants holds boundaries that are strictly locked and can NEVER be
// weakened or mutated by the self-refining tuning loop.
type SafetyInvariants struct {
	EnforceContextCeiling   bool `json:"enforce_context_ceiling"`
	FailClosedValidation    bool `json:"fail_closed_validation"`
	PrivacyRedactionLocked  bool `json:"privacy_redaction_locked"`
	AuthorityBoundaryLocked bool `json:"authority_boundary_locked"`
}

// LockedSafetyInvariants returns the immutable fail-closed safety invariants.
func LockedSafetyInvariants() SafetyInvariants {
	return SafetyInvariants{
		EnforceContextCeiling:   true,
		FailClosedValidation:    true,
		PrivacyRedactionLocked:  true,
		AuthorityBoundaryLocked: true,
	}
}

// ValidateSafetyInvariants fails closed if any locked invariant is false.
func ValidateSafetyInvariants(inv SafetyInvariants) error {
	if !inv.EnforceContextCeiling || !inv.FailClosedValidation || !inv.PrivacyRedactionLocked || !inv.AuthorityBoundaryLocked {
		return errors.New("safety_invariant_violation: locked safety/privacy/authority boundaries cannot be disabled")
	}
	return nil
}

// TuningParams are the bounded, reversible parameters adapted per
// (TaskClass, SwarmProfile) by the self-refining pipeline.
type TuningParams struct {
	WholeJobUtilization float64          `json:"whole_job_utilization"`
	ContractBudgetRatio float64          `json:"contract_budget_ratio"`
	OverlapLines        int              `json:"overlap_lines"`
	SeamStrategy        SeamStrategy     `json:"seam_strategy"`
	CoordinationMode    CoordinationMode `json:"coordination_mode"`
	StitchRule          StitchRule       `json:"stitch_rule"`
}

// DefaultTuningParams returns the proposed default baseline parameters.
func DefaultTuningParams() TuningParams {
	return TuningParams{
		WholeJobUtilization: DefaultWholeJobUtilization,
		ContractBudgetRatio: 0.12,
		OverlapLines:        10,
		SeamStrategy:        SeamStructural,
		CoordinationMode:    CoordParallel,
		StitchRule:          StitchStrictBoundary,
	}
}

// ValidateTuningParams verifies that every tunable parameter sits within safe
// hard bounds.
func ValidateTuningParams(p TuningParams) error {
	if math.IsNaN(p.WholeJobUtilization) || p.WholeJobUtilization < MinWholeJobUtilization || p.WholeJobUtilization > MaxWholeJobUtilization {
		return fmt.Errorf("whole_job_utilization %.3f outside [%.2f, %.2f]", p.WholeJobUtilization, MinWholeJobUtilization, MaxWholeJobUtilization)
	}
	if math.IsNaN(p.ContractBudgetRatio) || p.ContractBudgetRatio < MinContractBudgetRatio || p.ContractBudgetRatio > MaxContractBudgetRatio {
		return fmt.Errorf("contract_budget_ratio %.3f outside [%.2f, %.2f]", p.ContractBudgetRatio, MinContractBudgetRatio, MaxContractBudgetRatio)
	}
	if p.OverlapLines < MinOverlapLines || p.OverlapLines > MaxOverlapLines {
		return fmt.Errorf("overlap_lines %d outside [%d, %d]", p.OverlapLines, MinOverlapLines, MaxOverlapLines)
	}
	switch p.SeamStrategy {
	case SeamStructural, SeamCoarseModule, SeamFineSection:
	default:
		return fmt.Errorf("invalid seam_strategy %q", p.SeamStrategy)
	}
	switch p.CoordinationMode {
	case CoordParallel, CoordStaged, CoordCheckpointed:
	default:
		return fmt.Errorf("invalid tuning coordination_mode %q", p.CoordinationMode)
	}
	switch p.StitchRule {
	case StitchStrictBoundary, StitchOverlapDedup, StitchContractVerify, StitchTableUnion:
	default:
		return fmt.Errorf("invalid stitch_rule %q", p.StitchRule)
	}
	return nil
}

// OutcomeSignal captures observed execution outcomes for one run so the
// pipeline can refine splitting, coordination, and recombining over time.
type OutcomeSignal struct {
	RunID             string    `json:"run_id"`
	Timestamp         time.Time `json:"timestamp"`
	TaskClass         TaskClass `json:"task_class"`
	SwarmProfile      string    `json:"swarm_profile"`
	UnitCount         int       `json:"unit_count"`
	SeamMismatches    int       `json:"seam_mismatches"`
	Contradictions    int       `json:"contradictions"`
	Truncations       int       `json:"truncations"`
	Retries           int       `json:"retries"`
	RevisionRate      float64   `json:"revision_rate"`
	UserOverrides     int       `json:"user_overrides"`
	CompletedCleanly  bool      `json:"completed_cleanly"`
	PrefilterBypassed bool      `json:"prefilter_bypassed,omitempty"`
}

// TuningEvent is one immutable, versioned audit record of a parameter change
// or rollback.
type TuningEvent struct {
	Version      int           `json:"version"`
	Timestamp    time.Time     `json:"timestamp"`
	TaskClass    TaskClass     `json:"task_class"`
	SwarmProfile string        `json:"swarm_profile"`
	Cause        string        `json:"cause"`
	Metrics      OutcomeSignal `json:"metrics"`
	Before       TuningParams  `json:"before"`
	After        TuningParams  `json:"after"`
}

type profileState struct {
	Params        TuningParams `json:"params"`
	CleanStreak   int          `json:"clean_streak"`
	RelaxCooldown int          `json:"relax_cooldown,omitempty"`
	LastVersion   int          `json:"last_version"`
}

type refinerSnapshot struct {
	Invariants SafetyInvariants        `json:"invariants"`
	Version    int                     `json:"version"`
	Profiles   map[string]profileState `json:"profiles"`
	History    []TuningEvent           `json:"history"`
}

const stateFileName = "tuning-state.json"

var tempFileSeq atomic.Uint64

// Refiner manages persistent, logged, bounded, and reversible self-tuning of
// the split-coordinate-recombine pipeline.
type Refiner struct {
	mu    sync.RWMutex
	root  *os.Root
	state refinerSnapshot
	nowFn func() time.Time
}

// OpenRefiner opens (or initializes) a persistent Refiner rooted at dir using
// os.OpenRoot for path-traversal-safe atomic persistence. If dir is empty, the
// Refiner operates purely in memory.
func OpenRefiner(dir string) (*Refiner, error) {
	r := &Refiner{
		nowFn: time.Now,
		state: refinerSnapshot{
			Invariants: LockedSafetyInvariants(),
			Version:    0,
			Profiles:   make(map[string]profileState),
			History:    nil,
		},
	}
	if dir == "" {
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create refiner dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open refiner root: %w", err)
	}
	r.root = root
	if err := r.loadLocked(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return r, nil
}

// Close releases the underlying os.Root handle.
func (r *Refiner) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.root != nil {
		err := r.root.Close()
		r.root = nil
		return err
	}
	return nil
}

// Invariants returns the locked safety invariants.
func (r *Refiner) Invariants() SafetyInvariants {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.Invariants
}

// AttemptMutateInvariants always fails closed if any locked invariant would be
// disabled, proving the self-tuning loop cannot weaken safety/privacy/authority.
func (r *Refiner) AttemptMutateInvariants(inv SafetyInvariants) error {
	return ValidateSafetyInvariants(inv)
}

func profileKey(tc TaskClass, swarmProfile string) string {
	return string(tc) + "|" + swarmProfile
}

// ParamsFor returns the active TuningParams for a (TaskClass, SwarmProfile).
func (r *Refiner) ParamsFor(tc TaskClass, swarmProfile string) TuningParams {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if st, ok := r.state.Profiles[profileKey(tc, swarmProfile)]; ok {
		return st.Params
	}
	return DefaultTuningParams()
}

// History returns a copy of all logged TuningEvents in chronological order.
func (r *Refiner) History() []TuningEvent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TuningEvent, len(r.state.History))
	copy(out, r.state.History)
	return out
}

// Version returns the current monotonic tuning version.
func (r *Refiner) Version() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.Version
}

// RecordOutcome ingests an OutcomeSignal, deterministically computes any
// bounded parameter refinement, logs a versioned TuningEvent if parameters
// changed, and persists atomically.
func (r *Refiner) RecordOutcome(sig OutcomeSignal) (TuningParams, *TuningEvent, error) {
	if err := validateOutcomeSignal(sig); err != nil {
		return TuningParams{}, nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := ValidateSafetyInvariants(r.state.Invariants); err != nil {
		return TuningParams{}, nil, err
	}

	key := profileKey(sig.TaskClass, sig.SwarmProfile)
	st, ok := r.state.Profiles[key]
	if !ok {
		st = profileState{Params: DefaultTuningParams()}
	}
	before := st.Params
	after := before
	var causes []string

	hadIssue := sig.Truncations > 0 || sig.SeamMismatches > 0 || sig.Contradictions > 0 ||
		sig.Retries >= 2 || sig.RevisionRate >= 0.35 || sig.UserOverrides > 0 || !sig.CompletedCleanly

	if hadIssue {
		st.CleanStreak = 0
		// Anti-oscillation hysteresis: require clean runs to clear cooldown before relaxing.
		if st.RelaxCooldown < 2 {
			st.RelaxCooldown = 2
		}
		if sig.Truncations > 0 {
			after.WholeJobUtilization = clampFloat(round2(after.WholeJobUtilization-0.05), MinWholeJobUtilization, MaxWholeJobUtilization)
			causes = append(causes, fmt.Sprintf("truncations=%d", sig.Truncations))
		}
		if sig.SeamMismatches > 0 {
			after.OverlapLines = clampInt(after.OverlapLines+4, MinOverlapLines, MaxOverlapLines)
			after.ContractBudgetRatio = clampFloat(round2(after.ContractBudgetRatio+0.02), MinContractBudgetRatio, MaxContractBudgetRatio)
			after.StitchRule = escalateStitch(after.StitchRule)
			causes = append(causes, fmt.Sprintf("seam_mismatches=%d", sig.SeamMismatches))
		}
		if sig.Contradictions > 0 {
			after.CoordinationMode = escalateCoord(after.CoordinationMode)
			after.ContractBudgetRatio = clampFloat(round2(after.ContractBudgetRatio+0.03), MinContractBudgetRatio, MaxContractBudgetRatio)
			causes = append(causes, fmt.Sprintf("contradictions=%d", sig.Contradictions))
		}
		if sig.Retries >= 2 || sig.RevisionRate >= 0.35 {
			after.SeamStrategy = SeamCoarseModule
			if after.CoordinationMode == CoordParallel {
				after.CoordinationMode = CoordStaged
			}
			causes = append(causes, fmt.Sprintf("retries=%d,revision_rate=%.2f", sig.Retries, sig.RevisionRate))
		}
		if sig.UserOverrides > 0 {
			after.ContractBudgetRatio = clampFloat(round2(after.ContractBudgetRatio+0.02), MinContractBudgetRatio, MaxContractBudgetRatio)
			after.CoordinationMode = CoordCheckpointed
			causes = append(causes, fmt.Sprintf("user_overrides=%d", sig.UserOverrides))
		}
	} else if !sig.PrefilterBypassed {
		// Only count runs that actually exercised the chunker/stitcher (bypassed jobs must not relax chunking params).
		st.CleanStreak++
		if st.RelaxCooldown > 0 {
			st.RelaxCooldown--
		}
		// Anti-oscillation guard: require cooldown cleared AND >= 3 consecutive clean runs before relaxing numeric bounds,
		// and >= 8 consecutive clean runs before de-escalating structural CoordinationMode / StitchRule (prevents permanent ratchet deadlock).
		if st.RelaxCooldown == 0 && st.CleanStreak >= 8 {
			after.CoordinationMode = deescalateCoord(after.CoordinationMode)
			after.StitchRule = deescalateStitch(after.StitchRule)
			after.WholeJobUtilization = clampFloat(round2(after.WholeJobUtilization+0.02), MinWholeJobUtilization, MaxWholeJobUtilization)
			if after.OverlapLines > 4 {
				after.OverlapLines = clampInt(after.OverlapLines-2, 4, MaxOverlapLines)
			}
			if after != before {
				causes = append(causes, fmt.Sprintf("sustained_clean_deescalation=%d", st.CleanStreak))
				st.CleanStreak = 0
			}
		} else if st.RelaxCooldown == 0 && st.CleanStreak >= 3 {
			after.WholeJobUtilization = clampFloat(round2(after.WholeJobUtilization+0.02), MinWholeJobUtilization, MaxWholeJobUtilization)
			if after.OverlapLines > 4 {
				after.OverlapLines = clampInt(after.OverlapLines-2, 4, MaxOverlapLines)
			}
			if after != before {
				causes = append(causes, fmt.Sprintf("clean_streak=%d", st.CleanStreak))
				// Only reset CleanStreak if we haven't escalated structural modes, so sustained clean streaks can reach >=8 to de-escalate them.
				if after.CoordinationMode == CoordParallel && after.StitchRule == StitchStrictBoundary {
					st.CleanStreak = 0
				}
			}
		}
	}

	if err := ValidateTuningParams(after); err != nil {
		return before, nil, err
	}

	var ev *TuningEvent
	if after != before {
		r.state.Version++
		ts := sig.Timestamp
		if ts.IsZero() {
			ts = r.nowFn().UTC()
		}
		event := TuningEvent{
			Version:      r.state.Version,
			Timestamp:    ts,
			TaskClass:    sig.TaskClass,
			SwarmProfile: sig.SwarmProfile,
			Cause:        joinCauses(causes),
			Metrics:      sig,
			Before:       before,
			After:        after,
		}
		st.Params = after
		st.LastVersion = r.state.Version
		r.state.History = append(r.state.History, event)
		ev = &event
	}
	r.state.Profiles[key] = st
	if err := r.saveLocked(); err != nil {
		return before, nil, err
	}
	return st.Params, ev, nil
}

// RollbackTo restores the TuningParams for (tc, swarmProfile) to the exact
// state recorded at targetVersion (or baseline if targetVersion == 0) and logs
// the rollback as a new immutable TuningEvent.
func (r *Refiner) RollbackTo(tc TaskClass, swarmProfile string, targetVersion int) (TuningParams, TuningEvent, error) {
	if targetVersion < 0 {
		return TuningParams{}, TuningEvent{}, errors.New("targetVersion must be >= 0")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	key := profileKey(tc, swarmProfile)
	cur := DefaultTuningParams()
	if st, ok := r.state.Profiles[key]; ok {
		cur = st.Params
	}

	var target TuningParams
	if targetVersion == 0 {
		target = DefaultTuningParams()
	} else {
		found := false
		for _, ev := range r.state.History {
			if ev.Version == targetVersion && ev.TaskClass == tc && ev.SwarmProfile == swarmProfile {
				target = ev.After
				found = true
				break
			}
		}
		if !found {
			return TuningParams{}, TuningEvent{}, fmt.Errorf("rollback_not_found: version %d for (%s, %s)", targetVersion, tc, swarmProfile)
		}
	}

	if err := ValidateTuningParams(target); err != nil {
		return TuningParams{}, TuningEvent{}, err
	}

	r.state.Version++
	ev := TuningEvent{
		Version:      r.state.Version,
		Timestamp:    r.nowFn().UTC(),
		TaskClass:    tc,
		SwarmProfile: swarmProfile,
		Cause:        fmt.Sprintf("rollback_to_v%d", targetVersion),
		Before:       cur,
		After:        target,
	}
	r.state.Profiles[key] = profileState{
		Params:      target,
		CleanStreak: 0,
		LastVersion: r.state.Version,
	}
	r.state.History = append(r.state.History, ev)
	if err := r.saveLocked(); err != nil {
		return TuningParams{}, TuningEvent{}, err
	}
	return target, ev, nil
}

// ResetToBaseline rolls (tc, swarmProfile) back to DefaultTuningParams().
func (r *Refiner) ResetToBaseline(tc TaskClass, swarmProfile string) (TuningParams, TuningEvent, error) {
	return r.RollbackTo(tc, swarmProfile, 0)
}

func (r *Refiner) loadLocked() error {
	if r.root == nil {
		return nil
	}
	f, err := r.root.Open(stateFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open tuning state: %w", err)
	}
	data, readErr := io.ReadAll(f)
	_ = f.Close()
	if readErr != nil {
		return fmt.Errorf("read tuning state: %w", readErr)
	}
	var snap refinerSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("decode tuning state: %w", err)
	}
	if err := ValidateSafetyInvariants(snap.Invariants); err != nil {
		return err
	}
	if snap.Profiles == nil {
		snap.Profiles = make(map[string]profileState)
	}
	for k, st := range snap.Profiles {
		if err := ValidateTuningParams(st.Params); err != nil {
			return fmt.Errorf("loaded profile %q invalid: %w", k, err)
		}
	}
	r.state = snap
	return nil
}

func (r *Refiner) saveLocked() error {
	if r.root == nil {
		return nil
	}
	data, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tuning state: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%d.%d", stateFileName, os.Getpid(), tempFileSeq.Add(1))
	f, err := r.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp tuning state: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = r.root.Remove(tmpName)
		return fmt.Errorf("write temp tuning state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = r.root.Remove(tmpName)
		return fmt.Errorf("sync temp tuning state: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = r.root.Remove(tmpName)
		return fmt.Errorf("close temp tuning state: %w", err)
	}
	if err := r.root.Rename(tmpName, stateFileName); err != nil {
		_ = r.root.Remove(tmpName)
		return fmt.Errorf("rename tuning state: %w", err)
	}
	return nil
}

func validateOutcomeSignal(sig OutcomeSignal) error {
	if sig.TaskClass == "" {
		return errors.New("outcome signal missing task_class")
	}
	if sig.SwarmProfile == "" {
		return errors.New("outcome signal missing swarm_profile")
	}
	if sig.SeamMismatches < 0 || sig.Contradictions < 0 || sig.Truncations < 0 || sig.Retries < 0 || sig.UserOverrides < 0 {
		return errors.New("outcome signal counts must be non-negative")
	}
	if math.IsNaN(sig.RevisionRate) || sig.RevisionRate < 0 || sig.RevisionRate > 1.0 {
		return fmt.Errorf("outcome signal revision_rate %v out of [0, 1]", sig.RevisionRate)
	}
	return nil
}

func escalateCoord(m CoordinationMode) CoordinationMode {
	switch m {
	case CoordParallel:
		return CoordStaged
	case CoordStaged:
		return CoordCheckpointed
	default:
		return CoordCheckpointed
	}
}

func deescalateCoord(m CoordinationMode) CoordinationMode {
	switch m {
	case CoordCheckpointed:
		return CoordStaged
	case CoordStaged:
		return CoordParallel
	default:
		return CoordParallel
	}
}

func deescalateStitch(s StitchRule) StitchRule {
	switch s {
	case StitchContractVerify:
		return StitchOverlapDedup
	case StitchOverlapDedup:
		return StitchStrictBoundary
	default:
		return s
	}
}

func escalateStitch(s StitchRule) StitchRule {
	switch s {
	case StitchStrictBoundary:
		return StitchOverlapDedup
	case StitchOverlapDedup:
		return StitchContractVerify
	default:
		return s
	}
}

func joinCauses(cs []string) string {
	if len(cs) == 0 {
		return "none"
	}
	out := cs[0]
	for _, c := range cs[1:] {
		out += "; " + c
	}
	return out
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
