package swarmdecomp

import (
	"context"
	"errors"
)

// Pipeline wires the zero-LLM front-door prefilter, Pillar 1
// (swarm-capacity-aware sizing), Pillar 2 (intelligent task-general
// decomposition + fail-closed guardrails), live outcome detectors, and
// Pillar 3 (logged, bounded, reversible self-refining tuning).
type Pipeline struct {
	Config      PoolConfig
	Prefilter   PrefilterConfig
	Workers     []Worker
	Switchboard *RegistrySwitchboard
	Planner     PlannerClient
	Refiner     *Refiner
}

// NewPipeline constructs a validated Pipeline wired to a Switchboard.
func NewPipeline(cfg PoolConfig, ws []Worker, planner PlannerClient, refiner *Refiner) (*Pipeline, error) {
	if err := ValidateWorkers(ws, cfg); err != nil {
		return nil, err
	}
	if refiner == nil {
		var err error
		refiner, err = OpenRefiner("")
		if err != nil {
			return nil, err
		}
	}
	if err := ValidateSafetyInvariants(refiner.Invariants()); err != nil {
		return nil, err
	}
	sb, err := NewRegistrySwitchboard(ws, cfg, nil)
	if err != nil {
		return nil, err
	}
	copied := make([]Worker, len(ws))
	copy(copied, ws)
	return &Pipeline{
		Config:      cfg.normalized(),
		Prefilter:   PrefilterConfig{}.normalized(),
		Workers:     copied,
		Switchboard: sb,
		Planner:     planner,
		Refiner:     refiner,
	}, nil
}

// CheckPrefilter evaluates the zero-LLM front-door prefilter for a job.
func (p *Pipeline) CheckPrefilter(job JobInput) PrefilterDecision {
	tc := DetectTaskClass(job)
	profile := SwarmProfileKey(p.Workers)
	tuning := p.Refiner.ParamsFor(tc, profile)
	return EvaluatePrefilter(job, p.Workers, tuning, p.Prefilter)
}

// PlanAndSize pulls the current tuned parameters for the job's task class and
// swarm profile, runs the zero-LLM prefilter, and produces a fail-closed
// validated DecompositionPlan.
func (p *Pipeline) PlanAndSize(ctx context.Context, job JobInput) (DecompositionPlan, error) {
	if p == nil {
		return DecompositionPlan{}, errors.New("pipeline is nil")
	}
	tc := DetectTaskClass(job)
	profile := SwarmProfileKey(p.Workers)
	tuning := p.Refiner.ParamsFor(tc, profile)
	return DecomposeWithSwitchboard(ctx, job, p.Workers, p.Config, tuning, p.Planner, p.Switchboard)
}

// Recombine stitches unit outputs back together according to plan.StitchRule.
func (p *Pipeline) Recombine(plan DecompositionPlan, unitOutputs map[string]string) (string, error) {
	return Recombine(plan, unitOutputs)
}

// RecombineAndRecord stitches unit outputs, runs live truncation/seam/
// contradiction detectors, and automatically feeds the resulting OutcomeSignal
// into the self-refining Refiner.
func (p *Pipeline) RecombineAndRecord(
	plan DecompositionPlan,
	results []UnitResult,
	userOverrides int,
	revisionRate float64,
) (string, DetectionReport, *TuningEvent, error) {
	if p == nil {
		return "", DetectionReport{}, nil, errors.New("pipeline is nil")
	}
	profile := SwarmProfileKey(p.Workers)
	merged, rep, sig, err := RecombineAndInspect(plan, profile, results, userOverrides, revisionRate)
	if err != nil {
		return "", rep, nil, err
	}
	_, ev, err := p.Refiner.RecordOutcome(sig)
	if err != nil {
		return merged, rep, nil, err
	}
	return merged, rep, ev, nil
}

// RecordOutcome feeds observed execution signals back into the self-refining
// tuning loop for the pipeline's active swarm profile.
func (p *Pipeline) RecordOutcome(sig OutcomeSignal) (TuningParams, *TuningEvent, error) {
	if sig.SwarmProfile == "" {
		sig.SwarmProfile = SwarmProfileKey(p.Workers)
	}
	return p.Refiner.RecordOutcome(sig)
}

// SummonFleet negotiates a concrete multi-instance fleet layout via the
// pipeline's Switchboard before splitting.
func (p *Pipeline) SummonFleet(ctx context.Context, req FleetSummonRequest) (FleetProfile, error) {
	if p == nil || p.Switchboard == nil {
		return FleetProfile{}, errors.New("pipeline switchboard is nil")
	}
	return p.Switchboard.SummonFleet(ctx, req)
}

// PlanWithFleet runs fleet-summoning negotiation first, then decomposes the job
// strictly against the summoned fleet's exact instance count and per-instance
// NCtx, attaching both FleetProfile and the ordered CallUpSchedule.
func (p *Pipeline) PlanWithFleet(ctx context.Context, job JobInput, fleetReq FleetSummonRequest) (DecompositionPlan, error) {
	if p == nil || p.Switchboard == nil {
		return DecompositionPlan{}, errors.New("pipeline switchboard is nil")
	}
	if fleetReq.JobID == "" {
		fleetReq.JobID = job.JobID
	}
	fleet, err := p.Switchboard.SummonFleet(ctx, fleetReq)
	if err != nil {
		return DecompositionPlan{}, err
	}
	liveWS := fleet.LiveWorkers()
	if len(liveWS) == 0 {
		return DecompositionPlan{}, errors.New("summoned fleet has zero live workers")
	}
	tc := DetectTaskClass(job)
	profile := SwarmProfileKey(liveWS)
	tuning := p.Refiner.ParamsFor(tc, profile)
	plan, err := DecomposeWithSwitchboard(ctx, job, liveWS, p.Config, tuning, p.Planner, p.Switchboard)
	if err != nil {
		return DecompositionPlan{}, err
	}
	plan.FleetProfile = &fleet
	if sched, sErr := p.Switchboard.ScheduleCallUps(plan, &fleet); sErr == nil {
		plan.CallUpSchedule = sched
	}
	return plan, nil
}
