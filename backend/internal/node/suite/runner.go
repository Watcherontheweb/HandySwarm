// Package suite holds the pure scheduling rules for a local benchmark suite
// run. Nothing here reads a clock, starts a goroutine or calls a model: the
// caller reports the machine live state and the job state, and this package
// decides whether a run may start, must yield, may resume or may unload a
// model. The next slice wires these decisions into the node.
package suite

// RunState is where a suite run is in its life.
type RunState int

const (
	// RunIdleNotStarted is a run that has not begun.
	RunIdleNotStarted RunState = iota
	// RunRunning is a run that holds the machine.
	RunRunning
	// RunYielded is a run that gave the machine back and waits for an event.
	RunYielded
	// RunFinished is a run that is over.
	RunFinished
)

// String names the run state for logs and tests.
func (s RunState) String() string {
	switch s {
	case RunIdleNotStarted:
		return "idle_not_started"
	case RunRunning:
		return "running"
	case RunYielded:
		return "yielded"
	case RunFinished:
		return "finished"
	default:
		return "unknown_run_state"
	}
}

// Machine live states the caller may report. Anything not listed here, and the
// empty string, is unknown and refuses.
const (
	StateIdle         = "idle"
	StatePersonActive = "person_active"
	StateGaming       = "gaming"
	StateOnBattery    = "on_battery"
	StateThermalLimit = "thermal_limit"
	StateUnknown      = "unknown"
)

// Inputs is the machine and job state the caller reports.
type Inputs struct {
	State              string
	LiveJobRunning     bool
	LiveJobNeedsMemory bool
	SuiteVersion       string
}

// Reason says why a decision is not an action.
type Reason string

const (
	ReasonNone           Reason = ""
	ReasonNotIdle        Reason = "not_idle"
	ReasonLiveJobRunning Reason = "live_job_running"
	ReasonUnknownState   Reason = "unknown_state"
	ReasonFinished       Reason = "finished"
)

// Action is what the caller may do next.
type Action int

const (
	ActionNone Action = iota
	ActionStart
	ActionYield
	ActionResume
)

// String names the action for logs and tests.
func (a Action) String() string {
	switch a {
	case ActionNone:
		return "none"
	case ActionStart:
		return "start"
	case ActionYield:
		return "yield"
	case ActionResume:
		return "resume"
	default:
		return "unknown_action"
	}
}

// Decision is the result of one scheduling step. It carries the suite version
// so a result can never be compared with a different suite by accident.
type Decision struct {
	Action       Action
	Reason       Reason
	SuiteVersion string
}

// MayStart is true only when the machine is idle and no live job is running.
// Every other state, including an unknown or empty one, refuses.
func MayStart(in Inputs) bool {
	return in.State == StateIdle && !in.LiveJobRunning
}

// YieldReason reports why a run must give the machine back. It is false only
// while the machine is idle and no live job is running.
func YieldReason(in Inputs) (Reason, bool) {
	switch {
	case in.State != StateIdle:
		if in.State == StateUnknown || in.State == "" {
			return ReasonUnknownState, true
		}
		return ReasonNotIdle, true
	case in.LiveJobRunning:
		return ReasonLiveJobRunning, true
	default:
		return ReasonNone, false
	}
}

// Decide is the whole rule set in one call. A run never resumes by elapsed
// time: only the state and job facts the caller reports can move it.
func Decide(state RunState, in Inputs) Decision {
	d := Decision{SuiteVersion: in.SuiteVersion}
	switch state {
	case RunFinished:
		d.Reason = ReasonFinished
		return d
	case RunRunning:
		if r, ok := YieldReason(in); ok {
			d.Action = ActionYield
			d.Reason = r
		}
		return d
	case RunYielded:
		if MayStart(in) {
			d.Action = ActionResume
			return d
		}
		if r, ok := YieldReason(in); ok {
			d.Reason = r
		}
		return d
	case RunIdleNotStarted:
		if MayStart(in) {
			d.Action = ActionStart
			return d
		}
		if r, ok := YieldReason(in); ok {
			d.Reason = r
		}
		return d
	default:
		d.Reason = ReasonUnknownState
		return d
	}
}

// Advance is the state the run is in after the caller acts on Decide. It is
// the same state when there is no action.
func Advance(state RunState, in Inputs) RunState {
	switch Decide(state, in).Action {
	case ActionStart:
		return RunRunning
	case ActionResume:
		return RunRunning
	case ActionYield:
		return RunYielded
	default:
		return state
	}
}

// UnloadAllowed is false whenever a live job uses the model, or a live job
// needs memory at all: a run never asks to unload something it is using.
func UnloadAllowed(in Inputs, modelInUseByLiveJob bool) bool {
	if modelInUseByLiveJob || in.LiveJobNeedsMemory {
		return false
	}
	return true
}

// CompareAllowed is true only when two suite versions are equal and both are
// non-empty. Results from different or unnamed suites are never compared.
func CompareAllowed(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b
}
