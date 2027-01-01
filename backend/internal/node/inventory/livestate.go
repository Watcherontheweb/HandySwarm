// Package inventory holds local machine readings for the Gate 8 baseline
// routing core. A reading is a description of the machine, not a clock and
// not a grant: nothing in this package approves anything, no reading lifts a
// restriction on its own, and only a signed action can do that. The next
// slice wires Classify into the node's routing input; this package stays a
// pure local reading with no timers and no wall clock.
package inventory

import "math"

// State is the live state of one machine, read locally.
type State string

const (
	StateIdle         State = "idle"
	StatePersonActive State = "person_active"
	StateGaming       State = "gaming"
	StateOnBattery    State = "on_battery"
	StateThermalLimit State = "thermal_limit"
	StateUnknown      State = "unknown"
)

const (
	// IdleThresholdSeconds is how long input must be absent before the
	// machine reads as idle rather than person-active.
	IdleThresholdSeconds int64 = 300

	// GPUBusyPercent is the utilization at or above which the GPU counts
	// as busy.
	GPUBusyPercent float64 = 80
)

// Observations are the caller-supplied readings for one machine.
//
// IdleSeconds is how long no input device has been used; a negative value
// means the caller could not read it. GPUPercent is GPU utilization from 0
// to 100; a negative value or NaN means it could not be read. GamePresent is
// true when a full-screen window or a known game process is present.
// OnBattery is true when the machine is not on external power.
// ThermalThrottle is true when the machine reports thermal throttling.
type Observations struct {
	IdleSeconds     int64
	GPUPercent      float64
	GamePresent     bool
	OnBattery       bool
	ThermalThrottle bool
}

// Classify builds the live state from caller-supplied observations. It is a
// local reading, not a clock: it reads nothing itself and never grants
// anything. Unreadable or contradictory observations give StateUnknown.
// Otherwise precedence is gaming over person_active over thermal_limit over
// on_battery over idle.
func Classify(obs Observations) State {
	if !obs.readable() {
		return StateUnknown
	}
	if obs.contradictory() {
		return StateUnknown
	}
	switch {
	case obs.GamePresent:
		return StateGaming
	case obs.IdleSeconds < IdleThresholdSeconds:
		return StatePersonActive
	case obs.ThermalThrottle:
		return StateThermalLimit
	case obs.OnBattery:
		return StateOnBattery
	default:
		return StateIdle
	}
}

// Available reports whether the router may treat the machine as available.
// Only idle is available: person_active, gaming, on_battery, thermal_limit
// and unknown are not. Default deny. A later signed per-machine setting may
// allow light work while a person is active; that is out of scope here.
func Available(s State) bool { return s == StateIdle }

// readable reports whether every observation could be taken.
func (o Observations) readable() bool {
	if o.IdleSeconds < 0 {
		return false
	}
	if math.IsNaN(o.GPUPercent) {
		return false
	}
	if o.GPUPercent < 0 || o.GPUPercent > 100 {
		return false
	}
	return true
}

// contradictory reports whether the observations cannot all be true at once.
func (o Observations) contradictory() bool {
	idleWindow := o.IdleSeconds >= IdleThresholdSeconds
	if o.GamePresent && idleWindow {
		return true
	}
	if !o.GamePresent && idleWindow && o.GPUPercent >= GPUBusyPercent {
		return true
	}
	return false
}
