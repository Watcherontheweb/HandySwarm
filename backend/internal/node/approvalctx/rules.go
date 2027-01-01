// Package approvalctx decides, from plain facts only, whether an agent action
// may run without asking a human. No model is called, no clock is read and no
// secret is logged. The next slice wires Decide into the node's tool dispatch.
package approvalctx

import "strings"

// Outcome is what the rules decided for one action.
type Outcome string

const (
	// AutoAllowed means the action runs without asking anyone.
	AutoAllowed Outcome = "auto_allowed"
	// Ask means a human is asked before the action runs.
	Ask Outcome = "ask"
	// Held means the rules cannot clear the action at all; only a signed
	// action lifts it.
	Held Outcome = "held"
	// HardGate means the action is a hard gate and stays one.
	HardGate Outcome = "hard_gate"
)

// String returns the outcome as a plain word.
func (o Outcome) String() string { return string(o) }

// Tier says how sensitive the action is.
type Tier int

const (
	// TierRoutine is a routine, reversible action.
	TierRoutine Tier = iota
	// TierSensitive is a sensitive change that needs an admin.
	TierSensitive
	// TierHardGate is a hard gate that no rule may lift.
	TierHardGate
)

// String returns the tier as a plain word.
func (t Tier) String() string {
	switch t {
	case TierRoutine:
		return "routine"
	case TierSensitive:
		return "sensitive"
	case TierHardGate:
		return "hard_gate"
	}
	return "unknown"
}

// Hard reports whether the tier is a hard gate.
func (t Tier) Hard() bool { return t == TierHardGate }

// Action is what the agent wants to do, in plain facts.
type Action struct {
	Tool       string
	Writes     bool
	Sends      bool
	Network    bool
	InScope    bool
	ArgsListed bool
	AutoAllow  bool
	Widened    bool
}

// Risky reports whether the action changes something outside the task itself.
func (a Action) Risky() bool { return a.Writes || a.Sends || a.Network }

// Listed reports whether the action is on the default or the widened
// auto-allow list.
func (a Action) Listed() bool { return a.AutoAllow || a.Widened }

// Context is the plain fact set around the action. Known is false when any
// fact is unknown, which always holds the action.
type Context struct {
	TaskID     string
	Initiation string
	Root       string
	Tainted    bool
	Untrusted  bool
	Dirty      bool
	Known      bool
}

// Unclean reports whether the context is tainted, untrusted or dirty.
func (c Context) Unclean() bool { return c.Tainted || c.Untrusted || c.Dirty }

// Complete reports whether every fact the rules need is known.
func (c Context) Complete() bool {
	return c.Known && c.TaskID != "" && c.Root != ""
}

// ArgsInInitiation reports whether every argument appears in the initiating
// human message. It is a plain substring check; no model is called.
func ArgsInInitiation(initiation string, args []string) bool {
	for _, a := range args {
		if a == "" || !strings.Contains(initiation, a) {
			return false
		}
	}
	return true
}

// Decide returns the outcome for one action. It is pure: the same inputs
// always give the same outcome, and nothing is approved by a timer, an agent,
// a model or the server.
func Decide(a Action, c Context, t Tier) Outcome {
	o, _ := classify(a, c, t)
	return o
}

// Reason returns the plain reason behind the outcome.
func Reason(a Action, c Context, t Tier) string {
	_, r := classify(a, c, t)
	return r
}

func classify(a Action, c Context, t Tier) (Outcome, string) {
	if t == TierHardGate {
		return HardGate, "the action is a hard gate"
	}
	if !c.Complete() || a.Tool == "" {
		return Held, "a fact the rules need is unknown"
	}
	if a.Risky() && c.Unclean() {
		return Held, "a write, send or network action in a tainted, untrusted or dirty context"
	}
	if t == TierSensitive {
		return Ask, "the action is sensitive"
	}
	if !a.InScope {
		return Ask, "the target is outside the task scope"
	}
	if !a.ArgsListed {
		return Ask, "an argument is not in the initiating message"
	}
	if c.Unclean() {
		return Ask, "the context is not clean"
	}
	if !a.Listed() {
		return Ask, "the tool is not on the auto-allow list"
	}
	return AutoAllowed, "routine, reversible, in scope and clean"
}
