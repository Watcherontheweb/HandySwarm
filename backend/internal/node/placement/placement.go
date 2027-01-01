// Package placement chooses an enrolled machine for every role in a plan.
//
// A machine is used for a role only when all of these hold:
//
//   - it is enrolled: it is in the candidate list and carries a label;
//   - it is idle: inventory.Available reports its live state as available
//     (proposed default O1: available only when idle);
//   - policy allows it: policy.MachineAllowed is true for the label, the agent
//     and the hour;
//   - it has a free gateway slot: FreeSlots is greater than zero and a slot is
//     still left after earlier roles in the same plan took theirs;
//   - it hosts the role's model.
//
// The candidate with the most free slots wins; ties break by label so the
// result does not depend on the order the caller listed the machines.
//
// Placement never falls back to the cloud and never talks to the gateway: the
// caller dispatches the returned assignments through the Gate 4 gateway slot.
// A role that fits nowhere is refused with ErrNoPlacement, which names the
// role.
//
// Reachability: this package is not wired into the node yet. The node's
// model-run path (G8-22 protocol run and G11-03 agent model endpoint) calls
// Place; nothing in this slice mounts it.
package placement

import (
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/policy"
)

// Role names used in assignments and errors.
const (
	RoleWorker  = "worker"
	RoleChecker = "checker"
)

// Candidate is one enrolled machine as the caller sees it.
type Candidate struct {
	// Label names the machine. An empty label means the machine is not
	// enrolled and is never used.
	Label string
	// Live is the machine's live state from the inventory package.
	Live inventory.State
	// FreeSlots is the number of gateway slots the machine has free.
	FreeSlots int
	// Models lists the model ids the machine hosts.
	Models []string
	// NodeID is the canonical node identifier used for deduplication and dispatch.
	NodeID string
	// Endpoint is the peer address when this candidate is a remote machine.
	Endpoint string
	// Transport is nodelink, lanpeer, or local.
	Transport string
	// Local reports whether this candidate is the local machine.
	Local bool
	// ModelsVisible reports whether this peer allows the sender to see its models.
	ModelsVisible bool
	// AcceptsRemoteJobs reports whether this machine accepts remote jobs from the sender.
	AcceptsRemoteJobs bool
	// ContextTokens is the per-slot context window supported on this machine (0 = unknown).
	ContextTokens int
	// OutputReservation is the output token reservation reported by this machine (0 = derive from ContextTokens).
	OutputReservation int
	// TokensPerSec is the measured or reported generation speed (0 = unknown).
	TokensPerSec float64
	// VRAMBytes and RAMBytes record memory capacity for capability-aware sizing.
	VRAMBytes int64
	RAMBytes  int64
	// DeviceClass is desktop, laptop, or phone (leaves room for lightweight workers).
	DeviceClass string
	// ModelFamilies maps model IDs to model family names when known.
	ModelFamilies map[string]string
}

// Assignment is one role bound to one machine.
type Assignment struct {
	// Role is RoleWorker or RoleChecker.
	Role string
	// Model is the model the role runs.
	Model string
	// Machine is the label of the machine chosen for the role.
	Machine string
}

// ErrNoPlacement is returned when a role fits no enrolled machine. There is
// no cloud fallback: the caller stops and tells the user.
var ErrNoPlacement = errors.New("placement: no enrolled machine fits the role")

// ErrNoRoles is returned when the plan carries no role with a model.
var ErrNoRoles = errors.New("placement: the plan has no role to place")

// NoPlacementError names the role that could not be placed and why.
type NoPlacementError struct {
	// Role is the plan role that fits nowhere.
	Role string
	// Reason is a short, non-secret explanation.
	Reason string
}

func (e *NoPlacementError) Error() string {
	return fmt.Sprintf("placement: role %q fits no enrolled machine: %s", e.Role, e.Reason)
}

// Is lets callers match on ErrNoPlacement with errors.Is.
func (e *NoPlacementError) Is(target error) bool { return target == ErrNoPlacement }

type role struct {
	name  string
	model string
}

// roles lists the plan's roles in order: the worker, then the checker. A role
// with no model is not part of the plan and is skipped.
func roles(p planner.Plan) []role {
	var out []role
	if p.Worker.Model != "" {
		out = append(out, role{RoleWorker, p.Worker.Model})
	}
	if p.Checker.Model != "" {
		out = append(out, role{RoleChecker, p.Checker.Model})
	}
	return out
}

// Place chooses an enrolled machine for every role in the plan.
//
// Roles are placed worker first and each placement takes one free slot from
// its machine, so a machine with a single slot serves at most one role. The
// planner's own machine choice is advisory: placement re-checks every rule
// against the live candidates. pol, agent and hour are handed straight to
// policy.MachineAllowed.
func Place(plan planner.Plan, machines []Candidate, pol policy.Settings, agent string, hour int) ([]Assignment, error) {
	rs := roles(plan)
	if len(rs) == 0 {
		return nil, ErrNoRoles
	}
	out := make([]Assignment, 0, len(rs))
	free := make([]int, len(machines))
	for i, m := range machines {
		free[i] = m.FreeSlots
	}
	for _, r := range rs {
		idx := -1
		for i, m := range machines {
			if !usable(m, free[i], r.model, pol, agent, hour) {
				continue
			}
			if idx < 0 || free[i] > free[idx] || (free[i] == free[idx] && m.Label < machines[idx].Label) {
				idx = i
			}
		}
		if idx < 0 {
			return nil, &NoPlacementError{Role: r.name, Reason: reason(machines, free, r.model, pol, agent, hour)}
		}
		free[idx]--
		out = append(out, Assignment{Role: r.name, Model: r.model, Machine: machines[idx].Label})
	}
	return out, nil
}

func idle(m Candidate) bool { return m.Label != "" && inventory.Available(m.Live) }

func allowed(m Candidate, pol policy.Settings, agent string, hour int) bool {
	return policy.MachineAllowed(pol, m.Label, agent, hour, m.Live == inventory.StateOnBattery, m.Live == inventory.StateGaming)
}

func usable(m Candidate, free int, model string, pol policy.Settings, agent string, hour int) bool {
	return idle(m) && allowed(m, pol, agent, hour) && free > 0 && hosts(m.Models, model)
}

func hosts(models []string, model string) bool {
	for _, m := range models {
		if m == model {
			return true
		}
	}
	return false
}

// reason explains, without secrets, the first rule that emptied the field.
func reason(machines []Candidate, free []int, model string, pol policy.Settings, agent string, hour int) string {
	if len(machines) == 0 {
		return "no enrolled machines were offered"
	}
	var nIdle, nAllowed, nSlot int
	for i, m := range machines {
		if !idle(m) {
			continue
		}
		nIdle++
		if !allowed(m, pol, agent, hour) {
			continue
		}
		nAllowed++
		if free[i] <= 0 {
			continue
		}
		nSlot++
	}
	switch {
	case nIdle == 0:
		return "no enrolled machine is idle"
	case nAllowed == 0:
		return "policy allows none of the idle machines"
	case nSlot == 0:
		return "no allowed machine has a free gateway slot"
	default:
		return "no allowed machine with a free slot hosts the model"
	}
}

// PlacePinned chooses one enrolled machine for a pinned agent instance running
// a specific model. It applies the exact same idle, policy.MachineAllowed, and
// free-slot checks as Place and never falls back to another model or the cloud.
func PlacePinned(machines []Candidate, model string, pol policy.Settings, agent string, hour int) (Assignment, error) {
	if model == "" {
		return Assignment{}, ErrNoRoles
	}
	free := make([]int, len(machines))
	for i, m := range machines {
		free[i] = m.FreeSlots
	}
	idx := -1
	for i, m := range machines {
		if !usable(m, free[i], model, pol, agent, hour) {
			continue
		}
		if idx < 0 || free[i] > free[idx] || (free[i] == free[idx] && m.Label < machines[idx].Label) {
			idx = i
		}
	}
	if idx < 0 {
		return Assignment{}, &NoPlacementError{Role: RoleWorker, Reason: reason(machines, free, model, pol, agent, hour)}
	}
	return Assignment{Role: RoleWorker, Model: model, Machine: machines[idx].Label}, nil
}
