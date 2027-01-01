package protocol

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/policy"
)

// Run planning refusals.
var (
	ErrRunEmpty       = errors.New("protocol: the protocol has no roles to plan")
	ErrRunAgent       = errors.New("protocol: a run needs the agent it runs for")
	ErrPinnedModel    = errors.New("protocol: the pinned model is not approved or cannot be placed")
	ErrAgentSwap      = errors.New("protocol: an existing agent's model is never swapped")
	ErrMachineRefused = errors.New("protocol: policy refuses the planned machine")
	ErrNotIdle        = errors.New("protocol: background work runs only on an idle machine")
	ErrCapClosed      = errors.New("protocol: a spend cap closed; the run makes no more cloud calls")
)

// Slot is how a protocol role maps onto the planner's plan.
const (
	SlotWorker  = "worker"
	SlotChecker = "checker"
	SlotReview  = "review"
)

// RunInput is everything PlanRun needs. Planner is the planner input for the
// task (job, catalog, machines, agent profiles); Agent names the agent the run
// is for and is what machine policy is checked against. Background marks work
// nobody is watching: it may use only idle machines, read from Live.
type RunInput struct {
	Protocol   File
	Planner    planner.Input
	Policy     policy.Settings
	Agent      string
	Hour       int
	Background bool
	// Live is the live view of the enrolled machines. Required for background
	// work; a machine missing from it counts as not idle.
	Live []placement.Candidate
}

// RoleCall is one planned model call for one instance of one protocol role.
type RoleCall struct {
	Role    string
	Kind    string
	Index   int
	Slot    string
	Model   string
	Family  string
	Machine string
	// SameFamily is set when a role that should differ in family from another
	// could not: the check still runs, but it is a weaker check.
	SameFamily bool
	// GuardScreen marks the call's output for the injection guard. It is
	// always true: every role output passes the guard before any other role
	// or tool reads it.
	GuardScreen bool
}

// RunPlan is the planned run. Calls are in protocol role order, then index.
type RunPlan struct {
	ProtocolID string
	Calls      []RoleCall
	Private    bool

	tracker *policy.Tracker
	closed  bool
	in      RunInput
}

func slotFor(kind string) string {
	switch kind {
	case "worker", "drafter", "member":
		return SlotWorker
	case "checker", "verifier":
		return SlotChecker
	default:
		return SlotReview
	}
}

// PlanRun turns a protocol into role placements by calling planner.Ensemble
// for every role instance. Workers, drafters and members take the plan's
// worker; checkers and verifiers take its checker, keeping the planner's
// cross-family preference; judges, chairs and aggregators take the checker as
// a review role. A pinned model is used only when it is approved and the
// planner can place it. An agent's own model is never swapped. Members get
// distinct families where the catalog allows. Every planned local call is
// checked against policy.MachineRefusal, and background work against idle
// placement (G8-12). The planner never plans cloud work; cloud calls go
// through CloudCall. tracker may be nil when the household has no caps.
func PlanRun(in RunInput, tracker *policy.Tracker) (*RunPlan, error) {
	if len(in.Protocol.Roles) == 0 {
		return nil, ErrRunEmpty
	}
	if in.Agent == "" {
		return nil, ErrRunAgent
	}
	rp := &RunPlan{ProtocolID: in.Protocol.ID, Private: in.Planner.Job.Private, tracker: tracker, in: in}
	families := map[string]string{}
	for _, e := range in.Planner.Catalog {
		families[e.ID] = e.Family
	}
	roleFamilies := map[string][]string{}
	var memberFamilies []string
	for _, r := range in.Protocol.Roles {
		slot := slotFor(r.Kind)
		for i := 0; i < r.Count; i++ {
			pin := in.Planner
			if r.PinnedModel != "" {
				if agentModel := agentModel(in.Planner); agentModel != "" && agentModel != r.PinnedModel && slot == SlotWorker {
					return nil, fmt.Errorf("%w: role %q pins %s", ErrAgentSwap, r.ID, r.PinnedModel)
				}
				if len(only(in.Planner.Catalog, r.PinnedModel)) == 0 {
					return nil, fmt.Errorf("%w: role %q: %s", ErrPinnedModel, r.ID, r.PinnedModel)
				}
				pin = pinned(in.Planner, r.PinnedModel)
			} else if r.Kind == "member" && agentModel(in.Planner) == "" && len(memberFamilies) > 0 {
				if c := without(in.Planner.Catalog, memberFamilies); hasApproved(c) {
					pin.Catalog = c
				}
			}
			plan, err := planner.Ensemble(pin)
			if err != nil && r.PinnedModel == "" && len(pin.Catalog) != len(in.Planner.Catalog) {
				plan, err = planner.Ensemble(in.Planner)
			}
			if err != nil {
				if r.PinnedModel != "" {
					return nil, fmt.Errorf("%w: role %q: %v", ErrPinnedModel, r.ID, err)
				}
				return nil, err
			}
			if in.Background {
				as, err := placement.Place(plan, in.Live, in.Policy, in.Agent, in.Hour)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrNotIdle, err)
				}
				for _, a := range as {
					if a.Role == placement.RoleWorker {
						plan.Worker.Machine = a.Machine
					} else {
						plan.Checker.Machine = a.Machine
					}
				}
			}
			call := RoleCall{Role: r.ID, Kind: r.Kind, Index: i, Slot: slot, GuardScreen: true}
			if slot == SlotWorker || r.PinnedModel != "" {
				call.Model, call.Machine = plan.Worker.Model, plan.Worker.Machine
			} else {
				call.Model, call.Machine = plan.Checker.Model, plan.Checker.Machine
				call.SameFamily = plan.SameFamilyCheck
			}
			if r.PinnedModel != "" && call.Model != r.PinnedModel {
				return nil, fmt.Errorf("%w: role %q: %s", ErrPinnedModel, r.ID, r.PinnedModel)
			}
			call.Family = families[call.Model]
			if r.DifferentFamilyFrom != "" {
				for _, f := range roleFamilies[r.DifferentFamilyFrom] {
					if f == call.Family {
						call.SameFamily = true
					}
				}
			}
			if err := rp.checkMachine(call.Machine); err != nil {
				return nil, err
			}
			if r.Kind == "member" {
				memberFamilies = append(memberFamilies, call.Family)
			}
			roleFamilies[r.ID] = append(roleFamilies[r.ID], call.Family)
			rp.Calls = append(rp.Calls, call)
		}
	}
	return rp, nil
}

func (rp *RunPlan) checkMachine(label string) error {
	live, known := inventory.StateUnknown, false
	for _, c := range rp.in.Live {
		if c.Label == label {
			live, known = c.Live, true
		}
	}
	if err := policy.MachineRefusal(rp.in.Policy, label, rp.in.Agent, rp.in.Hour,
		live == inventory.StateOnBattery, live == inventory.StateGaming); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrMachineRefused, label, err)
	}
	if rp.in.Background && (!known || !inventory.Available(live)) {
		return fmt.Errorf("%w: %s", ErrNotIdle, label)
	}
	return nil
}

// CheckCall re-checks one planned local call just before it is made: the
// machine policy and, for background work, idle state may have changed since
// planning.
func (rp *RunPlan) CheckCall(c RoleCall, live []placement.Candidate) error {
	rp.in.Live = live
	return rp.checkMachine(c.Machine)
}

// CloudCall is checked before any cloud model call the run makes. A private
// job never goes to the cloud; policy.CloudRefusal decides the rest; then the
// cost is spent against capName. Once any cap refuses, the run makes no more
// cloud calls, whatever later calls would cost.
func (rp *RunPlan) CloudCall(provider, capName string, cost int64) error {
	if rp.closed {
		return ErrCapClosed
	}
	category := ""
	if cats := rp.in.Planner.Job.Categories; len(cats) > 0 {
		category = cats[0]
	}
	if err := policy.CloudRefusal(rp.in.Policy, category, rp.Private, provider); err != nil {
		return err
	}
	if rp.tracker == nil {
		return ErrCapClosed
	}
	if err := rp.tracker.Spend(capName, cost); err != nil {
		rp.closed = true
		return fmt.Errorf("%w: %v", ErrCapClosed, err)
	}
	return nil
}

// pinAgent is the planner agent a pinned role is planned under, so the
// planner places exactly the pinned model as its worker while still choosing
// a checker from the whole catalog.
const pinAgent = "protocol-pinned-role"

func pinned(in planner.Input, model string) planner.Input {
	out := in
	allowed := in.AllowedMachines[in.Job.Agent]
	if in.Job.Agent == "" {
		allowed = nil
		for _, m := range in.Machines {
			allowed = append(allowed, m.Label)
		}
	}
	out.AgentProfiles = map[string]string{pinAgent: model}
	out.AllowedMachines = map[string][]string{pinAgent: allowed}
	out.Job.Agent = pinAgent
	return out
}

func agentModel(in planner.Input) string {
	if in.Job.Agent == "" {
		return ""
	}
	return in.AgentProfiles[in.Job.Agent]
}

func only(cat []planner.CatalogEntry, id string) []planner.CatalogEntry {
	var out []planner.CatalogEntry
	for _, e := range cat {
		if e.ID == id && e.Status == planner.StatusApproved {
			out = append(out, e)
		}
	}
	return out
}

// without returns the catalog without models of the used families, so the
// next member is planned on a new family where one is approved.
func without(cat []planner.CatalogEntry, used []string) []planner.CatalogEntry {
	u := map[string]bool{}
	for _, f := range used {
		u[f] = true
	}
	out := make([]planner.CatalogEntry, 0, len(cat))
	for _, e := range cat {
		if !u[e.Family] {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func hasApproved(cat []planner.CatalogEntry) bool {
	for _, e := range cat {
		if e.Status == planner.StatusApproved {
			return true
		}
	}
	return false
}
