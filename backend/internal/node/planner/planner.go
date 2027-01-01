// Package planner builds an ensemble plan for one job: which approved model
// does the work, which model checks it, and which machine each one lands on.
//
// It is pure. No I/O, no model calls, no timers, no clock reads, no network.
// Given the same Input it returns the same Plan, byte for byte, so a plan can
// be shown to a user twice and read the same way both times.
//
// Rules this package enforces, all of them default-deny:
//
//   - only catalog entries with Status "approved" may be planned;
//   - only machines that are Available and have enough FreeVRAM may be used;
//   - for a job that belongs to an agent, only machines on that agent's
//     allowed list may be used, and an agent with no allowed machines (a
//     missing entry or an empty one) cannot be planned at all;
//   - an existing agent keeps the model named in its profile as the worker.
//     The planner may choose the machine and never another worker model. If
//     that model cannot be placed the plan says so and nothing is swapped in;
//   - the checker is chosen from every approved model that covers the job,
//     preferring a different family from the worker and then a different
//     model. When no other model fits the check still runs and the plan
//     carries the same_family flag;
//   - a CheatPenalty outside (0,1] makes a model ineligible rather than
//     silently rescored;
//   - a private job is planned on local machines only. This planner never
//     plans cloud work.
package planner

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Catalog entry statuses. Only StatusApproved may be planned.
const (
	StatusApproved    = "approved"
	StatusRetired     = "retired"
	StatusQuarantined = "quarantined"
)

// StyleWeight is multiplied by a model's style score and added to its score
// when the job's category is a style category.
const StyleWeight = 0.25

// SameFamilyFlag is the marker the plan carries, and the explanation shows,
// when no model of a different family could be placed for the check. The check
// still runs; the flag is what tells the user it is a weaker check.
const SameFamilyFlag = "same_family"

// Job is what the caller wants done.
type Job struct {
	// Categories is the sorted category list for the job. Only the first
	// entry is scored; the rest are carried for the caller's own use.
	Categories []string
	// Subtype is the refined subtype, empty when there is none.
	Subtype string
	// LiveWait means somebody is watching: the job takes the fastest machine
	// that fits.
	LiveWait bool
	// Private means the job stays on local machines. This planner never plans
	// cloud work, so a private job is planned exactly like any other job and
	// the explanation says so.
	Private bool
	// Agent is the agent the job belongs to, empty for a new job.
	Agent string
}

// CatalogEntry is one model in the catalog.
type CatalogEntry struct {
	ID           string
	Family       string
	MinVRAM      int64
	Categories   []string
	Status       string
	CheatPenalty float64 // must be in (0,1]
	Score        map[string]float64
	SubtypeScore map[string]float64
	SubtypeCount map[string]int
	StyleScore   map[string]float64
}

// Machine is one place the work could run.
type Machine struct {
	Label     string
	FreeVRAM  int64
	Available bool
	Speed     float64
}

// Input is everything the planner is allowed to know.
type Input struct {
	Job Job
	// Catalog is the model catalog. Order does not matter: the planner sorts.
	Catalog []CatalogEntry
	// Machines is every machine the node knows about.
	Machines []Machine
	// AgentProfiles maps an agent to the model id it is pinned to.
	AgentProfiles map[string]string
	// AllowedMachines maps an agent to the machine labels it may use. A
	// missing entry and an empty entry both mean "none allowed".
	AllowedMachines map[string][]string
	// StyleCategories is the set of categories that carry a style score.
	StyleCategories map[string]bool
	// SubtypeMin is how many observations a category needs before its subtype
	// score is used instead of its plain score.
	SubtypeMin int
}

// Role is one model on one machine.
type Role struct {
	Model   string
	Machine string
}

// Plan is the result. Explanation is plain language for a person, and never
// carries a secret, a key or a message body.
type Plan struct {
	Worker          Role
	Checker         Role
	SameFamilyCheck bool
	Explanation     []string
}

// Refusal reasons. Every refusal the planner can make has its own sentinel so
// a caller can tell "nothing is approved" from "nothing has room".
var (
	ErrNoCategories  = errors.New("planner: the job names no category")
	ErrNoMachines    = errors.New("planner: no machine can take the job")
	ErrNoModel       = errors.New("planner: no approved model can take the job")
	ErrAgentProfile  = errors.New("planner: the agent has no profile")
	ErrAgentMachines = errors.New("planner: the agent is allowed no machines")
	ErrAgentModel    = errors.New("planner: the agent's model cannot be placed")
)

// Refusal is an error that names the reason a job could not be planned.
type Refusal struct {
	Kind   error
	Reason string
	Detail string
}

func (e *Refusal) Error() string {
	if e.Detail == "" {
		return "planner: " + e.Reason
	}
	return "planner: " + e.Reason + ": " + e.Detail
}

// Is lets a caller match on errors.Is(err, planner.ErrNoModel) and friends.
func (e *Refusal) Is(target error) bool { return target == e.Kind }

func refuse(kind error, reason, detail string) error {
	return &Refusal{Kind: kind, Reason: reason, Detail: detail}
}

// Ensemble plans one job. It returns an error naming the reason when the job
// cannot be placed; it never quietly substitutes a model or a machine.
func Ensemble(in Input) (Plan, error) {
	category, err := jobCategory(in.Job)
	if err != nil {
		return Plan{}, err
	}
	machines, err := machineChoices(in)
	if err != nil {
		return Plan{}, err
	}
	workerModels, err := candidateModels(in, category)
	if err != nil {
		return Plan{}, err
	}
	checkerModels, err := approvedCovering(in, category)
	if err != nil {
		return Plan{}, err
	}

	worker, err := pickWorker(in, workerModels, machines, category)
	if err != nil {
		return Plan{}, err
	}

	left := make(map[string]int64, len(machines))
	for _, m := range machines {
		left[m.Label] = m.FreeVRAM
	}
	left[worker.machine.Label] -= worker.model.MinVRAM

	checker, ok := pickChecker(in, checkerModels, machines, left, category, worker)
	if !ok {
		return Plan{}, refuse(ErrNoMachines, "no room for the check",
			"no machine has room for a second model after "+worker.model.ID+" took "+fmt.Sprintf("%d", worker.model.MinVRAM)+" on "+worker.machine.Label)
	}

	plan := Plan{
		Worker:          Role{Model: worker.model.ID, Machine: worker.machine.Label},
		Checker:         Role{Model: checker.model.ID, Machine: checker.machine.Label},
		SameFamilyCheck: checker.model.Family == worker.model.Family,
	}
	plan.Explanation = explain(in, category, worker, checker, plan.SameFamilyCheck)
	return plan, nil
}

func jobCategory(job Job) (string, error) {
	if len(job.Categories) == 0 || strings.TrimSpace(job.Categories[0]) == "" {
		return "", refuse(ErrNoCategories, "no category", "the job names no category to score")
	}
	return job.Categories[0], nil
}

// machineChoices returns the machines this job may use at all, in catalog
// order. Machine preference is applied later, per placement.
func machineChoices(in Input) ([]Machine, error) {
	if in.Job.Agent == "" {
		var out []Machine
		for _, m := range in.Machines {
			if !m.Available {
				continue
			}
			out = append(out, m)
		}
		if len(out) == 0 {
			return nil, refuse(ErrNoMachines, "no machine", "no machine is available")
		}
		return out, nil
	}
	allowed, listed := in.AllowedMachines[in.Job.Agent]
	if !listed || len(allowed) == 0 {
		return nil, refuse(ErrAgentMachines, "no allowed machines",
			"agent "+in.Job.Agent+" is allowed no machines, so nothing may run for it")
	}
	set := make(map[string]bool, len(allowed))
	for _, label := range allowed {
		set[label] = true
	}
	var out []Machine
	for _, m := range in.Machines {
		if !m.Available || !set[m.Label] {
			continue
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, refuse(ErrAgentMachines, "no allowed machine is free",
			"agent "+in.Job.Agent+" is allowed machines but none of them is available")
	}
	return out, nil
}

// candidateModels returns the models this job may run as the worker, best
// score first, ties broken on model id. For an agent job it is exactly the
// profile model, and nothing else.
func candidateModels(in Input, category string) ([]CatalogEntry, error) {
	if in.Job.Agent == "" {
		return approvedCovering(in, category)
	}

	modelID, ok := in.AgentProfiles[in.Job.Agent]
	if !ok || strings.TrimSpace(modelID) == "" {
		return nil, refuse(ErrAgentProfile, "unknown agent",
			"the job names agent "+in.Job.Agent+" and no profile names a model for it")
	}
	for _, e := range in.Catalog {
		if e.ID != modelID {
			continue
		}
		if e.Status != StatusApproved {
			return nil, refuse(ErrAgentModel, "model is not approved",
				"the agent's model "+modelID+" is "+e.Status+" and may not run")
		}
		if !covers(e, category) {
			return nil, refuse(ErrAgentModel, "model does not cover the category",
				"the agent's model "+modelID+" does not cover "+category)
		}
		if !penaltyUsable(e.CheatPenalty) {
			return nil, refuse(ErrAgentModel, "model has no usable cheat penalty",
				"the agent's model "+modelID+" carries a cheat penalty outside (0,1]")
		}
		return []CatalogEntry{e}, nil
	}
	return nil, refuse(ErrAgentModel, "model is not in the catalog",
		"the agent's model "+modelID+" is not in the catalog")
}

// approvedCovering returns every approved model that covers the category and
// carries a usable cheat penalty, best score first, ties broken on model id.
// The worker for a new job and the checker for any job both come from here.
func approvedCovering(in Input, category string) ([]CatalogEntry, error) {
	var out []CatalogEntry
	for _, e := range in.Catalog {
		if e.Status != StatusApproved {
			continue
		}
		if !covers(e, category) {
			continue
		}
		if !penaltyUsable(e.CheatPenalty) {
			continue
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, refuse(ErrNoModel, "no approved model",
			"no approved model in the catalog covers "+category)
	}
	sortModels(in, out, category)
	return out, nil
}

func sortModels(in Input, models []CatalogEntry, category string) {
	sort.SliceStable(models, func(i, j int) bool {
		si, _ := scoreOf(models[i], in, category)
		sj, _ := scoreOf(models[j], in, category)
		if si != sj {
			return si > sj
		}
		return models[i].ID < models[j].ID
	})
}

type placement struct {
	model   CatalogEntry
	machine Machine
	score   float64
}

func pickWorker(in Input, models []CatalogEntry, machines []Machine, category string) (*placement, error) {
	left := make(map[string]int64, len(machines))
	for _, m := range machines {
		left[m.Label] = m.FreeVRAM
	}
	for _, e := range models {
		m := pickMachine(machines, left, e.MinVRAM, in.Job.LiveWait)
		if m == nil {
			continue
		}
		score, _ := scoreOf(e, in, category)
		return &placement{model: e, machine: *m, score: score}, nil
	}
	if in.Job.Agent != "" {
		return nil, refuse(ErrAgentModel, "no machine has room",
			"the agent's model "+models[0].ID+" does not fit any machine the agent is allowed; nothing is swapped in")
	}
	return nil, refuse(ErrNoMachines, "no machine has room",
		"no available machine has enough free memory for any approved model of "+category)
}

// pickChecker chooses the model that checks the worker. It prefers, in order:
// a different family and a different model, then any other model, then the
// worker's own model when that is all the catalog holds. The first choice that
// fits somewhere wins; the check always runs.
func pickChecker(in Input, models []CatalogEntry, machines []Machine, left map[string]int64, category string, worker *placement) (*placement, bool) {
	for _, pass := range []int{0, 1, 2} {
		for _, e := range models {
			if !checkerPass(pass, e, worker) {
				continue
			}
			m := checkerMachine(in, machines, left, e, worker)
			if m == nil {
				continue
			}
			score, _ := scoreOf(e, in, category)
			return &placement{model: e, machine: *m, score: score}, true
		}
	}
	return nil, false
}

func checkerPass(pass int, e CatalogEntry, worker *placement) bool {
	switch pass {
	case 0:
		return e.Family != worker.model.Family && e.ID != worker.model.ID
	case 1:
		return e.ID != worker.model.ID
	default:
		return e.ID == worker.model.ID
	}
}

// checkerMachine keeps the checker on the worker's machine when there is room
// for it there, and otherwise takes the machine the job's priority prefers.
func checkerMachine(in Input, machines []Machine, left map[string]int64, e CatalogEntry, worker *placement) *Machine {
	if left[worker.machine.Label] >= e.MinVRAM {
		for _, m := range machines {
			if m.Label != worker.machine.Label {
				continue
			}
			chosen := m
			return &chosen
		}
	}
	return pickMachine(machines, left, e.MinVRAM, in.Job.LiveWait)
}

// pickMachine chooses the machine for one model. A live job takes the fastest
// machine that fits; anything else takes the slowest that fits, so the fast
// machines stay free. Ties break on label.
func pickMachine(machines []Machine, left map[string]int64, need int64, live bool) *Machine {
	var fits []Machine
	for _, m := range machines {
		if left[m.Label] >= need {
			fits = append(fits, m)
		}
	}
	if len(fits) == 0 {
		return nil
	}
	sort.SliceStable(fits, func(i, j int) bool {
		if live {
			if fits[i].Speed != fits[j].Speed {
				return fits[i].Speed > fits[j].Speed
			}
			return fits[i].Label < fits[j].Label
		}
		if fits[i].Speed != fits[j].Speed {
			return fits[i].Speed < fits[j].Speed
		}
		return fits[i].Label < fits[j].Label
	})
	return &fits[0]
}

// scoreOf is the worker score: the category score, or the subtype score once
// the subtype has enough observations, times the cheat penalty, plus a style
// bonus when the category is a style category.
func scoreOf(e CatalogEntry, in Input, category string) (float64, bool) {
	if !penaltyUsable(e.CheatPenalty) {
		return 0, false
	}
	base := e.Score[category]
	subtypeUsed := false
	if in.Job.Subtype != "" && e.SubtypeCount[category] >= in.SubtypeMin {
		if s, ok := e.SubtypeScore[category]; ok {
			base = s
			subtypeUsed = true
		}
	}
	score := base * e.CheatPenalty
	if in.StyleCategories[category] {
		score += StyleWeight * e.StyleScore[category]
	}
	return score, subtypeUsed
}

func penaltyUsable(p float64) bool { return p > 0 && p <= 1 }

func covers(e CatalogEntry, category string) bool {
	for _, c := range e.Categories {
		if c == category {
			return true
		}
	}
	return false
}

func explain(in Input, category string, worker *placement, checker *placement, sameFamily bool) []string {
	var out []string
	out = append(out, fmt.Sprintf("worker: %s on %s, score %.2f for %s.",
		worker.model.ID, worker.machine.Label, worker.score, category))

	if in.Job.Subtype != "" {
		count := worker.model.SubtypeCount[category]
		if _, used := scoreOf(worker.model, in, category); used {
			out = append(out, fmt.Sprintf("subtype %s is used for %s: %d observations, minimum %d.",
				in.Job.Subtype, category, count, in.SubtypeMin))
		} else {
			out = append(out, fmt.Sprintf("subtype %s is not used for %s yet: %d observations, minimum %d.",
				in.Job.Subtype, category, count, in.SubtypeMin))
		}
	}

	out = append(out, fmt.Sprintf("checker: %s on %s, family %s.",
		checker.model.ID, checker.machine.Label, checker.model.Family))
	if sameFamily {
		out = append(out, "no model of another family fits, so the check runs with the "+SameFamilyFlag+" flag.")
	} else {
		out = append(out, "the checker is a different family from the worker.")
	}

	if in.Job.LiveWait {
		out = append(out, fmt.Sprintf("live job: %s is the fastest machine that fits.", worker.machine.Label))
	} else {
		out = append(out, fmt.Sprintf("background job: %s is the slowest machine that fits, faster machines are left free.", worker.machine.Label))
	}

	if in.Job.Agent != "" {
		out = append(out, fmt.Sprintf("agent %s keeps the model in its profile, %s; the planner only chose the machine.",
			in.Job.Agent, worker.model.ID))
	}
	if in.Job.Private {
		out = append(out, "private job: planned on local machines only, nothing is sent off the household.")
	}
	return out
}
