package planner

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func newModel(id, family string, minVRAM int64, cats ...string) CatalogEntry {
	return CatalogEntry{
		ID:           id,
		Family:       family,
		MinVRAM:      minVRAM,
		Categories:   cats,
		Status:       StatusApproved,
		CheatPenalty: 1,
		Score:        map[string]float64{},
		SubtypeScore: map[string]float64{},
		SubtypeCount: map[string]int{},
		StyleScore:   map[string]float64{},
	}
}

func machine(label string, freeVRAM int64, speed float64) Machine {
	return Machine{Label: label, FreeVRAM: freeVRAM, Available: true, Speed: speed}
}

func baseInput(job Job, catalog []CatalogEntry, machines []Machine) Input {
	return Input{
		Job:             job,
		Catalog:         catalog,
		Machines:        machines,
		AgentProfiles:   map[string]string{},
		AllowedMachines: map[string][]string{},
		StyleCategories: map[string]bool{},
		SubtypeMin:      2,
	}
}

func chatJob() Job {
	return Job{Categories: []string{"chat", "code"}}
}

func wantRefusal(t *testing.T, err error, kind error, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("wanted a refusal, got none")
	}
	if !errors.Is(err, kind) {
		t.Fatalf("wanted a %v refusal, got %v", kind, err)
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		t.Fatalf("refusal %q does not name %q", err.Error(), contains)
	}
}

func TestG3Planner_PicksBestScoreForFirstCategory(t *testing.T) {
	catalog := []CatalogEntry{
		withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.4),
		withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.9),
		withScore(newModel("model-c", "gamma", 4, "chat"), "chat", 0.5),
	}
	in := baseInput(chatJob(), catalog, []Machine{machine("node-a", 16, 1), machine("node-b", 16, 2)})
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-b" {
		t.Fatalf("worker = %q, want model-b", plan.Worker.Model)
	}
	if plan.Checker.Model != "model-c" {
		t.Fatalf("checker = %q, want model-c", plan.Checker.Model)
	}
	if plan.SameFamilyCheck {
		t.Fatalf("same-family flag set on a plan with two families")
	}
}

func TestG3Planner_OnlyApprovedModels(t *testing.T) {
	best := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	best.Status = StatusRetired
	quarantined := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.8)
	quarantined.Status = StatusQuarantined
	usable := withScore(newModel("model-c", "gamma", 4, "chat"), "chat", 0.1)

	in := baseInput(chatJob(), []CatalogEntry{best, quarantined, usable},
		[]Machine{machine("node-a", 16, 1)})
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-c" {
		t.Fatalf("worker = %q, want the approved model-c", plan.Worker.Model)
	}
	if plan.Checker.Model != "model-c" {
		t.Fatalf("checker = %q, want model-c", plan.Checker.Model)
	}
	if !plan.SameFamilyCheck {
		t.Fatalf("checker is model-c, so the same-family flag must be set")
	}
}

func TestG3Planner_RefusesWhenNoModelIsApproved(t *testing.T) {
	best := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	best.Status = StatusQuarantined
	in := baseInput(chatJob(), []CatalogEntry{best}, []Machine{machine("node-a", 16, 1)})
	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrNoModel, "chat")
}

func TestG3Planner_RefusesWhenJobNamesNoCategory(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	in := baseInput(Job{Categories: nil}, catalog, []Machine{machine("node-a", 16, 1)})
	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrNoCategories, "category")
}

func TestG3Planner_RefusesWhenNoMachineIsAvailable(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	m := machine("node-a", 16, 1)
	m.Available = false
	in := baseInput(chatJob(), catalog, []Machine{m})
	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrNoMachines, "available")
}

func TestG3Planner_RefusesWhenNoMachineHasRoom(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 12, "chat"), "chat", 0.9)}
	in := baseInput(chatJob(), catalog, []Machine{machine("node-a", 8, 1), machine("node-b", 4, 2)})
	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrNoMachines, "room")
}

func TestG3Planner_RefusesWhenNoRoomForTheCheck(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 8, "chat"), "chat", 0.9)}
	in := baseInput(chatJob(), catalog, []Machine{machine("node-a", 8, 1)})
	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrNoMachines, "check")
}

func TestG3Planner_LiveWaitTakesTheFastestMachine(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	machines := []Machine{machine("node-a", 16, 1), machine("node-b", 16, 3)}

	job := chatJob()
	job.LiveWait = true
	in := baseInput(job, catalog, machines)
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Machine != "node-b" {
		t.Fatalf("live worker machine = %q, want node-b", plan.Worker.Machine)
	}
	if !joined(plan.Explanation, "fastest machine") {
		t.Fatalf("explanation does not say the fastest machine was taken: %v", plan.Explanation)
	}
}

func TestG3Planner_BackgroundTakesTheSlowestMachine(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	machines := []Machine{machine("node-a", 16, 1), machine("node-b", 16, 3)}

	in := baseInput(chatJob(), catalog, machines)
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Machine != "node-a" {
		t.Fatalf("background worker machine = %q, want node-a", plan.Worker.Machine)
	}
	if !joined(plan.Explanation, "left free") {
		t.Fatalf("explanation does not say faster machines were left free: %v", plan.Explanation)
	}
}

func TestG3Planner_TiesBreakOnModelIDThenLabel(t *testing.T) {
	a := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.5)
	b := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.5)
	c := withScore(newModel("model-c", "gamma", 4, "chat"), "chat", 0.2)
	in := baseInput(chatJob(), []CatalogEntry{a, b, c},
		[]Machine{machine("node-b", 16, 1), machine("node-a", 16, 1)})
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-a" {
		t.Fatalf("worker = %q, want the lowest model id on a tie", plan.Worker.Model)
	}
	if plan.Worker.Machine != "node-a" {
		t.Fatalf("worker machine = %q, want the lowest label on a tie", plan.Worker.Machine)
	}
}

func TestG3Planner_IsDeterministic(t *testing.T) {
	catalog := []CatalogEntry{
		withScore(newModel("model-c", "gamma", 4, "chat"), "chat", 0.5),
		withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.5),
		withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.9),
	}
	in := baseInput(chatJob(), catalog, []Machine{machine("node-b", 16, 2), machine("node-a", 16, 1)})
	first, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	for i := 0; i < 5; i++ {
		again, err := Ensemble(in)
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("plan changed between runs:\n%+v\n%+v", first, again)
		}
	}
}

func TestG3Planner_AgentKeepsItsProfileModel(t *testing.T) {
	catalog := []CatalogEntry{
		withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9),
		withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.2),
	}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1), machine("node-b", 16, 2)})
	in.AgentProfiles["agent-1"] = "model-b"
	in.AllowedMachines["agent-1"] = []string{"node-b"}

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-b" {
		t.Fatalf("worker = %q, want the profile model model-b", plan.Worker.Model)
	}
	if plan.Worker.Machine != "node-b" {
		t.Fatalf("worker machine = %q, want node-b", plan.Worker.Machine)
	}
	if plan.Checker.Model != "model-a" {
		t.Fatalf("checker = %q, want model-a from another family", plan.Checker.Model)
	}
	if !joined(plan.Explanation, "profile") {
		t.Fatalf("explanation does not mention the profile model: %v", plan.Explanation)
	}
}

func TestG3Planner_AgentModelIsNeverSwapped(t *testing.T) {
	catalog := []CatalogEntry{
		withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9),
		withScore(newModel("model-b", "beta", 12, "chat"), "chat", 0.2),
	}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 8, 1)})
	in.AgentProfiles["agent-1"] = "model-b"
	in.AllowedMachines["agent-1"] = []string{"node-a"}

	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentModel, "model-b")
	if errors.Is(err, ErrNoModel) {
		t.Fatalf("refusal should name the agent's model, not a missing model: %v", err)
	}
}

func TestG3Planner_AgentModelNotApprovedRefuses(t *testing.T) {
	m := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.9)
	m.Status = StatusRetired
	catalog := []CatalogEntry{m, withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.2)}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})
	in.AgentProfiles["agent-1"] = "model-b"
	in.AllowedMachines["agent-1"] = []string{"node-a"}

	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentModel, "model-b")
}

func TestG3Planner_AgentModelMustCoverTheCategory(t *testing.T) {
	catalog := []CatalogEntry{
		newModel("model-a", "alpha", 4, "chat"),
		newModel("model-b", "beta", 4, "code"),
	}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})
	in.AgentProfiles["agent-1"] = "model-b"
	in.AllowedMachines["agent-1"] = []string{"node-a"}

	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentModel, "chat")
}

func TestG3Planner_UnknownAgentRefuses(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})
	in.AllowedMachines["agent-1"] = []string{"node-a"}

	plan, err := Ensemble(in)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentProfile, "agent-1")
}

func TestG3Planner_AgentWithNoAllowedMachinesRefuses(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	job := chatJob()
	job.Agent = "agent-1"

	empty := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})
	empty.AgentProfiles["agent-1"] = "model-a"
	empty.AllowedMachines["agent-1"] = nil
	plan, err := Ensemble(empty)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentMachines, "agent-1")

	missing := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})
	missing.AgentProfiles["agent-1"] = "model-a"
	plan, err = Ensemble(missing)
	if !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("refused plan is not empty: %+v", plan)
	}
	wantRefusal(t, err, ErrAgentMachines, "agent-1")
}

func TestG3Planner_AgentIsLimitedToItsAllowedMachines(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	job := chatJob()
	job.Agent = "agent-1"
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1), machine("node-b", 16, 3)})
	in.AgentProfiles["agent-1"] = "model-a"
	in.AllowedMachines["agent-1"] = []string{"node-b"}

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Machine != "node-b" {
		t.Fatalf("worker machine = %q, want the allowed node-b", plan.Worker.Machine)
	}
}

func TestG3Planner_CheatPenaltyChangesThePick(t *testing.T) {
	high := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	high.CheatPenalty = 0.2
	low := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.5)

	in := baseInput(chatJob(), []CatalogEntry{high, low}, []Machine{machine("node-a", 16, 1)})
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-b" {
		t.Fatalf("worker = %q, want the penalised model to lose", plan.Worker.Model)
	}
}

func TestG3Planner_BadCheatPenaltyMakesAModelIneligible(t *testing.T) {
	for _, penalty := range []float64{0, -0.5, 1.5} {
		m := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
		m.CheatPenalty = penalty
		in := baseInput(chatJob(), []CatalogEntry{m}, []Machine{machine("node-a", 16, 1)})
		plan, err := Ensemble(in)
		if !reflect.DeepEqual(plan, Plan{}) {
			t.Fatalf("penalty %v planned a model: %+v", penalty, plan)
		}
		wantRefusal(t, err, ErrNoModel, "chat")
	}
}

func TestG3Planner_StyleWeightChangesThePick(t *testing.T) {
	plain := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.5)
	plain.StyleScore["chat"] = 1.0
	rival := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.7)
	catalog := []CatalogEntry{plain, rival}
	machines := []Machine{machine("node-a", 16, 1)}

	in := baseInput(chatJob(), catalog, machines)
	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-b" {
		t.Fatalf("worker = %q, want model-b when chat is not a style category", plan.Worker.Model)
	}

	in.StyleCategories["chat"] = true
	plan, err = Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-a" {
		t.Fatalf("worker = %q, want the style bonus to change the pick", plan.Worker.Model)
	}
}

func TestG3Planner_SubtypeScoreUsedOnlyAtTheThreshold(t *testing.T) {
	specialist := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.1)
	specialist.SubtypeScore["chat"] = 0.9
	specialist.SubtypeCount["chat"] = 1
	general := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.5)
	catalog := []CatalogEntry{specialist, general}
	machines := []Machine{machine("node-a", 16, 1)}

	job := chatJob()
	job.Subtype = "short"
	in := baseInput(job, catalog, machines)
	in.SubtypeMin = 2

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-b" {
		t.Fatalf("worker = %q, want the subtype score ignored below the minimum", plan.Worker.Model)
	}
	if !joined(plan.Explanation, "not used") {
		t.Fatalf("explanation does not say the subtype was ignored: %v", plan.Explanation)
	}

	specialist.SubtypeCount["chat"] = 2
	plan, err = Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-a" {
		t.Fatalf("worker = %q, want the subtype score used at the minimum", plan.Worker.Model)
	}
	if !joined(plan.Explanation, "subtype short is used") {
		t.Fatalf("explanation does not say the subtype was used: %v", plan.Explanation)
	}
}

func TestG3Planner_SameFamilyFlagWhenNoOtherFamilyFits(t *testing.T) {
	a := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	b := withScore(newModel("model-b", "alpha", 4, "chat"), "chat", 0.5)
	in := baseInput(chatJob(), []CatalogEntry{a, b}, []Machine{machine("node-a", 16, 1)})

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.SameFamilyCheck {
		t.Fatalf("same-family flag not set when both models are family alpha")
	}
	if plan.Checker.Model != "model-b" {
		t.Fatalf("checker = %q, want model-b", plan.Checker.Model)
	}
	if !joined(plan.Explanation, SameFamilyFlag) {
		t.Fatalf("explanation does not show the %s flag: %v", SameFamilyFlag, plan.Explanation)
	}
}

func TestG3Planner_DifferentFamilyPreferredEvenWhenItScoresLower(t *testing.T) {
	worker := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	sameFamily := withScore(newModel("model-b", "alpha", 4, "chat"), "chat", 0.8)
	otherFamily := withScore(newModel("model-c", "beta", 4, "chat"), "chat", 0.1)
	in := baseInput(chatJob(), []CatalogEntry{worker, sameFamily, otherFamily},
		[]Machine{machine("node-a", 16, 1)})

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Checker.Model != "model-c" {
		t.Fatalf("checker = %q, want the different family model-c", plan.Checker.Model)
	}
	if plan.SameFamilyCheck {
		t.Fatalf("same-family flag set although a different family fits")
	}
}

func TestG3Planner_CheckerSharesAMachineOnlyWhenThereIsRoom(t *testing.T) {
	worker := withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)
	checker := withScore(newModel("model-b", "beta", 4, "chat"), "chat", 0.5)
	in := baseInput(chatJob(), []CatalogEntry{worker, checker},
		[]Machine{machine("node-a", 16, 1), machine("node-b", 16, 2)})

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Machine != "node-a" {
		t.Fatalf("worker machine = %q, want the slowest machine node-a", plan.Worker.Machine)
	}
	if plan.Checker.Machine != plan.Worker.Machine {
		t.Fatalf("checker machine = %q, want the worker's machine node-a while there is room", plan.Checker.Machine)
	}

	tightWorker := withScore(newModel("model-a", "alpha", 8, "chat"), "chat", 0.9)
	tightChecker := withScore(newModel("model-b", "beta", 8, "chat"), "chat", 0.5)
	tight := baseInput(chatJob(), []CatalogEntry{tightWorker, tightChecker},
		[]Machine{machine("node-a", 8, 1), machine("node-b", 8, 2)})
	plan, err = Ensemble(tight)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Machine != "node-a" {
		t.Fatalf("worker machine = %q, want node-a", plan.Worker.Machine)
	}
	if plan.Checker.Machine != "node-b" {
		t.Fatalf("checker machine = %q, want node-b because node-a has no room left", plan.Checker.Machine)
	}
}

func TestG3Planner_PrivateJobStaysLocal(t *testing.T) {
	catalog := []CatalogEntry{withScore(newModel("model-a", "alpha", 4, "chat"), "chat", 0.9)}
	job := chatJob()
	job.Private = true
	in := baseInput(job, catalog, []Machine{machine("node-a", 16, 1)})

	plan, err := Ensemble(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Worker.Model != "model-a" {
		t.Fatalf("worker = %q, want model-a", plan.Worker.Model)
	}
	if !joined(plan.Explanation, "local machines only") {
		t.Fatalf("explanation does not say the job stays local: %v", plan.Explanation)
	}
}

func withScore(e CatalogEntry, category string, score float64) CatalogEntry {
	e.Score[category] = score
	return e
}

func joined(lines []string, want string) bool {
	for _, l := range lines {
		if strings.Contains(l, want) {
			return true
		}
	}
	return false
}
