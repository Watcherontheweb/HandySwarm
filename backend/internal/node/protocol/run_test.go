package protocol

import (
	"errors"
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/policy"
)

func runModel(id, family string) planner.CatalogEntry {
	return planner.CatalogEntry{ID: id, Family: family, MinVRAM: 4, Categories: []string{"chat"},
		Status: planner.StatusApproved, CheatPenalty: 1, Score: map[string]float64{"chat": 0.5}}
}

func runCatalog() []planner.CatalogEntry {
	return []planner.CatalogEntry{
		runModel("model-a", "alpha"), runModel("model-b", "beta"),
		runModel("model-c", "gamma"), runModel("model-d", "delta"),
	}
}

func runInput(t *testing.T, protocolID string) RunInput {
	t.Helper()
	p, ok := Preset(protocolID)
	if !ok {
		t.Fatalf("no preset %s", protocolID)
	}
	return RunInput{
		Protocol: p,
		Planner: planner.Input{
			Job:             planner.Job{Categories: []string{"chat"}},
			Catalog:         runCatalog(),
			Machines:        []planner.Machine{{Label: "machine-a", FreeVRAM: 64, Available: true, Speed: 1}},
			AgentProfiles:   map[string]string{},
			AllowedMachines: map[string][]string{},
			StyleCategories: map[string]bool{},
			SubtypeMin:      2,
		},
		Policy: policy.Settings{
			Cloud:        policy.CloudAllNotPrivate,
			Providers:    []string{"provider-a"},
			MachineRules: map[string]policy.MachineRule{"machine-a": {Allowed: true}},
		},
		Agent: "agent-a",
		Hour:  10,
		Live:  []placement.Candidate{{Label: "machine-a", Live: inventory.StateIdle, FreeSlots: 8, Models: []string{"model-a", "model-b", "model-c", "model-d"}}},
	}
}

func TestG8Run_EachPresetPlans(t *testing.T) {
	for _, p := range Presets() {
		rp, err := PlanRun(runInput(t, p.ID), nil)
		if err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		want := 0
		for _, r := range p.Roles {
			want += r.Count
		}
		if len(rp.Calls) != want {
			t.Fatalf("%s: %d calls, want %d", p.ID, len(rp.Calls), want)
		}
		for _, c := range rp.Calls {
			if c.Model == "" || c.Machine != "machine-a" {
				t.Fatalf("%s: unplaced call %+v", p.ID, c)
			}
		}
	}
}

func TestG8Run_SlotsByKind(t *testing.T) {
	for kind, want := range map[string]string{
		"worker": SlotWorker, "drafter": SlotWorker, "member": SlotWorker,
		"checker": SlotChecker, "verifier": SlotChecker,
		"judge": SlotReview, "chair": SlotReview, "aggregator": SlotReview,
	} {
		if got := slotFor(kind); got != want {
			t.Fatalf("%s -> %s, want %s", kind, got, want)
		}
	}
}

func TestG8Run_DifferentFamilyChecker(t *testing.T) {
	rp, err := PlanRun(runInput(t, PresetAdversarialReview), nil)
	if err != nil {
		t.Fatal(err)
	}
	w, c := rp.Calls[0], rp.Calls[1]
	if c.Slot != SlotChecker || w.Family == c.Family || c.SameFamily {
		t.Fatalf("checker %+v worker %+v", c, w)
	}
	in := runInput(t, PresetAdversarialReview)
	in.Planner.Catalog = []planner.CatalogEntry{runModel("model-a", "alpha"), runModel("model-b", "alpha")}
	rp, err = PlanRun(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rp.Calls[1].SameFamily {
		t.Fatal("same-family check not flagged")
	}
}

func TestG8Run_MembersGetDistinctFamilies(t *testing.T) {
	rp, err := PlanRun(runInput(t, PresetCouncilVote), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range rp.Calls {
		if seen[c.Family] {
			t.Fatalf("family %s used twice: %+v", c.Family, rp.Calls)
		}
		seen[c.Family] = true
	}
	// With one family only, members still plan (where possible, not must).
	in := runInput(t, PresetCouncilVote)
	in.Planner.Catalog = []planner.CatalogEntry{runModel("model-a", "alpha"), runModel("model-b", "alpha")}
	if _, err := PlanRun(in, nil); err != nil {
		t.Fatal(err)
	}
}

func TestG8Run_PrivateJobNeverCloud(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Planner.Job.Private = true
	tr, _ := policy.NewTracker([]policy.Cap{{Name: "cloud", Limit: 100}})
	rp, err := PlanRun(in, tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := rp.CloudCall("provider-a", "cloud", 1); !errors.Is(err, policy.ErrCloudPrivate) {
		t.Fatalf("got %v", err)
	}
	if c, _ := tr.Cap("cloud"); c.Used != 0 {
		t.Fatalf("private job spent %d", c.Used)
	}
}

func TestG8Run_CloudPolicyAndNoTracker(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Policy.Cloud = policy.CloudOff
	rp, _ := PlanRun(in, nil)
	if err := rp.CloudCall("provider-a", "cloud", 1); !errors.Is(err, policy.ErrCloudOff) {
		t.Fatalf("got %v", err)
	}
	rp, _ = PlanRun(runInput(t, PresetSingle), nil)
	if err := rp.CloudCall("provider-a", "cloud", 1); !errors.Is(err, ErrCapClosed) {
		t.Fatalf("no tracker: got %v", err)
	}
}

func TestG8Run_ClosedCapStopsCloudCalls(t *testing.T) {
	tr, _ := policy.NewTracker([]policy.Cap{{Name: "cloud", Limit: 10}})
	rp, err := PlanRun(runInput(t, PresetSingle), tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := rp.CloudCall("provider-a", "cloud", 6); err != nil {
		t.Fatal(err)
	}
	if err := rp.CloudCall("provider-a", "cloud", 6); !errors.Is(err, ErrCapClosed) {
		t.Fatalf("got %v", err)
	}
	if err := rp.CloudCall("provider-a", "cloud", 1); !errors.Is(err, ErrCapClosed) {
		t.Fatalf("after close: got %v", err)
	}
}

func TestG8Run_MachineRefusal(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Policy.MachineRules = map[string]policy.MachineRule{}
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrMachineRefused) {
		t.Fatalf("got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Policy.MachineRules["machine-a"] = policy.MachineRule{Allowed: true, OffHours: []int{10}}
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrMachineRefused) {
		t.Fatalf("off hours: got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Policy.MachineRules["machine-a"] = policy.MachineRule{Allowed: true, NoGaming: true}
	in.Live[0].Live = inventory.StateGaming
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrMachineRefused) {
		t.Fatalf("gaming: got %v", err)
	}
}

func TestG8Run_BackgroundIdleOnly(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Background = true
	if _, err := PlanRun(in, nil); err != nil {
		t.Fatalf("idle machine: %v", err)
	}
	in.Live[0].Live = inventory.StatePersonActive
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrNotIdle) {
		t.Fatalf("busy: got %v", err)
	}
	in.Live = nil
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrNotIdle) {
		t.Fatalf("no live view: got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Background = true
	rp, _ := PlanRun(in, nil)
	busy := []placement.Candidate{{Label: "machine-a", Live: inventory.StatePersonActive, FreeSlots: 1}}
	if err := rp.CheckCall(rp.Calls[0], busy); !errors.Is(err, ErrNotIdle) {
		t.Fatalf("recheck: got %v", err)
	}
	if err := rp.CheckCall(rp.Calls[0], in.Live); err != nil {
		t.Fatalf("recheck idle: %v", err)
	}
}

func TestG8Run_AgentModelNotSwapped(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Planner.Job.Agent = "agent-a"
	in.Planner.AgentProfiles = map[string]string{"agent-a": "model-c"}
	in.Planner.AllowedMachines = map[string][]string{"agent-a": {"machine-a"}}
	rp, err := PlanRun(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Calls[0].Model != "model-c" {
		t.Fatalf("agent model swapped to %s", rp.Calls[0].Model)
	}
	in.Protocol.Roles[0].PinnedModel = "model-a"
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrAgentSwap) {
		t.Fatalf("got %v", err)
	}
	in.Protocol.Roles[0].PinnedModel = "model-c"
	if _, err := PlanRun(in, nil); err != nil {
		t.Fatalf("pin equal to agent model: %v", err)
	}
}

func TestG8Run_PinnedModels(t *testing.T) {
	in := runInput(t, PresetAdversarialReview)
	in.Protocol.Roles[1].PinnedModel = "model-d"
	rp, err := PlanRun(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Calls[1].Model != "model-d" {
		t.Fatalf("pinned checker got %s", rp.Calls[1].Model)
	}
	in.Protocol.Roles[1].PinnedModel = "model-x"
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrPinnedModel) {
		t.Fatalf("unknown pin: got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Planner.Catalog[2].Status = "proposed"
	in.Protocol.Roles[0].PinnedModel = "model-c"
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrPinnedModel) {
		t.Fatalf("unapproved pin: got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Planner.Machines[0].FreeVRAM = 4
	in.Protocol.Roles[0].PinnedModel = "model-c"
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrPinnedModel) {
		t.Fatalf("unplaceable pin: got %v", err)
	}
}

func TestG8Run_Deterministic(t *testing.T) {
	a, err := PlanRun(runInput(t, PresetMixtureOfAgents), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		b, _ := PlanRun(runInput(t, PresetMixtureOfAgents), nil)
		if !reflect.DeepEqual(a.Calls, b.Calls) {
			t.Fatalf("plans differ:\n%+v\n%+v", a.Calls, b.Calls)
		}
	}
}

func TestG8Run_OutputsMarkedForGuard(t *testing.T) {
	for _, p := range Presets() {
		rp, err := PlanRun(runInput(t, p.ID), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rp.Calls {
			if !c.GuardScreen {
				t.Fatalf("%s: call %+v skips the guard", p.ID, c)
			}
		}
	}
}

func TestG8Run_Refusals(t *testing.T) {
	in := runInput(t, PresetSingle)
	in.Protocol.Roles = nil
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrRunEmpty) {
		t.Fatalf("got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Agent = ""
	if _, err := PlanRun(in, nil); !errors.Is(err, ErrRunAgent) {
		t.Fatalf("got %v", err)
	}
	in = runInput(t, PresetSingle)
	in.Planner.Catalog = nil
	if _, err := PlanRun(in, nil); !errors.Is(err, planner.ErrNoModel) {
		t.Fatalf("got %v", err)
	}
}
