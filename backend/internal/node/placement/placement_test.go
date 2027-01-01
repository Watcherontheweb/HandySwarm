package placement

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/planner"
	"skeinworks/shim/internal/node/policy"
)

const agent = "agent-a"

func pol(labels ...string) policy.Settings {
	s := policy.Settings{MachineRules: map[string]policy.MachineRule{}}
	for _, l := range labels {
		s.MachineRules[l] = policy.MachineRule{Allowed: true}
	}
	return s
}

func plan(worker, checker string) planner.Plan {
	return planner.Plan{Worker: planner.Role{Model: worker}, Checker: planner.Role{Model: checker}}
}

func cand(label string, live inventory.State, slots int, models ...string) Candidate {
	return Candidate{Label: label, Live: live, FreeSlots: slots, Models: models}
}

func wantNoPlacement(t *testing.T, err error, role, reasonPart string) {
	t.Helper()
	if !errors.Is(err, ErrNoPlacement) {
		t.Fatalf("want ErrNoPlacement, got %v", err)
	}
	var np *NoPlacementError
	if !errors.As(err, &np) || np.Role != role {
		t.Fatalf("want role %q named, got %v", role, err)
	}
	if !strings.Contains(np.Reason, reasonPart) || !strings.Contains(err.Error(), role) {
		t.Fatalf("reason %q lacks %q", np.Reason, reasonPart)
	}
}

func TestG8Placement_PlacesWorkerAndChecker(t *testing.T) {
	ms := []Candidate{cand("machine-a", inventory.StateIdle, 1, "model-w"), cand("machine-b", inventory.StateIdle, 1, "model-c")}
	got, err := Place(plan("model-w", "model-c"), ms, pol("machine-a", "machine-b"), agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Assignment{{RoleWorker, "model-w", "machine-a"}, {RoleChecker, "model-c", "machine-b"}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v", got)
	}
}

func TestG8Placement_WorkerOnlyPlanSkipsChecker(t *testing.T) {
	got, err := Place(plan("model-w", ""), []Candidate{cand("machine-a", inventory.StateIdle, 1, "model-w")}, pol("machine-a"), agent, 10)
	if err != nil || len(got) != 1 || got[0].Role != RoleWorker {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestG8Placement_EmptyPlanRefused(t *testing.T) {
	if _, err := Place(plan("", ""), []Candidate{cand("machine-a", inventory.StateIdle, 1, "m")}, pol("machine-a"), agent, 10); !errors.Is(err, ErrNoRoles) {
		t.Fatalf("got %v", err)
	}
}

func TestG8Placement_IdleOnly(t *testing.T) {
	for _, st := range []inventory.State{inventory.StatePersonActive, inventory.StateGaming, inventory.StateOnBattery, inventory.StateThermalLimit, inventory.StateUnknown, ""} {
		_, err := Place(plan("m", ""), []Candidate{cand("machine-a", st, 2, "m")}, pol("machine-a"), agent, 10)
		wantNoPlacement(t, err, RoleWorker, "idle")
	}
	got, err := Place(plan("m", ""), []Candidate{cand("machine-a", inventory.StateGaming, 9, "m"), cand("machine-b", inventory.StateIdle, 1, "m")}, pol("machine-a", "machine-b"), agent, 10)
	if err != nil || got[0].Machine != "machine-b" {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestG8Placement_UnenrolledNeverUsed(t *testing.T) {
	_, err := Place(plan("m", ""), []Candidate{cand("", inventory.StateIdle, 3, "m")}, pol(""), agent, 10)
	wantNoPlacement(t, err, RoleWorker, "idle")
}

func TestG8Placement_PolicyRefusals(t *testing.T) {
	ms := []Candidate{cand("machine-a", inventory.StateIdle, 1, "m")}
	_, err := Place(plan("m", ""), ms, pol(), agent, 10)
	wantNoPlacement(t, err, RoleWorker, "policy")

	off := pol("machine-a")
	off.MachineRules["machine-a"] = policy.MachineRule{Allowed: true, OffHours: []int{10}}
	_, err = Place(plan("m", ""), ms, off, agent, 10)
	wantNoPlacement(t, err, RoleWorker, "policy")

	restricted := pol("machine-a")
	restricted.AgentMachines = map[string][]string{agent: {"machine-z"}}
	_, err = Place(plan("m", ""), ms, restricted, agent, 10)
	wantNoPlacement(t, err, RoleWorker, "policy")

	_, err = Place(plan("m", ""), ms, pol("machine-a"), "", 10)
	wantNoPlacement(t, err, RoleWorker, "policy")
}

func TestG8Placement_SlotExhaustion(t *testing.T) {
	_, err := Place(plan("m", ""), []Candidate{cand("machine-a", inventory.StateIdle, 0, "m")}, pol("machine-a"), agent, 10)
	wantNoPlacement(t, err, RoleWorker, "slot")

	// One slot serves the worker; the checker then has nowhere to go.
	_, err = Place(plan("m", "m"), []Candidate{cand("machine-a", inventory.StateIdle, 1, "m")}, pol("machine-a"), agent, 10)
	wantNoPlacement(t, err, RoleChecker, "slot")

	got, err := Place(plan("m", "m"), []Candidate{cand("machine-a", inventory.StateIdle, 2, "m")}, pol("machine-a"), agent, 10)
	if err != nil || got[0].Machine != "machine-a" || got[1].Machine != "machine-a" {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestG8Placement_ModelMismatch(t *testing.T) {
	_, err := Place(plan("model-x", ""), []Candidate{cand("machine-a", inventory.StateIdle, 1, "model-y")}, pol("machine-a"), agent, 10)
	wantNoPlacement(t, err, RoleWorker, "hosts the model")
}

func TestG8Placement_MostFreeSlotsThenLabel(t *testing.T) {
	ms := []Candidate{cand("machine-c", inventory.StateIdle, 2, "m"), cand("machine-b", inventory.StateIdle, 3, "m"), cand("machine-a", inventory.StateIdle, 2, "m")}
	p := pol("machine-a", "machine-b", "machine-c")
	got, err := Place(plan("m", "m"), ms, p, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	// Worker takes machine-b (3 slots); it drops to 2 and ties with a and c, so
	// the checker breaks the tie by label.
	if got[0].Machine != "machine-b" || got[1].Machine != "machine-a" {
		t.Fatalf("got %+v", got)
	}
	// Order of the candidate list does not matter.
	rev := []Candidate{ms[2], ms[1], ms[0]}
	got2, _ := Place(plan("m", "m"), rev, p, agent, 10)
	if got2[0] != got[0] || got2[1] != got[1] {
		t.Fatalf("order changed result: %+v vs %+v", got2, got)
	}
}

func TestG8Placement_NoMachinesNoCloudFallback(t *testing.T) {
	got, err := Place(plan("m", ""), nil, pol(), agent, 10)
	wantNoPlacement(t, err, RoleWorker, "no enrolled machines")
	if got != nil {
		t.Fatalf("want no assignments, got %+v", got)
	}
}

func TestG8Placement_DoesNotMutateCandidates(t *testing.T) {
	ms := []Candidate{cand("machine-a", inventory.StateIdle, 2, "m")}
	if _, err := Place(plan("m", "m"), ms, pol("machine-a"), agent, 10); err != nil {
		t.Fatal(err)
	}
	if ms[0].FreeSlots != 2 {
		t.Fatalf("candidate slots changed to %d", ms[0].FreeSlots)
	}
}

func TestPlacePinned_EnforcesPolicyAndNeverFallsBackToOtherModel(t *testing.T) {
	machines := []Candidate{
		{Label: "node-a", Live: inventory.StateIdle, FreeSlots: 1, Models: []string{"model-alpha"}},
		{Label: "node-b", Live: inventory.StateIdle, FreeSlots: 2, Models: []string{"model-beta"}},
	}
	settings := pol("node-a", "node-b")

	// Pinned to model-beta selects node-b.
	got, err := PlacePinned(machines, "model-beta", settings, "hermes-2", 14)
	if err != nil {
		t.Fatalf("PlacePinned(model-beta): %v", err)
	}
	if got.Machine != "node-b" || got.Model != "model-beta" {
		t.Fatalf("got %+v, want node-b/model-beta", got)
	}

	// Unknown pinned model refuses with ErrNoPlacement (never falls back to another model).
	if _, err := PlacePinned(machines, "model-gamma", settings, "hermes-2", 14); !errors.Is(err, ErrNoPlacement) {
		t.Fatalf("PlacePinned(model-gamma) = %v, want ErrNoPlacement", err)
	}
}
