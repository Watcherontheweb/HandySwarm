package update

import (
	"reflect"
	"testing"
)

func floorProbe(kind, id string) ProbeEvent {
	return ProbeEvent{Kind: kind, OK: true, Distinct: id}
}

func floorFailed(kind, id string) ProbeEvent {
	return ProbeEvent{Kind: kind, OK: false, Distinct: id}
}

func threeRoleKinds() []string {
	return []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}
}

func fiveDistinctProbes() []ProbeEvent {
	return []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindPeerSync, "ps-1"),
		floorProbe(ProbeKindGatewayRoundTrip, "gw-1"),
	}
}

func hasReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

func TestG3Update_FloorReady_FiveDistinctProbesPass(t *testing.T) {
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ready, reasons := FloorReady(fiveDistinctProbes(), roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true (reasons %v)", reasons)
	}
	if len(reasons) != 0 {
		t.Fatalf("FloorReady() reasons = %v, want none", reasons)
	}
}

func TestG3Update_FloorReady_FourDistinctProbesRefused(t *testing.T) {
	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindPeerSync, "ps-1"),
	}
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ready, reasons := FloorReady(ev, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false with 4 distinct probes")
	}
	if !hasReason(reasons, ReasonTooFewProbes) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonTooFewProbes)
	}
}

func TestG3Update_FloorReady_FiveProbesTwoKindsRefused(t *testing.T) {
	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindCheckpoint, "cp-2"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindSignIn, "si-2"),
		floorProbe(ProbeKindCheckpoint, "cp-3"),
	}
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ready, reasons := FloorReady(ev, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false with 2 distinct kinds")
	}
	if !hasReason(reasons, ReasonTooFewKinds) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonTooFewKinds)
	}
}

func TestG3Update_FloorReady_FiveProbesThreeKindsPass(t *testing.T) {
	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindCheckpoint, "cp-2"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindSignIn, "si-2"),
		floorProbe(ProbeKindTurn, "tn-1"),
	}
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ready, reasons := FloorReady(ev, roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true with 3 distinct kinds (reasons %v)", reasons)
	}
}

func TestG3Update_FloorReady_DuplicateIdsCountOnce(t *testing.T) {
	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
	}
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ready, reasons := FloorReady(ev, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: 6 events but only 3 distinct ids")
	}
	if !hasReason(reasons, ReasonTooFewProbes) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonTooFewProbes)
	}

	ev2 := append(ev,
		floorProbe(ProbeKindPeerSync, "ps-1"),
		floorProbe(ProbeKindGatewayRoundTrip, "gw-1"),
	)
	ready, reasons = FloorReady(ev2, roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true once 5 distinct ids exist (reasons %v)", reasons)
	}
}

func TestG3Update_FloorReady_FailedProbesDoNotCount(t *testing.T) {
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ev := append(fiveDistinctProbes(),
		floorFailed(ProbeKindCheckpoint, "cp-bad"),
		floorFailed(ProbeKindSignIn, "si-bad"),
	)
	ready, reasons := FloorReady(ev, roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true: failed probes must not count (reasons %v)", reasons)
	}

	ev2 := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindPeerSync, "ps-1"),
		floorFailed(ProbeKindGatewayRoundTrip, "gw-bad"),
	}
	ready, reasons = FloorReady(ev2, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: only 4 successful probes")
	}
	if !hasReason(reasons, ReasonTooFewProbes) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonTooFewProbes)
	}
}

func TestG3Update_FloorReady_RolesWithTwoKindsNeedTwo(t *testing.T) {
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn}, QuorumSize: 1}
	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindCheckpoint, "cp-2"),
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindSignIn, "si-2"),
		floorProbe(ProbeKindCheckpoint, "cp-3"),
	}
	ready, reasons := FloorReady(ev, roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true: 2 kinds suffice when roles produce fewer than 3 (reasons %v)", reasons)
	}

	ev2 := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindCheckpoint, "cp-2"),
		floorProbe(ProbeKindCheckpoint, "cp-3"),
		floorProbe(ProbeKindCheckpoint, "cp-4"),
		floorProbe(ProbeKindCheckpoint, "cp-5"),
	}
	ready, reasons = FloorReady(ev2, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: 1 distinct kind is below the reduced floor")
	}
	if !hasReason(reasons, ReasonTooFewKinds) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonTooFewKinds)
	}
}

func TestG3Update_FloorReady_SoloNeedsSignIn(t *testing.T) {
	roles := Roles{Kinds: threeRoleKinds(), Solo: true, QuorumSize: 1}
	ready, reasons := FloorReady(fiveDistinctProbes(), roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true: solo node with a sign-in (reasons %v)", reasons)
	}

	ev := []ProbeEvent{
		floorProbe(ProbeKindCheckpoint, "cp-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindTurn, "tn-2"),
		floorProbe(ProbeKindPeerSync, "ps-1"),
		floorProbe(ProbeKindGatewayRoundTrip, "gw-1"),
	}
	ready, reasons = FloorReady(ev, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: solo node without a sign-in")
	}
	if !hasReason(reasons, ReasonNoSignIn) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonNoSignIn)
	}
}

func TestG3Update_FloorReady_MultiQuorumZeroPeersRefused(t *testing.T) {
	roles := Roles{
		Kinds:               threeRoleKinds(),
		QuorumSize:          3,
		QuorumMajorityRound: true,
		ReachablePeers:      0,
	}
	ready, reasons := FloorReady(fiveDistinctProbes(), roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: zero reachable peers in a multi-member quorum")
	}
	if !hasReason(reasons, ReasonNoReachablePeers) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonNoReachablePeers)
	}
}

func TestG3Update_FloorReady_MultiQuorumNeedsMajorityCheckpoint(t *testing.T) {
	roles := Roles{
		Kinds:               threeRoleKinds(),
		QuorumSize:          3,
		QuorumMajorityRound: true,
		ReachablePeers:      2,
	}
	ev := []ProbeEvent{
		floorProbe(ProbeKindSignIn, "si-1"),
		floorProbe(ProbeKindTurn, "tn-1"),
		floorProbe(ProbeKindPeerSync, "ps-1"),
		floorProbe(ProbeKindGatewayRoundTrip, "gw-1"),
		floorProbe(ProbeKindSignIn, "si-2"),
	}
	ready, reasons := FloorReady(ev, roles)
	if ready {
		t.Fatalf("FloorReady() = true, want false: no checkpoint round")
	}
	if !hasReason(reasons, ReasonNoMajorityCheckpoint) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonNoMajorityCheckpoint)
	}

	ready, reasons = FloorReady(fiveDistinctProbes(), roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true: checkpoint round with a majority (reasons %v)", reasons)
	}

	noMajority := roles
	noMajority.QuorumMajorityRound = false
	ready, reasons = FloorReady(fiveDistinctProbes(), noMajority)
	if ready {
		t.Fatalf("FloorReady() = true, want false: checkpoint without a majority round")
	}
	if !hasReason(reasons, ReasonNoMajorityCheckpoint) {
		t.Fatalf("FloorReady() reasons = %v, want %q", reasons, ReasonNoMajorityCheckpoint)
	}
}

func TestG3Update_FloorReady_SingleMemberQuorumCountsItself(t *testing.T) {
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1, ReachablePeers: 0}
	ready, reasons := FloorReady(fiveDistinctProbes(), roles)
	if !ready {
		t.Fatalf("FloorReady() = false, want true: a one-member quorum counts its own checkpoint (reasons %v)", reasons)
	}
}

func TestG3Update_FloorReady_ReasonsAreFixedCodes(t *testing.T) {
	known := map[string]bool{
		ReasonTooFewProbes:         true,
		ReasonTooFewKinds:          true,
		ReasonNoSignIn:             true,
		ReasonNoMajorityCheckpoint: true,
		ReasonNoReachablePeers:     true,
	}
	cases := []struct {
		ev    []ProbeEvent
		roles Roles
	}{
		{ev: nil, roles: Roles{Kinds: threeRoleKinds(), QuorumSize: 1}},
		{ev: fiveDistinctProbes()[:4], roles: Roles{Kinds: threeRoleKinds(), QuorumSize: 1}},
		{ev: []ProbeEvent{
			floorProbe(ProbeKindCheckpoint, "cp-1"),
			floorProbe(ProbeKindCheckpoint, "cp-2"),
			floorProbe(ProbeKindSignIn, "si-1"),
			floorProbe(ProbeKindSignIn, "si-2"),
			floorProbe(ProbeKindCheckpoint, "cp-3"),
		}, roles: Roles{Kinds: threeRoleKinds(), QuorumSize: 1}},
		{ev: []ProbeEvent{
			floorProbe(ProbeKindCheckpoint, "cp-1"),
			floorProbe(ProbeKindTurn, "tn-1"),
			floorProbe(ProbeKindTurn, "tn-2"),
			floorProbe(ProbeKindPeerSync, "ps-1"),
			floorProbe(ProbeKindGatewayRoundTrip, "gw-1"),
		}, roles: Roles{Kinds: threeRoleKinds(), Solo: true, QuorumSize: 1}},
		{ev: fiveDistinctProbes(), roles: Roles{Kinds: threeRoleKinds(), QuorumSize: 3, QuorumMajorityRound: true, ReachablePeers: 0}},
	}
	for _, c := range cases {
		ready, reasons := FloorReady(c.ev, c.roles)
		if ready {
			t.Fatalf("FloorReady() = true, want false for a failing case")
		}
		if len(reasons) == 0 {
			t.Fatalf("FloorReady() returned no reasons for a failing case")
		}
		for _, r := range reasons {
			if !known[r] {
				t.Fatalf("FloorReady() reason %q is not a fixed code", r)
			}
		}
	}
}

func TestG3Update_FloorReady_NoClockDeterministic(t *testing.T) {
	roles := Roles{Kinds: threeRoleKinds(), QuorumSize: 1}
	ev := fiveDistinctProbes()
	ready1, reasons1 := FloorReady(ev, roles)
	ready2, reasons2 := FloorReady(ev, roles)
	if ready1 != ready2 || !reflect.DeepEqual(reasons1, reasons2) {
		t.Fatalf("FloorReady() is not deterministic: (%v,%v) vs (%v,%v)", ready1, reasons1, ready2, reasons2)
	}

	reversed := make([]ProbeEvent, 0, len(ev))
	for i := len(ev) - 1; i >= 0; i-- {
		reversed = append(reversed, ev[i])
	}
	ready3, reasons3 := FloorReady(reversed, roles)
	if ready1 != ready3 || !reflect.DeepEqual(reasons1, reasons3) {
		t.Fatalf("FloorReady() depends on event order: (%v,%v) vs (%v,%v)", ready1, reasons1, ready3, reasons3)
	}
}
