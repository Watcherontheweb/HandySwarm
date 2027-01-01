package update

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func g724Probes(kinds ...string) []ProbeEvent {
	out := make([]ProbeEvent, len(kinds))
	for i, k := range kinds {
		out[i] = ProbeEvent{Kind: k, OK: true, Distinct: string(rune('a' + i))}
	}
	return out
}

func TestG3Update_FloorReadyAllRulesHold(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip)
	roles := Roles{
		Kinds:               []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		QuorumSize:          3,
		QuorumMajorityRound: true,
		ReachablePeers:      2,
	}
	ok, reasons := FloorReady(ev, roles)
	if !ok {
		t.Fatalf("FloorReady = false, reasons %v", reasons)
	}
	if len(reasons) != 0 {
		t.Fatalf("ready must carry no reasons, got %v", reasons)
	}
}

func TestG3Update_FloorReadySoloNode(t *testing.T) {
	ev := g724Probes(ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip, ProbeKindCheckpoint)
	roles := Roles{
		Kinds:      []string{ProbeKindSignIn, ProbeKindTurn},
		Solo:       true,
		QuorumSize: 1,
	}
	ok, reasons := FloorReady(ev, roles)
	if !ok {
		t.Fatalf("solo FloorReady = false, reasons %v", reasons)
	}
}

func TestG3Update_FloorReadyTooFewProbes(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync)
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("four distinct probes must not lift the floor")
	}
	if len(reasons) == 0 || reasons[0] != ReasonTooFewProbes {
		t.Fatalf("want %q first, got %v", ReasonTooFewProbes, reasons)
	}
}

func TestG3Update_FloorReadyDuplicateDistinctCountsOnce(t *testing.T) {
	ev := []ProbeEvent{
		{Kind: ProbeKindCheckpoint, OK: true, Distinct: "a"},
		{Kind: ProbeKindSignIn, OK: true, Distinct: "a"},
		{Kind: ProbeKindTurn, OK: true, Distinct: "b"},
		{Kind: ProbeKindPeerSync, OK: true, Distinct: "b"},
		{Kind: ProbeKindGatewayRoundTrip, OK: true, Distinct: "c"},
		{Kind: ProbeKindGatewayRoundTrip, OK: true, Distinct: "c"},
	}
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("repeated Distinct ids must count once")
	}
	if len(reasons) == 0 || reasons[0] != ReasonTooFewProbes {
		t.Fatalf("want %q first, got %v", ReasonTooFewProbes, reasons)
	}
}

func TestG3Update_FloorReadyFailedProbesIgnored(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync)
	ev = append(ev, ProbeEvent{Kind: ProbeKindGatewayRoundTrip, OK: false, Distinct: "z"})
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("a failed probe must not count")
	}
	if len(reasons) == 0 || reasons[0] != ReasonTooFewProbes {
		t.Fatalf("want %q first, got %v", ReasonTooFewProbes, reasons)
	}
}

func TestG3Update_FloorReadyEmptyKindOrDistinctIgnored(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync)
	ev = append(ev,
		ProbeEvent{Kind: "", OK: true, Distinct: "y"},
		ProbeEvent{Kind: ProbeKindGatewayRoundTrip, OK: true, Distinct: ""},
	)
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("events with empty Kind or Distinct must not count")
	}
	if len(reasons) == 0 || reasons[0] != ReasonTooFewProbes {
		t.Fatalf("want %q first, got %v", ReasonTooFewProbes, reasons)
	}
}

func TestG3Update_FloorReadyTooFewKinds(t *testing.T) {
	ev := g724Probes(ProbeKindTurn, ProbeKindTurn, ProbeKindTurn, ProbeKindTurn, ProbeKindTurn)
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("one distinct kind must not satisfy MinKinds")
	}
	if len(reasons) == 0 || reasons[0] != ReasonTooFewKinds {
		t.Fatalf("want %q first, got %v", ReasonTooFewKinds, reasons)
	}
}

func TestG3Update_FloorReadyReducedKinds(t *testing.T) {
	ev := g724Probes(ProbeKindSignIn, ProbeKindTurn, ProbeKindSignIn, ProbeKindTurn, ProbeKindSignIn)
	roles := Roles{Kinds: []string{ProbeKindSignIn, ProbeKindTurn}, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if !ok {
		t.Fatalf("two kinds must satisfy MinKindsReduced, reasons %v", reasons)
	}
}

func TestG3Update_FloorReadySoloWithoutSignIn(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip, ProbeKindCheckpoint)
	roles := Roles{Kinds: []string{ProbeKindCheckpoint, ProbeKindTurn}, Solo: true, QuorumSize: 1}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("a solo node without a sign-in probe must not lift the floor")
	}
	if len(reasons) == 0 || reasons[0] != ReasonNoSignIn {
		t.Fatalf("want %q first, got %v", ReasonNoSignIn, reasons)
	}
}

func TestG3Update_FloorReadyQuorumNoReachablePeers(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip)
	roles := Roles{
		Kinds:               []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		QuorumSize:          3,
		QuorumMajorityRound: true,
		ReachablePeers:      0,
	}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("zero reachable peers must not lift the floor in a multi-member quorum")
	}
	if len(reasons) == 0 || reasons[0] != ReasonNoReachablePeers {
		t.Fatalf("want %q first, got %v", ReasonNoReachablePeers, reasons)
	}
}

func TestG3Update_FloorReadyQuorumNoMajorityRound(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip)
	roles := Roles{
		Kinds:               []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		QuorumSize:          3,
		QuorumMajorityRound: false,
		ReachablePeers:      2,
	}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("a quorum without a majority round must not lift the floor")
	}
	if len(reasons) == 0 || reasons[0] != ReasonNoMajorityCheckpoint {
		t.Fatalf("want %q first, got %v", ReasonNoMajorityCheckpoint, reasons)
	}
}

func TestG3Update_FloorReadyQuorumNoCheckpointProbe(t *testing.T) {
	ev := g724Probes(ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip, ProbeKindSignIn)
	roles := Roles{
		Kinds:               []string{ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync},
		QuorumSize:          3,
		QuorumMajorityRound: true,
		ReachablePeers:      2,
	}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("a quorum without a checkpoint probe must not lift the floor")
	}
	if len(reasons) == 0 || reasons[0] != ReasonNoMajorityCheckpoint {
		t.Fatalf("want %q first, got %v", ReasonNoMajorityCheckpoint, reasons)
	}
}

func TestG3Update_FloorReadyOneMemberQuorumNoPeers(t *testing.T) {
	ev := g724Probes(ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn, ProbeKindPeerSync, ProbeKindGatewayRoundTrip)
	roles := Roles{
		Kinds:      []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		QuorumSize: 1,
	}
	ok, reasons := FloorReady(ev, roles)
	if !ok {
		t.Fatalf("a one-member quorum counts its own checkpoint, reasons %v", reasons)
	}
}

func TestG3Update_FloorReadyReasonOrderStable(t *testing.T) {
	ev := g724Probes(ProbeKindTurn, ProbeKindTurn, ProbeKindTurn, ProbeKindTurn)
	roles := Roles{
		Kinds:      []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		Solo:       true,
		QuorumSize: 3,
	}
	ok, reasons := FloorReady(ev, roles)
	if ok {
		t.Fatal("must not be ready")
	}
	want := []string{ReasonTooFewProbes, ReasonTooFewKinds, ReasonNoSignIn, ReasonNoReachablePeers, ReasonNoMajorityCheckpoint}
	if len(reasons) != len(want) {
		t.Fatalf("reasons = %v, want %v", reasons, want)
	}
	for i := range want {
		if reasons[i] != want[i] {
			t.Fatalf("reasons = %v, want %v", reasons, want)
		}
	}
}

func TestG3Update_VerifyRejectsEmptyKeySet(t *testing.T) {
	err := Verify(KeySet{}, Payload{}, nil, bytes.NewReader([]byte("synthetic artifact")), Platform{}, "1.0.0")
	if err == nil {
		t.Fatal("Verify with no keys must fail")
	}
}

func TestG3Update_ReplaceKeyRejectsEmptyKeySet(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{7}, 32))
	_, err := ReplaceKey(KeySet{}, 0, pub, nil)
	if err == nil {
		t.Fatal("ReplaceKey on an empty key set must fail")
	}
}

func TestG3Update_VerifyRollbackOrderRejectsEmptySignature(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{9}, 32))
	err := VerifyRollbackOrder(pub, RollbackOrder{}, nil)
	if err == nil {
		t.Fatal("VerifyRollbackOrder with no signature must fail")
	}
}

func TestG3Update_RollbackOrderBytesEncodesZeroOrder(t *testing.T) {
	b, err := RollbackOrderBytes(RollbackOrder{})
	if err != nil {
		t.Fatalf("RollbackOrderBytes: %v", err)
	}
	if len(b) == 0 {
		t.Fatal("want non-empty encoding")
	}
}

func TestG3Update_MachineZeroConfigAccessors(t *testing.T) {
	m, err := NewMachine(Config{})
	if err != nil {
		return
	}
	if _, ok := m.Staged(); ok {
		t.Fatal("a machine with no staged artifact must report none")
	}
	_ = m.State()
	_ = m.Floor()
	if err := m.Install(); err == nil {
		t.Fatal("Install with nothing staged must fail")
	}
	if err := m.Rollback(); err == nil {
		t.Fatal("Rollback with nothing installed must fail")
	}
}
