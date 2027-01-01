package fold_test

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// G3-09 tests: the joint-consensus quorum change. Node keys are synthetic:
// node-a is the genesis node (0x4e), node-b 0x62, node-c 0x63, node-d 0x64.

const (
	qa byte = 0x4e
	qb byte = 0x62
	qc byte = 0x63
	qd byte = 0x64
)

// qNodeSigned builds an entry signed by a node key (the signature itself is
// faked by allowAll).
func qNodeSigned(t *testing.T, tag byte, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	e := signed(t, ownerCred, seq, kind, body, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerNode, ID: keyHex(tag)}
	return e
}

func keys(tags ...byte) []string {
	out := make([]string, 0, len(tags))
	for _, tg := range tags {
		out = append(out, keyHex(tg))
	}
	return out
}

func qChange(t *testing.T, seq uint64, old, nw []byte, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return signed(t, ownerCred, seq, KindQuorumChange, QuorumChangeBody{Old: keys(old...), New: keys(nw...)}, parents...)
}

func qAck(t *testing.T, tag byte, seq uint64, change entry.Entry, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return qNodeSigned(t, tag, seq, KindQuorumAck, QuorumAckBody{Change: h(t, change)}, parents...)
}

func qWithdraw(t *testing.T, seq uint64, change entry.Entry, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return signed(t, ownerCred, seq, KindQuorumChangeWithdraw, QuorumWithdrawBody{Change: h(t, change)}, parents...)
}

// quorumBase is genesis (quorum node-a) plus trusted nodes b, c and d.
func quorumBase(t *testing.T) []entry.Entry {
	t.Helper()
	g := genesisEntry(t)
	nb := enrol(t, 2, qb, TierTrusted, g)
	nc := enrol(t, 3, qc, TierTrusted, nb)
	nd := enrol(t, 4, qd, TierTrusted, nc)
	return []entry.Entry{g, nb, nc, nd}
}

// viewAfter is the view at a probe entry whose parents are the given entries.
func viewAfter(t *testing.T, st *State, parents ...entry.Entry) *View {
	t.Helper()
	v := AtParents(st, signed(t, ownerCred, 99, KindQuorumAck, QuorumAckBody{}, parents...))
	if v == nil {
		t.Fatal("no view")
	}
	return v
}

func sameSet(got []string, want ...byte) bool {
	w := keys(want...)
	if len(got) != len(w) {
		return false
	}
	seen := map[string]bool{}
	for _, k := range got {
		seen[k] = true
	}
	for _, k := range w {
		if !seen[k] {
			return false
		}
	}
	return true
}

func mustAccepted(t *testing.T, st *State, es ...entry.Entry) {
	t.Helper()
	for _, e := range es {
		if r, bad := st.Rejected[h(t, e)]; bad {
			t.Fatalf("%s refused: %v", e.Kind, r)
		}
	}
}

func TestG3Quorum_SoloOwnerChangesAtOnceAfterAcks(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch))
	mustAccepted(t, st, ch)
	if st.QuorumChange == nil || st.QuorumChange.ChangeHash != h(t, ch) || st.QuorumChange.Withdrawn {
		t.Fatalf("pending change: %+v", st.QuorumChange)
	}
	if !sameSet(st.Quorum, qa) {
		t.Fatalf("quorum switched before any ack: %v", st.Quorum)
	}
	ackA := qAck(t, qa, 2, ch, ch)
	ackB := qAck(t, qb, 1, ch, ackA)
	log := append(append([]entry.Entry{}, base...), ch, ackA)
	st = foldAll(t, log)
	if !sameSet(st.Quorum, qa) {
		t.Fatalf("switched on old majority alone: %v", st.Quorum)
	}
	log = append(log, ackB)
	st = foldAll(t, log)
	mustAccepted(t, st, ackA, ackB)
	if !sameSet(st.Quorum, qa, qb, qc) {
		t.Fatalf("quorum after both majorities: %v", st.Quorum)
	}
	if st.QuorumChange != nil {
		t.Fatalf("change still pending after switch: %+v", st.QuorumChange)
	}
	n := len(st.QuorumHistory)
	if n < 1 || !sameSet(st.QuorumHistory[n-1].Set, qa, qb, qc) {
		t.Fatalf("history: %+v", st.QuorumHistory)
	}
	if pos, _ := st.PosOf(h(t, ackB)); st.QuorumHistory[n-1].Pos != pos {
		t.Fatalf("switch recorded at %d, want the completing ack's position %d", st.QuorumHistory[n-1].Pos, pos)
	}
	if got := ActiveSetAt(viewAfter(t, st, ackB)); !sameSet(got, qa, qb, qc) {
		t.Fatalf("ActiveSetAt now: %v", got)
	}
	if got := ActiveSetAt(viewAfter(t, st, ackA)); !sameSet(got, qa) {
		t.Fatalf("ActiveSetAt before the switch: %v", got)
	}
	sets := JointSetsBetween(st, 1, st.Applied)
	if len(sets) != 2 || !sameSet(sets[0], qa) || !sameSet(sets[1], qa, qb, qc) {
		t.Fatalf("JointSetsBetween: %v", sets)
	}
	if sets := JointSetsBetween(st, st.Applied, st.Applied); len(sets) != 1 || !sameSet(sets[0], qa, qb, qc) {
		t.Fatalf("JointSetsBetween after the switch: %v", sets)
	}
}

// TestG3Quorum_MultiNeedsPeerApproval moved into the fold package
// (peerapprove_test.go, G3-31b): it needs the multi-user test household.

func TestG3Quorum_SwitchNeedsBothMajorities(t *testing.T) {
	base := quorumBase(t)
	// old {a,b,c} first, via a switch; then {a,b,c} -> {c,d}.
	ch1 := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	a1 := qAck(t, qa, 2, ch1, ch1)
	b1 := qAck(t, qb, 1, ch1, a1)
	ch2 := qChange(t, 6, []byte{qa, qb, qc}, []byte{qc, qd}, b1)
	d2 := qAck(t, qd, 1, ch2, ch2)
	c2 := qAck(t, qc, 1, ch2, d2) // new {c,d}: 2/2; old {a,b,c}: 1/3
	log := append(append([]entry.Entry{}, base...), ch1, a1, b1, ch2, d2, c2)
	st := foldAll(t, log)
	mustAccepted(t, st, ch2, d2, c2)
	if !sameSet(st.Quorum, qa, qb, qc) {
		t.Fatalf("switched without the old majority: %v", st.Quorum)
	}
	// While the change is pending, both sets are in force.
	if sets := JointSetsBetween(st, st.Applied, st.Applied); len(sets) != 2 || !sameSet(sets[1], qc, qd) {
		t.Fatalf("joint sets while pending: %v", sets)
	}
	a2 := qAck(t, qa, 3, ch2, c2) // old now 2/3
	st = foldAll(t, append(log, a2))
	mustAccepted(t, st, a2)
	if !sameSet(st.Quorum, qc, qd) {
		t.Fatalf("quorum after both majorities: %v", st.Quorum)
	}
	// A majority of the old set without the new one does not switch either.
	ch3 := qChange(t, 7, []byte{qc, qd}, []byte{qa, qb, qd}, a2)
	c3 := qAck(t, qc, 2, ch3, ch3)
	d3 := qAck(t, qd, 2, ch3, c3) // old 2/2, new 1/3
	st = foldAll(t, append(log, a2, ch3, c3, d3))
	if !sameSet(st.Quorum, qc, qd) {
		t.Fatalf("switched without the new majority: %v", st.Quorum)
	}
}

func TestG3Quorum_ConcurrentAcksSwitchOnlyWhenInCausalPast(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	ackB := qAck(t, qb, 1, ch, ch) // concurrent with ackA
	log := append(append([]entry.Entry{}, base...), ch, ackA, ackB)
	st := foldAll(t, log)
	mustAccepted(t, st, ackA, ackB)
	if !sameSet(st.Quorum, qa) {
		t.Fatalf("switched on acks that are not in one causal past: %v", st.Quorum)
	}
	// A re-ack that has both in its past switches (and adds no vote of its own).
	reB := qAck(t, qb, 2, ch, ackA, ackB)
	st = foldAll(t, append(log, reB))
	mustAccepted(t, st, reB)
	if !sameSet(st.Quorum, qa, qb, qc) {
		t.Fatalf("re-ack did not switch: %v", st.Quorum)
	}
}

func TestG3Quorum_WithdrawBeforeSwitch(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	wd := qWithdraw(t, 6, ch, ackA)
	ackB := qAck(t, qb, 1, ch, wd)
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch, ackA, wd, ackB))
	mustAccepted(t, st, ch, ackA, wd)
	if st.QuorumChange == nil || !st.QuorumChange.Withdrawn {
		t.Fatalf("change not withdrawn: %+v", st.QuorumChange)
	}
	if !rejected(t, st, ackB) || !sameSet(st.Quorum, qa) {
		t.Fatalf("ack after withdraw applied: quorum %v", st.Quorum)
	}
}

func TestG3Quorum_WithdrawAfterSwitchRefused(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	ackB := qAck(t, qb, 1, ch, ackA)
	log := append(append([]entry.Entry{}, base...), ch, ackA, ackB)
	st := foldAll(t, log)
	wd := qWithdraw(t, 6, ch, ackB)
	_, err := Apply(st, wd, allowAll{})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("withdraw after switch: %v, want ErrConflict", err)
	}
	if !sameSet(st.Quorum, qa, qb, qc) {
		t.Fatalf("quorum moved: %v", st.Quorum)
	}
}

func TestG3Quorum_ReproposeAfterWithdraw(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	// A second change while one is pending is refused.
	clash := qChange(t, 6, []byte{qa}, []byte{qa, qd}, ch)
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch, clash))
	if !rejected(t, st, clash) {
		t.Fatal("second pending change accepted")
	}
	wd := qWithdraw(t, 6, ch, ch)
	again := qChange(t, 7, []byte{qa}, []byte{qa, qb, qc}, wd)
	oldAck := qAck(t, qa, 2, ch, again)
	ackA := qAck(t, qa, 3, again, oldAck)
	ackB := qAck(t, qb, 1, again, ackA)
	st = foldAll(t, append(append([]entry.Entry{}, base...), ch, wd, again, oldAck, ackA, ackB))
	mustAccepted(t, st, wd, again, ackA, ackB)
	if !rejected(t, st, oldAck) {
		t.Fatal("ack of the withdrawn change accepted")
	}
	if !sameSet(st.Quorum, qa, qb, qc) {
		t.Fatalf("re-proposed change did not switch: %v", st.Quorum)
	}
}

func TestG3Quorum_AckFromRevokedMemberIgnored(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	retireB := reenrolEntry(t, 1, qb, 0x70, TierTrusted, ackA)
	prefix := append(append([]entry.Entry{}, base...), ch, ackA, retireB)
	st := foldAll(t, prefix)
	mustAccepted(t, st, retireB)
	ackB := qAck(t, qb, 1, ch, retireB) // node-b is retired in its causal past
	if _, err := Apply(st, ackB, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("ack from a member retired in its causal past: %v, want ErrNotAuthorized", err)
	}
	if !sameSet(st.Quorum, qa) {
		t.Fatalf("revoked ack counted: %v", st.Quorum)
	}
	// Non-members and credential signers cannot ack.
	st = foldAll(t, append(append([]entry.Entry{}, base...), ch))
	outsider := qAck(t, qd, 1, ch, ch)
	byCred := signed(t, ownerCred, 9, KindQuorumAck, QuorumAckBody{Change: h(t, ch)}, ch)
	for name, e := range map[string]entry.Entry{"outsider": outsider, "credential": byCred} {
		if _, err := Apply(st, e, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("%s ack: %v, want ErrNotAuthorized", name, err)
		}
	}
	// An ack must have the change in its causal past.
	early := qAck(t, qb, 1, ch, base[3])
	if _, err := Apply(st, early, allowAll{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("ack without the change in its causal past: %v, want ErrConflict", err)
	}
}

func TestG3Quorum_QuorumOfOneExplicit(t *testing.T) {
	base := quorumBase(t)
	st := foldAll(t, base)
	if got := ActiveSetAt(viewAfter(t, st, base[3])); !sameSet(got, qa) {
		t.Fatalf("genesis quorum of one: %v", got)
	}
	empty := qChange(t, 5, []byte{qa}, nil, base[3])
	dup := qChange(t, 5, []byte{qa}, []byte{qb, qb}, base[3])
	wrongOld := qChange(t, 5, []byte{qb}, []byte{qc}, base[3])
	same := qChange(t, 5, []byte{qa}, []byte{qa}, base[3])
	unknown := qChange(t, 5, []byte{qa}, []byte{0x77}, base[3])
	for name, e := range map[string]entry.Entry{"empty": empty, "dup": dup, "wrongOld": wrongOld, "same": same, "unknown": unknown} {
		st := foldAll(t, append(append([]entry.Entry{}, base...), e))
		if !rejected(t, st, e) {
			t.Errorf("%s change accepted", name)
		}
	}
	// One to one: a -> b needs a's ack (old) and b's ack (new).
	ch := qChange(t, 5, []byte{qa}, []byte{qb}, base[3])
	ackB := qAck(t, qb, 1, ch, ch)
	log := append(append([]entry.Entry{}, base...), ch, ackB)
	st = foldAll(t, log)
	if !sameSet(st.Quorum, qa) {
		t.Fatalf("switched without the old member: %v", st.Quorum)
	}
	ackA := qAck(t, qa, 2, ch, ackB)
	st = foldAll(t, append(log, ackA))
	if !sameSet(st.Quorum, qb) {
		t.Fatalf("quorum of one after switch: %v", st.Quorum)
	}
	// The reserved kind is refused (node.replace is G3-24's).
	for _, kind := range []string{KindQuorumTotalLoss} {
		e := signed(t, ownerCred, 9, kind, map[string]string{}, ackA)
		if _, err := Apply(st, e, allowAll{}); !errors.Is(err, ErrNotYet) {
			t.Errorf("%s: %v, want ErrNotYet", kind, err)
		}
	}
}

func TestG3Quorum_EvenSizeWarning(t *testing.T) {
	for n, want := range map[int]bool{0: false, 1: false, 2: true, 3: false, 4: true, 5: false} {
		set := make([]string, n)
		for i := range set {
			set[i] = keyHex(byte(0x80 + i))
		}
		if got := EvenSizeWarning(set); got != want {
			t.Errorf("size %d: %v, want %v", n, got, want)
		}
	}
}

func TestG3Quorum_OnlyOwnerChanges(t *testing.T) {
	base := quorumBase(t)
	adult := create(t, 5, "human-1", AccountHuman, RankAdult, base[3])
	ch := qChange(t, 6, []byte{qa}, []byte{qa, qb, qc}, adult)
	ch.Signer = entry.Signer{Kind: entry.SignerNode, ID: keyHex(qa)}
	st := foldAll(t, append(append([]entry.Entry{}, base...), adult, ch))
	if !rejected(t, st, ch) {
		t.Fatal("node-signed quorum.change accepted")
	}
}

func TestG3Quorum_ThreeNode(t *testing.T) {
	// D12: fold cannot import netsim, so this is the fold-level three-node
	// check: shuffled arrivals and a rebuild give one hash, with concurrent
	// acks, a withdraw race and a re-proposal.
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	ackC := qAck(t, qc, 1, ch, ch)
	wd := qWithdraw(t, 6, ch, ch) // races the acks
	ackB := qAck(t, qb, 1, ch, ackA, ackC)
	log := append(append([]entry.Entry{}, base...), ch, ackA, ackC, wd, ackB)
	want := foldtest.Determinism(t, log, newFolder)
	f := newFolder()
	for _, e := range log {
		_, _ = f.Add(e)
	}
	got, err := f.Rebuild().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("rebuild from genesis gave a different hash")
	}
}

// G3-FX8: node.reenrol rewrites the old key in the quorum the way replace
// does: in a pending change (old and new sets, and an ack already given) and
// in the quorum history, so QuorumEpochs and JointSetsBetween follow it.
const qr byte = 0x72 // node-b's new key

func TestG3FX8_ReenrolDuringPendingChange(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	a1 := qAck(t, qa, 2, ch, ch)
	re := reenrolEntry(t, 6, qb, qr, TierTrusted, a1)
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch, a1, re))
	mustAccepted(t, st, ch, a1, re)
	if st.QuorumChange == nil || !sameSet(st.QuorumChange.New, qa, qr, qc) {
		t.Fatalf("pending change keeps the retired key: %+v", st.QuorumChange)
	}
	eps := QuorumEpochs(st)
	if last := eps[len(eps)-1]; !last.Joint || !sameSet(last.Set, qa, qr, qc) {
		t.Fatalf("joint epoch: %+v", last)
	}
	// The re-enrolled node acks under its new key and the change switches.
	r1 := qAck(t, qr, 1, ch, re)
	st = foldAll(t, append(append([]entry.Entry{}, base...), ch, a1, re, r1))
	mustAccepted(t, st, r1)
	if st.QuorumChange != nil || !sameSet(st.Quorum, qa, qr, qc) {
		t.Fatalf("switch after the new key's ack: %v", st.Quorum)
	}
}

func TestG3FX8_AckBeforeReenrolCarriesOver(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc, qd}, base[3])
	a1 := qAck(t, qa, 2, ch, ch)
	b1 := qAck(t, qb, 1, ch, a1)
	re := reenrolEntry(t, 6, qb, qr, TierTrusted, b1)
	c1 := qAck(t, qc, 1, ch, re) // new: a, b (now r), c = 3 of 4
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch, a1, b1, re, c1))
	mustAccepted(t, st, ch, a1, b1, re, c1)
	if st.QuorumChange != nil || !sameSet(st.Quorum, qa, qr, qc, qd) {
		t.Fatalf("the re-enrolled node's earlier ack was lost: %v %+v", st.Quorum, st.QuorumChange)
	}
}

func TestG3FX8_ReenrolAfterSwitchRecordsHistory(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	a1 := qAck(t, qa, 2, ch, ch)
	b1 := qAck(t, qb, 1, ch, a1)
	re := reenrolEntry(t, 6, qb, qr, TierTrusted, b1)
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch, a1, b1, re))
	mustAccepted(t, st, re)
	if !sameSet(st.Quorum, qa, qr, qc) {
		t.Fatalf("quorum: %v", st.Quorum)
	}
	eps := QuorumEpochs(st)
	last := eps[len(eps)-1]
	if last.Joint || last.Switch != h(t, re) || !sameSet(last.Set, qa, qr, qc) {
		t.Fatalf("no epoch for the re-enrolment: %+v", eps)
	}
	if prev := eps[len(eps)-2]; !sameSet(prev.Set, qa, qb, qc) {
		t.Fatalf("the earlier epoch lost its key: %+v", prev)
	}
	sets := JointSetsBetween(st, st.Applied, st.Applied)
	if len(sets) != 1 || !sameSet(sets[0], qa, qr, qc) {
		t.Fatalf("joint sets now: %v", sets)
	}
	// A re-enrolment of a node outside the quorum adds no epoch.
	rd := reenrolEntry(t, 7, qd, 0x74, TierTrusted, re)
	st2 := foldAll(t, append(append([]entry.Entry{}, base...), ch, a1, b1, re, rd))
	mustAccepted(t, st2, rd)
	if len(QuorumEpochs(st2)) != len(eps) {
		t.Fatal("a non-member re-enrolment added an epoch")
	}
}
