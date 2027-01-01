package fold_test

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// admittedBy gives an entry an admission block naming a node key.
func admittedBy(e entry.Entry, tag byte, nonce string) entry.Entry {
	e.Admission = &entry.Admission{Node: keyHex(tag), Parents: []string{}, CheckpointSeq: 1, Nonce: nonce}
	return e
}

func TestG2FoldRetiredAdmission_RefusedAfterReenrol(t *testing.T) {
	g := genesisEntry(t)
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	viaOld := admittedBy(create(t, 2, "agent-old", AccountAgent, RankAgent, r), 0x4e, "n-old")
	viaNew := admittedBy(create(t, 3, "agent-new", AccountAgent, RankAgent, viaOld), 0x70, "n-new")
	st := foldAll(t, []entry.Entry{g, r, viaOld, viaNew})
	if _, bad := st.Rejected[h(t, r)]; bad {
		t.Fatalf("the re-enrolment itself was refused: %s", st.Rejected[h(t, r)])
	}
	reason, bad := st.Rejected[h(t, viaOld)]
	if !bad || !strings.Contains(reason, ErrAdmittedByRetiredNode.Error()) {
		t.Fatalf("an entry admitted by the retired node applied or was refused for another reason: %q", reason)
	}
	if _, bad := st.Rejected[h(t, viaNew)]; bad {
		t.Fatalf("an entry admitted by the replacement node was refused: %s", st.Rejected[h(t, viaNew)])
	}
	if _, ok := st.Principals["agent-old"]; ok {
		t.Fatal("a refused entry changed the state")
	}
	if _, ok := st.Principals["agent-new"]; !ok {
		t.Fatal("the replacement node's entry did not apply")
	}
}

func TestG2FoldRetiredAdmission_ApplyReturnsTheError(t *testing.T) {
	g := genesisEntry(t)
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	viaOld := admittedBy(create(t, 2, "agent-old", AccountAgent, RankAgent, r), 0x4e, "n-old")
	st, err := Fold([]entry.Entry{g, r}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(st, viaOld, allowAll{}); !errors.Is(err, ErrAdmittedByRetiredNode) {
		t.Fatalf("want ErrAdmittedByRetiredNode, got %v", err)
	}
}

func TestG2FoldRetiredAdmission_EarlierAdmissionsStillApply(t *testing.T) {
	g := genesisEntry(t)
	before := admittedBy(create(t, 2, "agent-before", AccountAgent, RankAgent, g), 0x4e, "n-before")
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, before)
	st := foldAll(t, []entry.Entry{g, before, r})
	if len(st.Rejected) != 0 || st.Principals["agent-before"] == nil {
		t.Fatalf("an entry admitted before the re-enrolment: %v", st.Rejected)
	}
}

func TestG2FoldRetiredAdmission_SecondReenrolRefusesBothOldKeys(t *testing.T) {
	g := genesisEntry(t)
	r1 := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	r2 := reenrolEntry(t, 2, 0x70, 0x71, TierTrusted, r1)
	r2.PrevSignerHash = h(t, r1)
	a := admittedBy(create(t, 2, "agent-a", AccountAgent, RankAgent, r2), 0x4e, "n-a")
	b := admittedBy(create(t, 3, "agent-b", AccountAgent, RankAgent, r2), 0x70, "n-b")
	c := admittedBy(create(t, 4, "agent-c", AccountAgent, RankAgent, r2), 0x71, "n-c")
	st := foldAll(t, []entry.Entry{g, r1, r2, a, b, c})
	_, aBad := st.Rejected[h(t, a)]
	_, bBad := st.Rejected[h(t, b)]
	_, cBad := st.Rejected[h(t, c)]
	if !aBad || !bBad || cBad {
		t.Fatalf("rejected: %v", st.Rejected)
	}
}

// An entry admitted by the old node that is concurrent with the re-enrolment
// is decided by the canonical fold order: the same on every arrival order.
func TestG2FoldRetiredAdmission_ConcurrentEntryIsDeterministic(t *testing.T) {
	g := genesisEntry(t)
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	var all []entry.Entry
	all = append(all, g, r)
	for i, id := range []string{"c1", "c2", "c3", "c4", "c5", "c6"} {
		all = append(all, admittedBy(create(t, uint64(2+i), id, AccountAgent, RankAgent, g), 0x4e, "n-"+id))
	}
	st := foldAll(t, all) // Determinism runs three shuffled orders and a rebuild
	if st.Nodes[keyHex(0x4e)].Status != NodeRetired {
		t.Fatal("old node not retired")
	}
}

// A quarantined node's admissions are refused like a retired node's, with a
// sibling error. Nothing in the fold sets quarantine yet (G2-25), so the tests
// set the status by hand.
func TestG2FoldRetiredAdmission_QuarantinedNodeIsRefused(t *testing.T) {
	g := genesisEntry(t)
	st, err := Fold([]entry.Entry{g}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	st.Nodes[keyHex(0x4e)].Status = NodeQuarantined
	e := admittedBy(create(t, 2, "agent-q", AccountAgent, RankAgent, g), 0x4e, "n-q")
	_, err = Apply(st, e, allowAll{})
	if !errors.Is(err, ErrAdmittedByQuarantinedNode) {
		t.Fatalf("want ErrAdmittedByQuarantinedNode, got %v", err)
	}
	if errors.Is(err, ErrAdmittedByRetiredNode) {
		t.Fatal("quarantine must not read as retirement")
	}
	if _, ok := st.Principals["agent-q"]; ok {
		t.Fatal("a refused entry changed the state")
	}
	if reason := st.Rejected[h(t, e)]; !strings.Contains(reason, ErrAdmittedByQuarantinedNode.Error()) {
		t.Fatalf("rejected reason: %q", reason)
	}
}

// Quarantine is a status held in fold order (ruling): clearing it admits the
// node's later entries, and nothing is applied retroactively.
func TestG2FoldRetiredAdmission_ClearedStatusAdmitsLaterEntries(t *testing.T) {
	g := genesisEntry(t)
	e := admittedBy(create(t, 2, "agent-q", AccountAgent, RankAgent, g), 0x4e, "n-q")
	st, err := Fold([]entry.Entry{g}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	st.Nodes[keyHex(0x4e)].Status = NodeQuarantined
	if _, err := Apply(st, e, allowAll{}); !errors.Is(err, ErrAdmittedByQuarantinedNode) {
		t.Fatalf("while quarantined: %v", err)
	}
	// The refused entry stays refused: applying it again is not a retry.
	st.Nodes[keyHex(0x4e)].Status = ""
	if _, err := Apply(st, e, allowAll{}); !errors.Is(err, ErrAlreadyApplied) {
		t.Fatalf("a refused entry is final: %v", err)
	}
	later := admittedBy(create(t, 3, "agent-later", AccountAgent, RankAgent, g), 0x4e, "n-later")
	if _, err := Apply(st, later, allowAll{}); err != nil {
		t.Fatalf("a later entry after the status was cleared: %v", err)
	}
}
