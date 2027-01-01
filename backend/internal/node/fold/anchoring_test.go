package fold_test

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// G3-20 tests: quorum-majority anchoring of duplicate copies, fault exclusion
// from the fault onward, and the late-fault annotation.

const qe byte = 0x65

// cps builds a node's checkpoint chain: one checkpoint per heads list, seq 1..n.
func cps(heads ...[]entry.Entry) []AnchorCheckpoint {
	out := []AnchorCheckpoint{}
	for i, hs := range heads {
		out = append(out, AnchorCheckpoint{Seq: uint64(i + 1), Heads: headHashes(hs)})
	}
	return out
}

func one(es ...entry.Entry) []entry.Entry { return es }

func flat(set ...byte) []QuorumEpoch { return []QuorumEpoch{{Set: keys(set...)}} }

func anchorOf(t *testing.T, log []entry.Entry, chains map[string][]AnchorCheckpoint, epochs []QuorumEpoch, faults map[string]uint64) *Resolution {
	t.Helper()
	res, err := ResolveMulti(log, chains, epochs, faults)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Groups) != 1 {
		t.Fatalf("groups: %+v", res.Groups)
	}
	return res
}

func pairLog(t *testing.T) (log []entry.Entry, a, b entry.Entry) {
	t.Helper()
	g := genesisEntry(t)
	a, b = pairOf(t, 2, g)
	return []entry.Entry{g, a, b}, a, b
}

func TestG3Anchor_MajorityOfThree(t *testing.T) {
	log, a, b := pairLog(t)
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a)), keyHex(qb): cps(one(a)), keyHex(qc): cps(one(b)),
	}
	res := anchorOf(t, log, chains, flat(qa, qb, qc), nil)
	if res.Groups[0].Anchored != h(t, a) || !res.Ignored[h(t, b)] || res.Ignored[h(t, a)] {
		t.Fatalf("anchored %q ignored %v", res.Groups[0].Anchored, res.Ignored)
	}
	// A member whose first covering checkpoint holds both copies votes for neither.
	chains[keyHex(qb)] = cps(one(a, b))
	if res := anchorOf(t, log, chains, flat(qa, qb, qc), nil); res.Groups[0].Anchored != "" {
		t.Fatalf("anchored on one vote: %q", res.Groups[0].Anchored)
	}
	// A later checkpoint covering the rival does not take back an earlier vote.
	chains[keyHex(qb)] = cps(one(a), one(a, b))
	if res := anchorOf(t, log, chains, flat(qa, qb, qc), nil); res.Groups[0].Anchored != h(t, a) {
		t.Fatalf("earlier vote lost: %q", res.Groups[0].Anchored)
	}
}

func TestG3Anchor_NeitherAnchoredNeitherApplies(t *testing.T) {
	log, a, b := pairLog(t)
	chains := map[string][]AnchorCheckpoint{keyHex(qa): cps(one(a)), keyHex(qb): cps(one(b))}
	res := anchorOf(t, log, chains, flat(qa, qb, qc), nil)
	if res.Groups[0].Anchored != "" || !res.Ignored[h(t, a)] || !res.Ignored[h(t, b)] {
		t.Fatalf("anchored %q ignored %v", res.Groups[0].Anchored, res.Ignored)
	}
	newF := func() *Folder { return NewFolder(&Guard{Inner: allowAll{}, Res: res}) }
	foldtest.Determinism(t, log, newF)
	st, err := Fold(log, &Guard{Inner: allowAll{}, Res: res})
	if err != nil {
		t.Fatal(err)
	}
	if st.Principals["agent-a"] != nil || st.Principals["agent-b"] != nil {
		t.Fatal("a copy applied while neither is anchored")
	}
}

func TestG3Anchor_ThresholdFullSetNotShrunk(t *testing.T) {
	log, a, b := pairLog(t)
	set := flat(qa, qb, qc, qd, qe)
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a)), keyHex(qb): cps(one(a)),
		keyHex(qc): cps(one(a)), keyHex(qd): cps(one(a)),
		keyHex(qe): cps(one(b)),
	}
	// c and d are faulty from seq 1: two good votes of five is no majority,
	// although it would be a majority of the three members left.
	faults := map[string]uint64{keyHex(qc): 1, keyHex(qd): 1}
	if res := anchorOf(t, log, chains, set, faults); res.Groups[0].Anchored != "" {
		t.Fatalf("threshold shrank: %q", res.Groups[0].Anchored)
	}
	if res := anchorOf(t, log, chains, set, nil); res.Groups[0].Anchored != h(t, a) {
		t.Fatalf("four of five did not anchor: %q", res.Groups[0].Anchored)
	}
}

func TestG3Anchor_AcrossQuorumChangeNeedsBoth(t *testing.T) {
	g := genesisEntry(t)
	sw := enrol(t, 2, 0x71, TierShared, g) // stands in for the switching entry
	a, b := pairOf(t, 3, g)                // admitted before the switch
	la, lb := pairOf(t, 4, sw)             // admitted after it
	log := []entry.Entry{g, sw, a, b, la, lb}
	epochs := []QuorumEpoch{{Set: keys(qa)}, {Switch: h(t, sw), Set: keys(qb, qc, qd)}}
	ix, err := NewAnchorIndex(log)
	if err != nil {
		t.Fatal(err)
	}
	grp := DuplicateGroup{Hashes: []string{h(t, a), h(t, b)}}
	onlyOld := map[string][]AnchorCheckpoint{keyHex(qa): cps(one(a))}
	if got := Anchor(ix, grp, onlyOld, epochs, nil); got != "" {
		t.Fatalf("anchored by the old set alone: %q", got)
	}
	onlyNew := map[string][]AnchorCheckpoint{keyHex(qb): cps(one(a)), keyHex(qc): cps(one(a))}
	if got := Anchor(ix, grp, onlyNew, epochs, nil); got != "" {
		t.Fatalf("anchored by the new set alone: %q", got)
	}
	both := map[string][]AnchorCheckpoint{keyHex(qa): cps(one(a)), keyHex(qb): cps(one(a)), keyHex(qc): cps(one(a))}
	if got := Anchor(ix, grp, both, epochs, nil); got != h(t, a) {
		t.Fatalf("both majorities did not anchor: %q", got)
	}
	// A copy admitted after the switch needs only the new set.
	late := DuplicateGroup{Hashes: []string{h(t, la), h(t, lb)}}
	newOnly := map[string][]AnchorCheckpoint{keyHex(qb): cps(one(la)), keyHex(qc): cps(one(la))}
	if got := Anchor(ix, late, newOnly, epochs, nil); got != h(t, la) {
		t.Fatalf("post-switch copy: %q", got)
	}
	// A pending (joint) set is required as well.
	joint := append(append([]QuorumEpoch{}, epochs...), QuorumEpoch{Switch: "pending-change", Set: keys(qd, qe), Joint: true})
	if got := Anchor(ix, late, newOnly, joint, nil); got != "" {
		t.Fatalf("pending set ignored: %q", got)
	}
}

func TestG3Anchor_FaultExcludesOnlyFromFaultOnward(t *testing.T) {
	log, a, b := pairLog(t)
	g := log[0]
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a)),
		keyHex(qb): cps(one(g), one(a)), // votes at seq 2
		keyHex(qc): cps(one(b)),
	}
	set := flat(qa, qb, qc)
	if res := anchorOf(t, log, chains, set, map[string]uint64{keyHex(qb): 3}); res.Groups[0].Anchored != h(t, a) {
		t.Fatalf("checkpoint before the fault excluded: %q", res.Groups[0].Anchored)
	}
	if res := anchorOf(t, log, chains, set, map[string]uint64{keyHex(qb): 2}); res.Groups[0].Anchored != "" {
		t.Fatalf("checkpoint at the fault counted: %q", res.Groups[0].Anchored)
	}
	if res := anchorOf(t, log, chains, set, map[string]uint64{keyHex(qb): 1}); res.Groups[0].Anchored != "" {
		t.Fatalf("checkpoint after the fault counted: %q", res.Groups[0].Anchored)
	}
}

func reanchorEntry(t *testing.T, tag byte, seq uint64, b ReanchorBody, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return qNodeSigned(t, tag, seq, KindAnnotationReanchor, b, parents...)
}

func TestG3Anchor_LateFaultAnnotationAndOwnerCard(t *testing.T) {
	log, a, b := pairLog(t)
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a)), keyHex(qb): cps(one(a)), keyHex(qc): cps(one(b)),
	}
	set := flat(qa, qb, qc)
	before := anchorOf(t, log, chains, set, nil)
	after := anchorOf(t, log, chains, set, map[string]uint64{keyHex(qb): 1})
	need := NeededReanchors(log, before, after)
	if len(need) != 1 || need[0].Pair != before.Groups[0].Key || need[0].Old != h(t, a) || need[0].New != "" {
		t.Fatalf("reanchor records: %+v", need)
	}
	if again := NeededReanchors(log, before, before); len(again) != 0 {
		t.Fatalf("no change needs a record: %+v", again)
	}
	// Not un-anchored before: nothing to record.
	if none := NeededReanchors(log, after, before); len(none) != 0 {
		t.Fatalf("newly anchored pair recorded: %+v", none)
	}
	rec := reanchorEntry(t, qa, 1, need[0], a, b)
	full := append(append([]entry.Entry{}, log...), rec)
	if again := NeededReanchors(full, before, after); len(again) != 0 {
		t.Fatalf("recorded pair needs another record: %+v", again)
	}
	st := foldAll(t, full)
	mustAccepted(t, st, rec)
	if len(st.Annotations) != 1 || st.Annotations[0].Subject != need[0].Pair || st.Annotations[0].Entry != h(t, rec) {
		t.Fatalf("annotations: %+v", st.Annotations)
	}
	if len(st.OwnerCards) != 1 || st.OwnerCards[0].Subject != need[0].Pair {
		t.Fatalf("owner cards: %+v", st.OwnerCards)
	}
	// Recorded once; credential-signed and malformed records are refused.
	dup := reanchorEntry(t, qa, 2, need[0], rec)
	if _, err := Apply(st, dup, allowAll{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second record: %v, want ErrConflict", err)
	}
	byCred := signed(t, ownerCred, 9, KindAnnotationReanchor, need[0], rec)
	if _, err := Apply(st, byCred, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("credential record: %v, want ErrNotAuthorized", err)
	}
	same := need[0]
	same.New = same.Old
	if _, err := Apply(st, reanchorEntry(t, qa, 3, same, rec), allowAll{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("old == new: %v, want ErrInvalidBody", err)
	}
	stranger := reanchorEntry(t, 0x7a, 1, need[0], rec)
	if _, err := Apply(st, stranger, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("unenrolled node record: %v, want ErrNotAuthorized", err)
	}
}

func TestG3Anchor_SheetPairNeitherUntilAnchored(t *testing.T) {
	g := genesisEntry(t)
	a := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-a", "node-a", "", spec(2, 0x54), 1), 0x53, g)
	b := bySheet(t, 2, KindSheetRecover, recoverBody(1, h(t, g), "cred-b", "node-b", "", spec(2, 0x55), 2), 0x53, g)
	log := []entry.Entry{g, a, b}
	set := flat(qa, qb, qc)
	weak := map[string][]AnchorCheckpoint{keyHex(qa): cps(one(a)), keyHex(qb): cps(one(b))}
	res := anchorOf(t, log, weak, set, nil)
	if !res.Groups[0].Recovery || res.Groups[0].Anchored != "" || !res.Ignored[h(t, a)] || !res.Ignored[h(t, b)] {
		t.Fatalf("unanchored sheet pair: %+v", res.Groups[0])
	}
	strong := map[string][]AnchorCheckpoint{keyHex(qa): cps(one(a)), keyHex(qb): cps(one(b)), keyHex(qc): cps(one(a))}
	res = anchorOf(t, log, strong, set, nil)
	if res.Groups[0].Anchored != h(t, a) || res.Ignored[h(t, a)] || !res.Ignored[h(t, b)] {
		t.Fatalf("anchored sheet pair: %+v", res.Groups[0])
	}
}

func TestG3Anchor_PartitionMajorityOverlap(t *testing.T) {
	log, a, b := pairLog(t)
	set := flat(qa, qb, qc, qd, qe)
	// {a,b,c} saw copy a first, {d,e} copy b; after healing everyone covers both.
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a), one(a, b)), keyHex(qb): cps(one(a), one(a, b)), keyHex(qc): cps(one(a), one(a, b)),
		keyHex(qd): cps(one(b), one(a, b)), keyHex(qe): cps(one(b), one(a, b)),
	}
	if res := anchorOf(t, log, set2(chains), set, nil); res.Groups[0].Anchored != h(t, a) {
		t.Fatalf("majority partition: %q", res.Groups[0].Anchored)
	}
	// The other way round, b wins; never both.
	chains[keyHex(qa)], chains[keyHex(qd)] = cps(one(b), one(a, b)), cps(one(b), one(a, b))
	chains[keyHex(qb)] = cps(one(b), one(a, b))
	if res := anchorOf(t, log, chains, set, nil); res.Groups[0].Anchored != h(t, b) {
		t.Fatalf("majority partition: %q", res.Groups[0].Anchored)
	}
}

// set2 copies a chain map (the test reuses and edits it).
func set2(m map[string][]AnchorCheckpoint) map[string][]AnchorCheckpoint {
	out := map[string][]AnchorCheckpoint{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestG3Anchor_SingleMemberKeepsGate2(t *testing.T) {
	log, a, b := pairLog(t)
	for _, heads := range [][][]string{{{h(t, a)}, {h(t, b)}}, {{h(t, a), h(t, b)}}, {{h(t, b)}}} {
		g2, err := Resolve(log, heads)
		if err != nil {
			t.Fatal(err)
		}
		var chain []AnchorCheckpoint
		for i, hs := range heads {
			chain = append(chain, AnchorCheckpoint{Seq: uint64(i + 1), Heads: hs})
		}
		g3 := anchorOf(t, log, map[string][]AnchorCheckpoint{keyHex(qa): chain}, flat(qa), nil)
		if g3.Groups[0].Anchored != g2.Groups[0].Anchored {
			t.Fatalf("single member: %q, Gate 2: %q", g3.Groups[0].Anchored, g2.Groups[0].Anchored)
		}
	}
}

func TestG3Anchor_QuorumEpochsFromState(t *testing.T) {
	base := quorumBase(t)
	ch := qChange(t, 5, []byte{qa}, []byte{qa, qb, qc}, base[3])
	ackA := qAck(t, qa, 2, ch, ch)
	ackB := qAck(t, qb, 1, ch, ackA)
	st := foldAll(t, append(append([]entry.Entry{}, base...), ch))
	ep := QuorumEpochs(st)
	if len(ep) != 2 || !sameSet(ep[0].Set, qa) || ep[0].Switch != "" || !ep[1].Joint || !sameSet(ep[1].Set, qa, qb, qc) {
		t.Fatalf("pending epochs: %+v", ep)
	}
	st = foldAll(t, append(append([]entry.Entry{}, base...), ch, ackA, ackB))
	ep = QuorumEpochs(st)
	if len(ep) != 2 || ep[1].Joint || ep[1].Switch != h(t, ackB) || !sameSet(ep[1].Set, qa, qb, qc) {
		t.Fatalf("switched epochs: %+v", ep)
	}
}

func TestG3Anchor_ThreeNodeAndRebuild(t *testing.T) {
	// D12: three shuffled arrivals and a rebuild give one hash with the
	// multi-node resolution, and the resolution does not depend on the order
	// the entries or chains arrive in.
	log, a, b := pairLog(t)
	c := create(t, 3, "agent-c", AccountAgent, RankAgent, a, b)
	log = append(log, c)
	chains := map[string][]AnchorCheckpoint{
		keyHex(qa): cps(one(a)), keyHex(qb): cps(one(a)), keyHex(qc): cps(one(b)),
	}
	res := anchorOf(t, log, chains, flat(qa, qb, qc), nil)
	rev := []entry.Entry{log[3], log[2], log[1], log[0]}
	res2 := anchorOf(t, rev, set2(chains), flat(qc, qb, qa), nil)
	if res.Groups[0].Anchored != res2.Groups[0].Anchored || res.Groups[0].Key != res2.Groups[0].Key {
		t.Fatal("resolution depends on arrival order")
	}
	newF := func() *Folder { return NewFolder(&Guard{Inner: allowAll{}, Res: res}) }
	want := foldtest.Determinism(t, log, newF)
	f := newF()
	for _, e := range log {
		_, _ = f.Add(e)
	}
	got, err := f.Rebuild().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("rebuild gave a different hash")
	}
	if st := f.State(); st.Principals["agent-a"] == nil || st.Principals["agent-b"] != nil {
		t.Fatal("anchored copy did not apply alone")
	}
}
