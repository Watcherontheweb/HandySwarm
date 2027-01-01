package fold_test

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// dupFold runs the determinism harness (three shuffled orders and a rebuild)
// with the duplicate guard and returns the folded state.
func dupFold(t *testing.T, log []entry.Entry, heads [][]string) (*State, *Resolution) {
	t.Helper()
	res, err := Resolve(log, heads)
	if err != nil {
		t.Fatal(err)
	}
	newF := func() *Folder { return NewFolder(&Guard{Inner: allowAll{}, Res: res}) }
	foldtest.Determinism(t, log, newF)
	f := newF()
	for _, e := range log {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return f.State(), res
}

func isRejected(st *State, t *testing.T, e entry.Entry) (string, bool) {
	r, ok := st.Rejected[h(t, e)]
	return r, ok
}

// pairOf returns two different owner entries with the same signer_seq.
func pairOf(t *testing.T, seq uint64, parents ...entry.Entry) (entry.Entry, entry.Entry) {
	a := create(t, seq, "agent-a", AccountAgent, RankAgent, parents...)
	b := create(t, seq, "agent-b", AccountAgent, RankAgent, parents...)
	return a, b
}

func faultFor(t *testing.T, seq uint64, b FaultDuplicateBody, parents ...entry.Entry) entry.Entry {
	return nodeSigned(t, seq, KindFaultDuplicate, b, parents...)
}

func TestG2FoldDup_AnchoredCopyAppliesAndFaultRecordedOnce(t *testing.T) {
	g := genesisEntry(t)
	a, b := pairOf(t, 2, g)
	log := []entry.Entry{g, a, b}
	res, err := Resolve(log, [][]string{{h(t, a)}, {h(t, b)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Groups) != 1 || res.Groups[0].Anchored != h(t, a) {
		t.Fatalf("groups: %+v", res.Groups)
	}
	need := NeededFaultRecords(log, res)
	if len(need) != 1 || need[0].Anchored != h(t, a) || need[0].SignerSeq != 2 || !sort.StringsAreSorted(need[0].Hashes) || len(need[0].Hashes) != 2 {
		t.Fatalf("fault records: %+v", need)
	}
	f := faultFor(t, 1, need[0], a, b)
	log = append(log, f)
	if again := NeededFaultRecords(log, res); len(again) != 0 {
		t.Fatalf("a recorded pair needs another record: %+v", again)
	}
	st, _ := dupFold(t, log, [][]string{{h(t, a)}, {h(t, b)}})
	if st.Principals["agent-a"] == nil || st.Principals["agent-b"] != nil {
		t.Fatal("the anchored copy applies and its rival does not")
	}
	if r, _ := isRejected(st, t, b); !strings.Contains(r, ErrDuplicateIgnored.Error()) {
		t.Fatalf("rival: %q", r)
	}
	if len(st.DuplicatePairs) != 1 || len(st.Frozen) != 1 {
		t.Fatalf("pair %v frozen %v", st.DuplicatePairs, st.Frozen)
	}
	// A second record of the same pair does not apply.
	dupRecord := faultFor(t, 2, need[0], f)
	st2, _ := dupFold(t, append(log, dupRecord), [][]string{{h(t, a)}, {h(t, b)}})
	if _, bad := isRejected(st2, t, dupRecord); !bad {
		t.Fatal("the same pair was recorded twice")
	}
	if h1, _ := st.Hash(); h1 == "" {
		t.Fatal("hash")
	}
}

func TestG2FoldDup_NeitherAnchoredNeitherApplies(t *testing.T) {
	g := genesisEntry(t)
	a, b := pairOf(t, 2, g)
	for name, heads := range map[string][][]string{
		"same checkpoint": {{h(t, a), h(t, b)}},
		"no checkpoint":   nil,
	} {
		st, res := dupFold(t, []entry.Entry{g, a, b}, heads)
		if res.Groups[0].Anchored != "" || st.Principals["agent-a"] != nil || st.Principals["agent-b"] != nil {
			t.Fatalf("%s: anchored %q", name, res.Groups[0].Anchored)
		}
	}
}

func TestG2FoldDup_FrozenSignerAndUnfreezeByUninvolvedPasskey(t *testing.T) {
	g := genesisEntry(t)
	add := signed(t, "cred-owner-2", 1, KindCredentialAdd, CredentialAddBody{
		Principal: ownerID, CredentialID: "cred-owner-2", PubCOSE: []byte{3}, Alg: -7, Device: "d2", AuthorPendingSeq: 1,
	}, g)
	ap := signed(t, ownerCred, 2, KindCredentialApprove, TargetBody{Target: h(t, add)}, add)
	a, b := pairOf(t, 3, ap)
	heads := [][]string{{h(t, a)}, {h(t, b)}}
	base := []entry.Entry{g, add, ap, a, b}
	res, _ := Resolve(base, heads)
	f := faultFor(t, 1, NeededFaultRecords(base, res)[0], a, b)
	base = append(base, f)

	next := create(t, 4, "agent-next", AccountAgent, RankAgent, f)
	st, _ := dupFold(t, append(append([]entry.Entry{}, base...), next), heads)
	if r, _ := isRejected(st, t, next); !strings.Contains(r, ErrSignerFrozen.Error()) {
		t.Fatalf("seq+1 after the duplicate: %q", r)
	}

	unfreeze := signed(t, "cred-owner-2", 2, KindSignerUnfreeze, UnfreezeBody{Signer: entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}}, f)
	after := create(t, 4, "agent-after", AccountAgent, RankAgent, unfreeze)
	st2, _ := dupFold(t, append(append([]entry.Entry{}, base...), unfreeze, after), heads)
	if _, bad := isRejected(st2, t, unfreeze); bad || st2.Principals["agent-after"] == nil {
		t.Fatalf("after unfreeze: %v", st2.Rejected)
	}
	if st2.Frozen["credential:"+ownerCred].UnfrozenIn != h(t, unfreeze) {
		t.Fatalf("freeze: %+v", st2.Frozen)
	}
	// The involved passkey cannot unfreeze itself.
	self := signed(t, ownerCred, 4, KindSignerUnfreeze, UnfreezeBody{Signer: entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}}, f)
	st3, _ := dupFold(t, append(append([]entry.Entry{}, base...), self), heads)
	if _, bad := isRejected(st3, t, self); !bad {
		t.Fatal("a frozen passkey unfroze itself")
	}
	// The sheet can unfreeze.
	bySheetUnfreeze := bySheet(t, 1, KindSignerUnfreeze, UnfreezeBody{Signer: entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}}, 0x53, f)
	st4, _ := dupFold(t, append(append([]entry.Entry{}, base...), bySheetUnfreeze), heads)
	if _, bad := isRejected(st4, t, bySheetUnfreeze); bad {
		t.Fatalf("sheet unfreeze: %v", st4.Rejected)
	}
}

func TestG2FoldDup_NodeKeyStaysFrozen(t *testing.T) {
	g := genesisEntry(t)
	o := signed(t, ownerCred, 2, KindOnboardingOffer, offerBody("offer-1", ownerID, 1, 2), g)
	u1 := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+1), o)
	u2 := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 2, "dev-2", issuedAt+1), o)
	heads := [][]string{{h(t, u1)}, {h(t, u2)}}
	base := []entry.Entry{g, o, u1, u2}
	res, _ := Resolve(base, heads)
	f := faultFor(t, 2, NeededFaultRecords(base, res)[0], u1, u2)
	unf := bySheet(t, 1, KindSignerUnfreeze, UnfreezeBody{Signer: entry.Signer{Kind: entry.SignerNode, ID: keyHex(0x4e)}}, 0x53, f)
	st, _ := dupFold(t, append(base, f, unf), heads)
	if _, bad := isRejected(st, t, f); bad {
		t.Fatalf("a frozen node still records faults: %s", st.Rejected[h(t, f)])
	}
	if _, bad := isRejected(st, t, unf); !bad {
		t.Fatal("a node key was unfrozen")
	}
}

func TestG2FoldDup_CheckpointFaultsAndQuarantine(t *testing.T) {
	g := genesisEntry(t)
	var log = []entry.Entry{g}
	prev := g
	for i, reason := range []string{"gap", "repeat", "fork"} {
		e := nodeSigned(t, uint64(i+1), KindFaultCheckpoint, CheckpointFaultBody{Node: keyHex(0x61), Reason: reason, Seq: uint64(3 + i)}, prev)
		log = append(log, e)
		prev = e
	}
	bad := nodeSigned(t, 4, KindFaultCheckpoint, CheckpointFaultBody{Node: keyHex(0x61), Reason: "late", Seq: 9}, prev)
	log = append(log, bad)
	st, _ := dupFold(t, log, nil)
	if len(st.CheckpointFaults) != 3 {
		t.Fatalf("faults: %+v", st.CheckpointFaults)
	}
	for _, f := range st.CheckpointFaults {
		if f.Node != keyHex(0x61) || f.RecordedIn == "" {
			t.Fatalf("fault: %+v", f)
		}
	}
	if _, refused := isRejected(st, t, bad); !refused {
		t.Fatal("an unknown fault reason was recorded")
	}
}

// A checkpoint fault quarantines the faulty node: entries it admits are
// refused while it is quarantined, and they stay refused for good: lifting the
// quarantine with the sheet only admits entries folded after the lift, in fold
// order, and a full rebuild gives the same answer. Nothing is applied
// retroactively.
func TestG2FoldDup_QuarantinedAdmissionsStayRefusedAfterUnquarantine(t *testing.T) {
	g := genesisEntry(t)
	en := enrol(t, 2, 0x61, TierShared, g)
	fault := nodeSigned(t, 1, KindFaultCheckpoint, CheckpointFaultBody{Node: keyHex(0x61), Reason: "fork", Seq: 5}, en)
	during := admittedBy(create(t, 3, "agent-during", AccountAgent, RankAgent, fault), 0x61, "n-1")
	lift := bySheet(t, 1, KindNodeUnquarantine, NodeUnquarantineBody{Node: keyHex(0x61)}, 0x53, during)
	after := admittedBy(create(t, 4, "agent-after", AccountAgent, RankAgent, lift), 0x61, "n-2")
	st, _ := dupFold(t, []entry.Entry{g, en, fault, during}, nil)
	if st.Nodes[keyHex(0x61)].Status != NodeQuarantined {
		t.Fatalf("node: %+v", st.Nodes[keyHex(0x61)])
	}
	if r, _ := isRejected(st, t, during); !strings.Contains(r, ErrAdmittedByQuarantinedNode.Error()) {
		t.Fatalf("while quarantined: %q", r)
	}
	refold, _ := dupFold(t, []entry.Entry{g, en, fault, during, lift, after}, nil)
	if refold.Nodes[keyHex(0x61)].Status != "" {
		t.Fatalf("node after lift: %+v", refold.Nodes[keyHex(0x61)])
	}
	if _, bad := isRejected(refold, t, after); bad || refold.Principals["agent-after"] == nil {
		t.Fatalf("after the lift: %v", refold.Rejected)
	}
	if _, bad := isRejected(refold, t, during); !bad {
		t.Fatal("an entry admitted while quarantined applied")
	}
	// A full rebuild from genesis keeps the refusal.
	f := NewFolder(allowAll{})
	for _, e := range []entry.Entry{g, en, fault, during, lift, after} {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	rebuilt := f.Rebuild()
	if r := rebuilt.Rejected[h(t, during)]; !strings.Contains(r, ErrAdmittedByQuarantinedNode.Error()) {
		t.Fatalf("after a rebuild: %q", r)
	}
	if rebuilt.Principals["agent-during"] != nil || rebuilt.Principals["agent-after"] == nil {
		t.Fatal("rebuild changed which entries apply")
	}
	// Only the sheet lifts a quarantine.
	byOwner := signed(t, ownerCred, 4, KindNodeUnquarantine, NodeUnquarantineBody{Node: keyHex(0x61)}, during)
	st3, _ := dupFold(t, []entry.Entry{g, en, fault, during, byOwner}, nil)
	if _, bad := isRejected(st3, t, byOwner); !bad {
		t.Fatal("a passkey lifted a quarantine")
	}
}

func TestG2FoldDup_SessionDuplicateEndsTheSession(t *testing.T) {
	g := genesisEntry(t)
	s1 := signed(t, ownerCred, 2, KindSessionRevoke, SessionRevokeBody{SessionID: "x-1"}, g)
	s2 := signed(t, ownerCred, 2, KindSessionRevoke, SessionRevokeBody{SessionID: "x-2"}, g)
	s1.Signer = entry.Signer{Kind: entry.SignerSession, ID: "sess-1"}
	s2.Signer = entry.Signer{Kind: entry.SignerSession, ID: "sess-1"}
	base := []entry.Entry{g, s1, s2}
	res, _ := Resolve(base, nil)
	f := faultFor(t, 1, NeededFaultRecords(base, res)[0], s1, s2)
	st, _ := dupFold(t, append(base, f), nil)
	if !SessionRevoked(st, ownerID, "sess-1", 0) {
		t.Fatal("a duplicate session key entry must end the session")
	}
}

func TestG2FoldDup_SheetEntryAppliesWhileAPasskeyIsFrozen(t *testing.T) {
	g := genesisEntry(t)
	a, b := pairOf(t, 2, g)
	heads := [][]string{{h(t, a)}, {h(t, b)}}
	base := []entry.Entry{g, a, b}
	res, _ := Resolve(base, heads)
	f := faultFor(t, 1, NeededFaultRecords(base, res)[0], a, b)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, f)
	st, _ := dupFold(t, append(base, f, rec), heads)
	if _, bad := isRejected(st, t, rec); bad || st.Credentials["cred-rec"] == nil {
		t.Fatalf("sheet recovery while frozen: %v", st.Rejected)
	}
}

func TestG2FoldDup_SheetRecoverPairAppliesOnlyOnceAnchored(t *testing.T) {
	g := genesisEntry(t)
	a := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-a", "node-a", "", spec(2, 0x54), 1), 0x53, g)
	b := bySheet(t, 2, KindSheetRecover, recoverBody(1, h(t, g), "cred-b", "node-b", "", spec(2, 0x55), 2), 0x53, g)
	st, res := dupFold(t, []entry.Entry{g, a, b}, nil)
	if len(res.Groups) != 1 || st.Credentials["cred-a"] != nil || st.Credentials["cred-b"] != nil {
		t.Fatalf("unanchored recovery pair: groups %+v", res.Groups)
	}
	st2, _ := dupFold(t, []entry.Entry{g, a, b}, [][]string{{h(t, b)}})
	if st2.Credentials["cred-b"] == nil || st2.Credentials["cred-a"] != nil {
		t.Fatal("the anchored recovery applies, its rival does not")
	}
}

func TestG2FoldDup_ThirdUnsolicitedCopyIsDropped(t *testing.T) {
	g := genesisEntry(t)
	a, b := pairOf(t, 2, g)
	c := create(t, 2, "agent-c", AccountAgent, RankAgent, g)
	log := []entry.Entry{g, a, b, c}
	res, err := Resolve(log, [][]string{{h(t, a)}, {h(t, b)}})
	if err != nil {
		t.Fatal(err)
	}
	kept, dropped := KeepStored(log, res)
	if dropped != 1 || len(kept) != 3 {
		t.Fatalf("kept %d dropped %d", len(kept), dropped)
	}
	for _, e := range kept {
		if h(t, e) == h(t, c) {
			t.Fatal("the unsolicited third copy was kept")
		}
	}
	// A copy a checkpoint refers to is always kept.
	res2, _ := Resolve(log, [][]string{{h(t, a)}, {h(t, b)}, {h(t, c)}})
	if _, dropped := KeepStored(log, res2); dropped != 0 {
		t.Fatal("a copy referenced by a checkpoint was dropped")
	}
	st, _ := dupFold(t, log, [][]string{{h(t, a)}, {h(t, b)}})
	if st.Principals["agent-a"] == nil || st.Principals["agent-b"] != nil || st.Principals["agent-c"] != nil {
		t.Fatal("only the anchored copy applies")
	}
}

func TestG2FoldDup_GuardPassesThroughTheInnerVerifier(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "agent-x", AccountAgent, RankAgent, g)
	res, _ := Resolve([]entry.Entry{g, p}, nil)
	st, err := Fold([]entry.Entry{g}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	gd := &Guard{Inner: refuseSome{h(t, p): true}, Res: res}
	if _, err := Apply(st, p, gd); !errors.Is(err, errFakeSig) {
		t.Fatalf("inner verifier: %v", err)
	}
}
