package fold

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-31 tests: peer approval of pending changes. The household is the G3-30
// one (ipState: multi-user household template, people seeded at genesis):
//
//	owner-1 -> adult-a -> adult-x1, adult-x2; owner-1 -> co-1 -> adult-z
//	admin-1 (root) -> adult-c; imp-1 (imported root)
//
// Every approval carries a client record from a registered device.

// ppSigned attaches a client record from dev (personal to principal) to e.
func ppSigned(t *testing.T, e entry.Entry, dev, principal string) entry.Entry {
	t.Helper()
	tier := devTierPersonal
	if principal == "" {
		tier = devTierShared
	}
	if err := SignClientRecord(&e, ClientRecord{ClientNode: dev, Tier: tier, Principal: principal}, gtDeviceKey(t, dev)); err != nil {
		t.Fatal(err)
	}
	return e
}

// ppApprove is peer.approve of pending by who (credential cred-<who>) from dev.
func ppApprove(t *testing.T, who string, seq uint64, pending entry.Entry, dev string, parents ...entry.Entry) entry.Entry {
	cred := "cred-" + who
	if who == gtOwner {
		cred = "cred-owner-p"
	}
	e := rvE(t, cred, seq, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, pending)}, parents...)
	return ppSigned(t, e, dev, who)
}

func ppDev(who string) string {
	if who == gtOwner {
		return "dev-owner"
	}
	return "dev-" + who
}

// ppCredAdd is a pending passkey of who (signed by the new credential).
func ppCredAdd(t *testing.T, who, cred string, seq uint64, parents ...entry.Entry) entry.Entry {
	return rvE(t, cred, 1, KindCredentialAdd, CredentialAddBody{Principal: who, CredentialID: cred, PubCOSE: []byte{3, 3}, Alg: -7, Device: "dev-" + who, AuthorPendingSeq: seq}, parents...)
}

func ppApply(t *testing.T, st *State, e entry.Entry) error {
	t.Helper()
	_, err := Apply(st, e, allowAllVerifier{})
	return err
}

func ppMust(t *testing.T, st *State, es ...entry.Entry) {
	t.Helper()
	for _, e := range es {
		if err := ppApply(t, st, e); err != nil {
			t.Fatalf("%s: %v", e.Kind, err)
		}
	}
}

func TestG3PeerApprove_IndependentEqualRankApproves(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add))
	if c := st.Credentials["cred-x1b"]; c == nil || c.Status != CredActive {
		t.Fatalf("credential after peer approval: %+v", c)
	}
	if p := st.Pending[gtHash(t, add)]; p.Status != PendingApproved {
		t.Fatalf("pending: %+v", p)
	}
	// The Gate 2 credential.approve by another person takes the same path.
	st2, _ := ipState(t)
	ap := ppSigned(t, rvE(t, "cred-adult-c", 1, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add), ppDev("adult-c"), "adult-c")
	ppMust(t, st2, add, ap)
	if c := st2.Credentials["cred-x1b"]; c == nil || c.Status != CredActive {
		t.Fatalf("credential.approve by a peer: %+v", c)
	}
}

func TestG3PeerApprove_SubjectNeverApproves(t *testing.T) {
	st, log := ipState(t)
	// admin-1 proposes promoting adult-c (its creation) to admin.
	pr := rkRank(t, "cred-admin-1", 1, "adult-c", RankAdmin, log[1])
	ppMust(t, st, pr)
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, pr, ppDev("adult-c"), pr)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("subject approves: %v, want ErrNotAuthorized", err)
	}
	// The author does not approve its own change while a peer is eligible.
	if err := ppApply(t, st, ppApprove(t, "admin-1", 2, pr, ppDev("admin-1"), pr)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("author approves: %v, want ErrNotAuthorized", err)
	}
}

func TestG3PeerApprove_LowerRankRefused(t *testing.T) {
	st, log := ipState(t)
	pr := rkRank(t, "cred-admin-1", 1, "adult-c", RankAdmin, log[1])
	ppMust(t, st, pr)
	if err := ppApply(t, st, ppApprove(t, "imp-1", 1, pr, ppDev("imp-1"), pr)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("adult approves an admin's change: %v, want ErrNotAuthorized", err)
	}
	// The owner (independent of admin-1, rank above) approves: the rank changes.
	ppMust(t, st, ppApprove(t, gtOwner, 1, pr, ppDev(gtOwner), pr))
	if st.Principals["adult-c"].Rank != RankAdmin {
		t.Fatalf("rank after approval: %s", st.Principals["adult-c"].Rank)
	}
}

func TestG3PeerApprove_PuppetApprovalOfCreatorVoid(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-a", "cred-a2", 1, log[1])
	ppMust(t, st, add)
	for _, who := range []string{"adult-x1", "adult-x2", "adult-z"} {
		if err := ppApply(t, st, ppApprove(t, who, 1, add, ppDev(who), add)); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("%s (same component) approves: %v, want ErrNotAuthorized", who, err)
		}
	}
	if st.Credentials["cred-a2"].Status != CredPending {
		t.Fatal("a puppet's approval took effect")
	}
}

func TestG3PeerApprove_FromAuthorsDeviceVoid(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	e := ppSigned(t, rvE(t, "cred-adult-c", 1, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, add)}, add), ppDev("adult-x1"), "adult-x1")
	if err := ppApply(t, st, e); err == nil {
		t.Fatal("approval from the author's device applied")
	}
	if st.Credentials["cred-x1b"].Status != CredPending {
		t.Fatal("credential activated")
	}
}

func TestG3PeerApprove_FromSharedDeviceVoid(t *testing.T) {
	st, log := ipState(t)
	st.Devices["dev-shared"] = &Device{ID: "dev-shared", Node: "dev-shared", Tier: devTierShared, RegisteredIn: st.Genesis}
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, add, "dev-shared", add)); err == nil {
		t.Fatal("approval from a shared device applied")
	}
	// No client record at all is refused too.
	bare := rvE(t, "cred-adult-c", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, add)}, add)
	if err := ppApply(t, st, bare); !errors.Is(err, ErrUnregisteredDevice) {
		t.Fatalf("approval without a client record: %v", err)
	}
}

func TestG3PeerApprove_PendingCredentialCannotApprove(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	c2 := ppCredAdd(t, "adult-c", "cred-c2", 1, log[1])
	ppMust(t, st, add, c2)
	e := ppSigned(t, rvE(t, "cred-c2", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, add)}, add, c2), ppDev("adult-c"), "adult-c")
	if err := ppApply(t, st, e); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("pending credential approves: %v, want ErrNotAuthorized", err)
	}
}

func TestG3PeerApprove_ObjectionBlocksOnlyIfStrictlyHigher(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	// admin-1 (admin) objects: an adult's approval is blocked.
	obj := ppSigned(t, rvE(t, "cred-admin-1", 1, KindChangeObjection, ObjectionBody{Pending: gtHash(t, add)}, add), ppDev("admin-1"), "admin-1")
	ppMust(t, st, obj)
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), obj)); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval below the objector: %v, want ErrConflict", err)
	}
	// An objection by an equal rank does not block.
	st2, _ := ipState(t)
	obj2 := ppSigned(t, rvE(t, "cred-imp-1", 1, KindChangeObjection, ObjectionBody{Pending: gtHash(t, add)}, add), ppDev("imp-1"), "imp-1")
	ppMust(t, st2, add, obj2, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), obj2))
	if st2.Credentials["cred-x1b"].Status != CredActive {
		t.Fatal("equal-rank objection blocked the approval")
	}
	// The objection itself changes nothing and needs an eligible objector.
	st3, _ := ipState(t)
	ppMust(t, st3, add)
	self := ppSigned(t, rvE(t, "cred-adult-a", 1, KindChangeObjection, ObjectionBody{Pending: gtHash(t, add)}, add), ppDev("adult-a"), "adult-a")
	if err := ppApply(t, st3, self); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("objection by a dependent person: %v, want ErrNotAuthorized", err)
	}
}

func TestG3PeerApprove_NoEligibleApproverAppliesWithNotice(t *testing.T) {
	// Only the owner and its creation adult-a: nobody is independent of adult-a.
	log := rkLog(t, TemplateHousehold)
	on := gtHash(t, log[1])
	st := rvApply(t, log, func(st *State) {
		g := st.Genesis
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		st.Principals["adult-a"] = &Principal{ID: "adult-a", AccountType: AccountHuman, Rank: RankAdult, CreatedBy: gtOwner, CreatedIn: on}
		st.CreatedBy["adult-a"] = gtOwner
		st.Devices["dev-adult-a"] = &Device{ID: "dev-adult-a", Node: "dev-adult-a", Principal: "adult-a", Tier: devTierPersonal, RegisteredIn: g}
		st.Credentials["cred-adult-a"] = &Credential{ID: "cred-adult-a", Principal: "adult-a", Alg: -7, Device: "dev-adult-a", Status: CredActive, AddedBy: g, ActivatedBy: g}
	})
	cr := rvCreateRank(t, 1, "adult-n", AccountHuman, RankAdult, log[1])
	cr.Signer.ID = "cred-adult-a"
	evs, err := Apply(st, cr, allowAllVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Principals["adult-n"] == nil {
		t.Fatal("no eligible approver: the creation did not apply at once")
	}
	notice := false
	for _, ev := range evs {
		notice = notice || ev.Kind == EventSoloApplied
	}
	if !notice {
		t.Fatalf("no notice: %+v", evs)
	}
	// With an eligible approver (the G3-30 household) it is pending instead.
	st2, log2 := ipState(t)
	cr2 := rvCreateRank(t, 1, "adult-n", AccountHuman, RankAdult, log2[1])
	cr2.Signer.ID = "cred-adult-a"
	ppMust(t, st2, cr2)
	if st2.Principals["adult-n"] != nil || st2.Pending[gtHash(t, cr2)] == nil {
		t.Fatal("creation applied without the eligible peer")
	}
}

func TestG3PeerApprove_ModeSwitchSelfApprovedWithoutPeers(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	st := rvApply(t, log, func(st *State) {
		g := st.Genesis
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		st.Devices["dev-owner"] = &Device{ID: "dev-owner", Node: "dev-owner", Principal: gtOwner, Tier: devTierPersonal, RegisteredIn: g}
		st.Credentials["cred-owner-p"] = &Credential{ID: "cred-owner-p", Principal: gtOwner, Alg: -7, Device: "dev-owner", Status: CredActive, AddedBy: g, ActivatedBy: g}
	})
	off := mdSwitch(t, 3, ModeSolo, "", log[1])
	ppMust(t, st, off)
	if st.Mode == ModeSolo {
		t.Fatal("switch off applied before approval")
	}
	ppMust(t, st, ppApprove(t, gtOwner, 1, off, ppDev(gtOwner), off))
	if st.Mode != ModeSolo {
		t.Fatalf("mode %q after the owner's own approval with no peer", st.Mode)
	}
}

func TestG3PeerApprove_ConcurrentCleanupWins(t *testing.T) {
	_, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	wd := rvE(t, "cred-adult-x1", 1, KindPendingWithdraw, TargetBody{Target: gtHash(t, add)}, add)
	ap := ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add)
	cr := rvCreateRank(t, 1, "adult-n", AccountHuman, RankAdult, log[1])
	cr.Signer.ID = "cred-adult-a"
	wd2 := rvE(t, "cred-adult-a", 2, KindPendingWithdraw, TargetBody{Target: gtHash(t, cr)}, cr)
	ap2 := ppApprove(t, "adult-c", 2, cr, ppDev("adult-c"), cr)
	var hashes []string
	var dumps []string
	for _, order := range [][]entry.Entry{{add, wd, ap, cr, wd2, ap2}, {add, ap, wd, cr, ap2, wd2}} {
		st, _ := ipState(t)
		for _, e := range order {
			_ = ppApply(t, st, e)
		}
		if c := st.Credentials["cred-x1b"]; c.Status == CredActive {
			t.Fatal("approval concurrent with a withdrawal took effect")
		}
		if st.Principals["adult-n"] != nil {
			t.Fatal("creation approved concurrently with its withdrawal exists")
		}
		if st.Pending[gtHash(t, add)].Status != PendingWithdrawn || st.Pending[gtHash(t, cr)].Status != PendingWithdrawn {
			t.Fatal("withdrawal did not win")
		}
		h, _ := st.Hash()
		hashes = append(hashes, h)
		js, _ := json.Marshal(st)
		dumps = append(dumps, string(js))
	}
	if hashes[0] != hashes[1] {
		a, b := dumps[0], dumps[1]
		i := 0
		for i < len(a) && i < len(b) && a[i] == b[i] {
			i++
		}
		lo := i - 200
		if lo < 0 {
			lo = 0
		}
		t.Fatalf("the two orders differ at: %s VS %s", a[lo:min(i+100, len(a))], b[lo:min(i+100, len(b))])
	}
	// A cleanup in the approval's causal past: the approval is refused.
	st, _ := ipState(t)
	ppMust(t, st, add, wd)
	if err := ppApply(t, st, ppApprove(t, "adult-c", 2, add, ppDev("adult-c"), wd)); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval after a withdrawal: %v, want ErrConflict", err)
	}
}

func TestG3PeerApprove_ConcurrentCleanupWinsRankChange(t *testing.T) {
	_, log := ipState(t)
	pr := rkRank(t, "cred-admin-1", 1, "adult-c", RankAdmin, log[1])
	ap := ppApprove(t, gtOwner, 1, pr, ppDev(gtOwner), pr)
	wd := rvE(t, "cred-admin-1", 2, KindPendingWithdraw, TargetBody{Target: gtHash(t, pr)}, pr)
	var hashes []string
	for _, order := range [][]entry.Entry{{pr, ap, wd}, {pr, wd, ap}} {
		st, _ := ipState(t)
		before, _ := json.Marshal([]any{st.Principals["adult-c"], st.Ranks, st.Tenure})
		for _, e := range order {
			_ = ppApply(t, st, e)
		}
		after, _ := json.Marshal([]any{st.Principals["adult-c"], st.Ranks, st.Tenure})
		if string(before) != string(after) || st.Pending[gtHash(t, pr)].Status != PendingWithdrawn {
			t.Fatalf("rank change approved concurrently with its withdrawal: %s -> %s", before, after)
		}
		h, _ := st.Hash()
		hashes = append(hashes, h)
	}
	if hashes[0] != hashes[1] {
		t.Fatal("the two orders differ")
	}
}

func TestG3PeerApprove_CleanupOnlyByWithdrawSupersedeCap(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	// Nothing but withdrawal, supersession or the cap ends it: many later
	// entries leave it open, and a cleanup of an open change is refused.
	prev := add
	for i := 0; i < 5; i++ {
		x := rvCreate(t, "cred-owner", uint64(3+i), "agent-"+string(rune('a'+i)), prev)
		ppMust(t, st, x)
		prev = x
	}
	if st.Pending[gtHash(t, add)].Status != PendingOpen {
		t.Fatal("pending change ended by unrelated entries")
	}
	cl := rvE(t, "cred-adult-x1", 1, KindPendingCleanup, TargetBody{Target: gtHash(t, add)}, prev)
	if err := ppApply(t, st, cl); !errors.Is(err, ErrConflict) {
		t.Fatalf("cleanup of an open change: %v, want ErrConflict", err)
	}
	// Supersession ends it.
	add2 := ppCredAdd(t, "adult-x1", "cred-x1c", 2, prev)
	sup := rvE(t, "cred-adult-x1", 2, KindPendingSupersede, SupersedeBody{Old: gtHash(t, add), New: gtHash(t, add2)}, add2)
	ppMust(t, st, add2, sup)
	if st.Pending[gtHash(t, add)].Status != PendingSuperseded {
		t.Fatal("supersession did not end the change")
	}
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), sup)); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval of a superseded change: %v, want ErrConflict", err)
	}
}

func TestG3PeerApprove_CapOrderAuthorPendingSeqThenHash(t *testing.T) {
	st, log := ipState(t)
	st.Policy.PendingCap = 2
	a3 := ppCredAdd(t, "adult-x1", "cred-p3", 3, log[1])
	a1 := ppCredAdd(t, "adult-x1", "cred-p1", 1, log[1])
	a2 := ppCredAdd(t, "adult-x1", "cred-p2", 2, log[1])
	ppMust(t, st, a3, a1, a2)
	if st.Pending[gtHash(t, a1)].Status != PendingDropped || st.Pending[gtHash(t, a2)].Status != PendingOpen || st.Pending[gtHash(t, a3)].Status != PendingOpen {
		t.Fatal("the cap did not drop the lowest author_pending_seq")
	}
	// Equal seqs: the lower entry hash goes first.
	st2, _ := ipState(t)
	st2.Policy.PendingCap = 1
	b1 := ppCredAdd(t, "adult-x1", "cred-q1", 5, log[1])
	b2 := ppCredAdd(t, "adult-x1", "cred-q2", 5, log[1])
	ppMust(t, st2, b1, b2)
	lo, hi := b1, b2
	if gtHash(t, b2) < gtHash(t, b1) {
		lo, hi = b2, b1
	}
	if st2.Pending[gtHash(t, lo)].Status != PendingDropped || st2.Pending[gtHash(t, hi)].Status != PendingOpen {
		t.Fatal("equal seqs not ordered by entry hash")
	}
}

func TestG3PeerApprove_CreationApproverOutsideComponent(t *testing.T) {
	st, log := ipState(t)
	cr := rvCreateRank(t, 1, "adult-n", AccountHuman, RankAdult, log[1])
	cr.Signer.ID = "cred-adult-a"
	ppMust(t, st, cr)
	// The owner created adult-a and outranks it, but a creation's approver
	// must be outside the author's component.
	if err := ppApply(t, st, ppApprove(t, gtOwner, 1, cr, ppDev(gtOwner), cr)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("approver inside the component: %v, want ErrNotAuthorized", err)
	}
	ap := ppApprove(t, "adult-c", 1, cr, ppDev("adult-c"), cr)
	ppMust(t, st, ap)
	p := st.Principals["adult-n"]
	if p == nil || p.CreatedBy != "adult-a" || p.CreatedIn != gtHash(t, ap) {
		t.Fatalf("created principal: %+v", p)
	}
	// Outside the creation the creator override still lets the owner approve
	// for its creation.
	add := ppCredAdd(t, "adult-a", "cred-a2", 1, log[1])
	ppMust(t, st, add, ppApprove(t, gtOwner, 2, add, ppDev(gtOwner), add))
	if st.Credentials["cred-a2"].Status != CredActive {
		t.Fatal("creator override refused")
	}
}

func TestG3PeerApprove_TrustedNodeEnrolPending(t *testing.T) {
	st, log := ipState(t)
	en := rvE(t, "cred-adult-a", 1, KindNodeEnrol, NodeEnrolBody{Key: gtHexKey(t, "node-m"), Tier: TierTrusted}, log[1])
	ppMust(t, st, en)
	if st.Nodes[gtHexKey(t, "node-m")] != nil {
		t.Fatal("trusted node enrolled before approval")
	}
	ap := ppApprove(t, "adult-c", 1, en, ppDev("adult-c"), en)
	ppMust(t, st, ap)
	if n := st.Nodes[gtHexKey(t, "node-m")]; n == nil || n.EnrolledBy != "adult-a" || n.EnrolledIn != gtHash(t, ap) {
		t.Fatalf("node after approval: %+v", n)
	}
}

func TestG3PeerApprove_NoElapsedTimeApproves(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	prev := add
	for i := 0; i < 20; i++ {
		x := rvCreate(t, "cred-owner", uint64(3+i), "agent-t"+string(rune('a'+i)), prev)
		ppMust(t, st, x)
		prev = x
	}
	if st.Pending[gtHash(t, add)].Status != PendingOpen || st.Credentials["cred-x1b"].Status != CredPending {
		t.Fatal("a pending change became effective without approval")
	}
	for _, f := range []string{"peerapprove.go", "credentials.go", "core_kinds.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"\"time\"", "time.", "rand."} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
}

func TestG3PeerApprove_ThreeNode(t *testing.T) {
	_, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ap := ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add)
	cr := rvCreateRank(t, 1, "adult-n", AccountHuman, RankAdult, log[1])
	cr.Signer.ID = "cred-adult-a"
	ap2 := ppApprove(t, "adult-c", 2, cr, ppDev("adult-c"), cr, ap)
	wd := rvE(t, "cred-adult-a", 2, KindPendingWithdraw, TargetBody{Target: gtHash(t, cr)}, cr)
	pr := rkRank(t, "cred-admin-1", 1, "adult-c", RankAdmin, log[1])
	ap3 := ppApprove(t, gtOwner, 1, pr, ppDev(gtOwner), pr)
	// Three arrival orders (the seeded household does not survive a Folder
	// rebuild, the D26 pattern, so each node applies its order directly).
	orders := [][]entry.Entry{
		{add, ap, cr, ap2, wd, pr, ap3},
		{pr, ap3, cr, wd, add, ap, ap2},
		{cr, add, pr, ap, wd, ap3, ap2},
	}
	var want string
	for k, order := range orders {
		st, _ := ipState(t)
		for _, e := range order {
			_ = ppApply(t, st, e)
		}
		if st.Credentials["cred-x1b"].Status != CredActive || st.Principals["adult-n"] != nil || st.Principals["adult-c"].Rank != RankAdmin {
			t.Fatalf("node %d: outcome differs", k)
		}
		h, _ := st.Hash()
		if k == 0 {
			want = h
		} else if h != want {
			t.Fatalf("node %d: fold state hash differs", k)
		}
	}
}

func ppRegister(t *testing.T, who string, seq uint64, node string, parents ...entry.Entry) entry.Entry {
	return rvE(t, "cred-"+who, seq, KindDeviceRegister, DeviceRegisterBody{Node: node, Tag: devTierPersonal, Principal: who}, parents...)
}

// G3-31c: two concurrent personal registrations of one node by different
// people resolve identically on every node: the smaller entry hash wins and
// the other applies with no effect.
func TestG3PeerApprove_PersonalToOnePrincipalAcrossNodes(t *testing.T) {
	_, log := ipState(t)
	ra := ppRegister(t, "adult-a", 1, "node-q", log[1])
	rc := ppRegister(t, "adult-c", 1, "node-q", log[1])
	win, lose := "adult-a", "adult-c"
	if gtHash(t, rc) < gtHash(t, ra) {
		win, lose = lose, win
	}
	var want string
	for i, order := range [][]entry.Entry{{ra, rc}, {rc, ra}} {
		st, _ := ipState(t)
		for _, e := range order {
			if err := ppApply(t, st, e); err != nil {
				t.Fatalf("order %d: concurrent registration refused: %v", i, err)
			}
		}
		holders := 0
		for _, d := range st.Devices {
			if d.Node == "node-q" && d.Tier == devTierPersonal {
				holders++
				if d.Principal != win {
					t.Fatalf("order %d: node personal to %s, want %s", i, d.Principal, win)
				}
			}
		}
		if holders != 1 {
			t.Fatalf("order %d: %d personal holders of node-q", i, holders)
		}
		h, _ := st.Hash()
		if i == 0 {
			want = h
		} else if h != want {
			t.Fatal("the two orders fold to different states")
		}
	}
	// A registration that has the other in its causal past is refused.
	st, _ := ipState(t)
	first := ppRegister(t, win, 1, "node-q", log[1])
	ppMust(t, st, first)
	if err := ppApply(t, st, ppRegister(t, lose, 2, "node-q", first)); !errors.Is(err, ErrConflict) {
		t.Fatalf("sequential second personal registration: %v, want ErrConflict", err)
	}
}

func ppTierSet(t *testing.T, who string, seq uint64, dev, tier string, parents ...entry.Entry) entry.Entry {
	e := rvE(t, "cred-"+who, seq, KindDeviceTierSet, DeviceTierSetBody{Device: dev, Tier: tier}, parents...)
	return e
}

func TestG3PeerApprove_TierOfAnotherPersonsDevicePending(t *testing.T) {
	st, log := ipState(t)
	ts := ppTierSet(t, "admin-1", 1, "dev-adult-c", devTierShared, log[1])
	ppMust(t, st, ts)
	if d := st.Devices["dev-adult-c"]; d.Tier != devTierPersonal {
		t.Fatal("tier changed before approval")
	}
	if p := st.Pending[gtHash(t, ts)]; p == nil || p.Status != PendingOpen || p.Kind != KindDeviceTierSet || p.Subject != "dev-adult-c" {
		t.Fatalf("pending: %+v", p)
	}
	// The device's owner is the subject and never approves.
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, ts, ppDev("adult-c"), ts)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("subject approves: %v", err)
	}
	ap := ppApprove(t, "co-1", 1, ts, ppDev("co-1"), ts)
	ppMust(t, st, ap)
	if d := st.Devices["dev-adult-c"]; d.Tier != devTierShared || d.PromotedIn != gtHash(t, ap) {
		t.Fatalf("device after approval: %+v", d)
	}
	// One's own device still changes at once.
	own := ppTierSet(t, "adult-a", 1, "dev-adult-a", devTierShared, log[1])
	ppMust(t, st, own)
	if st.Devices["dev-adult-a"].Tier != devTierShared || st.Pending[gtHash(t, own)] != nil {
		t.Fatal("own tier change should apply at once")
	}
	// Solo mode keeps the Gate 2 refusal.
	g := gtGenesis(t)
	solo := rvApply(t, []entry.Entry{g}, func(st *State) {
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), st.Genesis, st.pos[st.Genesis]) }()
		st.Devices["dev-x"] = &Device{ID: "dev-x", Node: "dev-x", Principal: "someone", Tier: devTierPersonal}
	})
	if err := ppApply(t, solo, ppTierSet(t, "owner", 2, "dev-x", devTierShared, g)); !errors.Is(err, ErrNotInGate2) {
		t.Fatalf("solo: %v, want ErrNotInGate2", err)
	}
}

func TestG3PeerApprove_TierChangeConcurrentCleanupWins(t *testing.T) {
	_, log := ipState(t)
	ts := ppTierSet(t, "admin-1", 1, "dev-adult-c", devTierShared, log[1])
	wd := rvE(t, "cred-admin-1", 2, KindPendingWithdraw, TargetBody{Target: gtHash(t, ts)}, ts)
	ap := ppApprove(t, "co-1", 1, ts, ppDev("co-1"), ts)
	var want string
	for i, order := range [][]entry.Entry{{ts, wd, ap}, {ts, ap, wd}} {
		st, _ := ipState(t)
		for _, e := range order {
			_, _ = Apply(st, e, allowAllVerifier{})
		}
		if d := st.Devices["dev-adult-c"]; d.Tier != devTierPersonal || d.PromotedIn != "" {
			t.Fatalf("order %d: withdrawn tier change in force: %+v", i, d)
		}
		if n := st.Nodes["dev-adult-c"]; n != nil && n.Tier == nodeTierShared {
			t.Fatalf("order %d: node left shared", i)
		}
		h, _ := st.Hash()
		if i == 0 {
			want = h
		} else if h != want {
			t.Fatal("orders differ")
		}
	}
}

func TestG3PeerApprove_FromMinorUsedDeviceVoid(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	e := rvE(t, "cred-adult-c", 1, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, add)}, add)
	if err := SignClientRecord(&e, ClientRecord{ClientNode: ppDev("adult-c"), Tier: TagMinorUsed, Principal: "adult-c"}, gtDeviceKey(t, ppDev("adult-c"))); err != nil {
		t.Fatal(err)
	}
	if err := ppApply(t, st, e); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("approval countersigned at minor_used: %v, want ErrNotAuthorized", err)
	}
	// A device tagged minor_used in the registry is void too.
	st2, _ := ipState(t)
	ppMust(t, st2, add)
	st2.Devices[ppDev("adult-c")].Tag = TagMinorUsed
	if err := ppApply(t, st2, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("approval from a minor-used device: %v, want ErrNotAuthorized", err)
	}
	if st.Credentials["cred-x1b"].Status != CredPending || st2.Credentials["cred-x1b"].Status != CredPending {
		t.Fatal("void approval took effect")
	}
}

// G3-31b: quorum.change in multi-user mode is a pending change approved by
// a peer (the ErrNotInGate2 refusal is gone).

// q31State is the multi-user household of ipState plus a trusted node-b and,
// with peer, a co-owner (co-2) independent of the owner who may approve.
func q31State(t *testing.T, peer bool) (*State, []entry.Entry) {
	t.Helper()
	log := rkLog(t, TemplateHousehold)
	on := gtHash(t, log[1])
	st := rvApply(t, log, func(st *State) {
		ipSeed(on)(st)
		g := st.Genesis
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		kb := gtHexKey(t, gtNodeB)
		st.Nodes[kb] = &Node{Key: kb, Tier: TierTrusted, EnrolledBy: gtOwner, EnrolledIn: g}
		if peer {
			st.Principals["co-2"] = &Principal{ID: "co-2", AccountType: AccountHuman, Rank: RankCoOwner, CreatedIn: on}
			st.Devices["dev-co-2"] = &Device{ID: "dev-co-2", Node: "dev-co-2", Principal: "co-2", Tier: devTierPersonal, RegisteredIn: g}
			st.Credentials["cred-co-2"] = &Credential{ID: "cred-co-2", Principal: "co-2", Alg: -7, Device: "dev-co-2", Status: CredActive, AddedBy: g, ActivatedBy: g}
		}
	})
	return st, log
}

func q31Change(t *testing.T, seq uint64, parents ...entry.Entry) entry.Entry {
	return rvE(t, "cred-owner", seq, KindQuorumChange, QuorumChangeBody{Old: []string{gtHexKey(t, gtNodeA)}, New: []string{gtHexKey(t, gtNodeA), gtHexKey(t, gtNodeB)}}, parents...)
}

func TestG3Quorum_MultiNeedsPeerApproval(t *testing.T) {
	st, log := q31State(t, true)
	ch := q31Change(t, 3, log[1])
	evs, err := Apply(st, ch, allowAllVerifier{})
	if err != nil {
		t.Fatalf("multi-mode quorum.change: %v", err)
	}
	if st.QuorumChange != nil {
		t.Fatal("quorum change in force before peer approval")
	}
	if p := st.Pending[gtHash(t, ch)]; p == nil || p.Status != PendingOpen || p.Kind != KindQuorumChange {
		t.Fatalf("pending: %+v (events %+v)", p, evs)
	}
	// An ack before approval is refused: nothing is pending at the quorum.
	if _, err := Apply(st, rvNode(t, gtNodeA, 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ch), allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("ack before approval: %v, want ErrConflict", err)
	}
	// An adult ranks below the owner: not eligible. The owner (author) neither.
	if err := ppApply(t, st, ppApprove(t, "adult-c", 1, ch, ppDev("adult-c"), ch)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("adult approves the owner's quorum change: %v", err)
	}
	if err := ppApply(t, st, ppApprove(t, gtOwner, 1, ch, ppDev(gtOwner), ch)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("owner self-approves with an eligible peer: %v", err)
	}
	ap := ppApprove(t, "co-2", 1, ch, ppDev("co-2"), ch)
	ppMust(t, st, ap)
	if qc := st.QuorumChange; qc == nil || qc.ChangeHash != gtHash(t, ch) || !sameKeys(qc.New, gtHexKey(t, gtNodeA), gtHexKey(t, gtNodeB)) {
		t.Fatalf("quorum change after approval: %+v", qc)
	}
	// The joint-consensus acks then switch it as in solo mode.
	a := rvNode(t, gtNodeA, 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ap)
	b := rvNode(t, gtNodeB, 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, a)
	ppMust(t, st, a, b)
	if !sameKeys(st.Quorum, gtHexKey(t, gtNodeA), gtHexKey(t, gtNodeB)) {
		t.Fatalf("quorum after acks: %v", st.Quorum)
	}
	// Validation happens before the change is pending.
	st2, log2 := q31State(t, true)
	bad := rvE(t, "cred-owner", 3, KindQuorumChange, QuorumChangeBody{Old: []string{gtHexKey(t, gtNodeA)}, New: []string{gtHexKey(t, gtNodeC)}}, log2[1])
	if err := ppApply(t, st2, bad); !errors.Is(err, ErrConflict) || len(st2.Pending) != 0 {
		t.Fatalf("change to an unenrolled node: %v (pending %d)", err, len(st2.Pending))
	}
	// Only the owner proposes, in multi mode too.
	notOwner := rvE(t, "cred-co-2", 1, KindQuorumChange, QuorumChangeBody{Old: []string{gtHexKey(t, gtNodeA)}, New: []string{gtHexKey(t, gtNodeB)}}, log2[1])
	if err := ppApply(t, st2, notOwner); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("co-owner proposes: %v", err)
	}
}

func TestG3Quorum_MultiNoEligiblePeerAppliesWithNotice(t *testing.T) {
	// co-1 is the owner's own creation (dependent), so no one is eligible.
	st, log := q31State(t, false)
	evs, err := Apply(st, q31Change(t, 3, log[1]), allowAllVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	if st.QuorumChange == nil {
		t.Fatal("no eligible approver: the change should apply at once")
	}
	solo := false
	for _, e := range evs {
		solo = solo || e.Kind == EventSoloApplied
	}
	if !solo {
		t.Fatalf("no notice: %+v", evs)
	}
}

func TestG3Quorum_MultiConcurrentWithdrawWins(t *testing.T) {
	_, log := q31State(t, true)
	ch := q31Change(t, 3, log[1])
	wd := rvE(t, "cred-owner", 4, KindPendingWithdraw, TargetBody{Target: gtHash(t, ch)}, ch)
	ap := ppApprove(t, "co-2", 1, ch, ppDev("co-2"), ch)
	var want string
	for i, order := range [][]entry.Entry{{ch, wd, ap}, {ch, ap, wd}} {
		st, _ := q31State(t, true)
		for _, e := range order {
			_, _ = Apply(st, e, allowAllVerifier{})
		}
		if st.QuorumChange != nil {
			t.Fatalf("order %d: the withdrawn change is in force: %+v", i, st.QuorumChange)
		}
		if p := st.Pending[gtHash(t, ch)]; p == nil || p.Status != PendingWithdrawn {
			t.Fatalf("order %d: pending %+v", i, p)
		}
		h, _ := st.Hash()
		if i == 0 {
			want = h
		} else if h != want {
			t.Fatal("orders differ")
		}
	}
}

func sameKeys(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := map[string]bool{}
	for _, k := range got {
		seen[k] = true
	}
	for _, k := range want {
		if !seen[k] {
			return false
		}
	}
	return true
}

// G3-FX9 (G3-31c follow-up, plan 3.4): an approval counts only if it is not
// admitted at a checkpoint that already contains the cleanup. A withdrawal
// that names the approval as a parent is normally refused (the change is no
// longer pending), but when the approval's admitting node first checkpointed
// both in the same checkpoint (or the withdrawal earlier), the cleanup wins.
func TestG3FX9_CleanupInAdmissionCheckpointVoidsApproval(t *testing.T) {
	_, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ap := rvAdmitted(t, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add), "node-a")
	wd := rvE(t, "cred-adult-x1", 1, KindPendingWithdraw, TargetBody{Target: gtHash(t, add)}, ap)
	run := func(src CheckpointSource) (*State, error) {
		st, _ := ipState(t)
		if src != nil {
			bindCheckpointSource(st, src)
		}
		ppMust(t, st, add, ap)
		if c := st.Credentials["cred-x1b"]; c == nil || c.Status != CredActive {
			t.Fatalf("approval did not apply: %+v", c)
		}
		return st, ppApply(t, st, wd)
	}
	// Same admission checkpoint: the withdrawal wins and the approval is undone.
	st, err := run(avSource{first: map[string]uint64{gtHash(t, ap): 3, gtHash(t, wd): 3}})
	if err != nil {
		t.Fatalf("withdrawal in the approval's admission checkpoint: %v, want accepted", err)
	}
	if c := st.Credentials["cred-x1b"]; c.Status == CredActive {
		t.Fatal("approval admitted at a checkpoint containing its cleanup still counts")
	}
	if st.Pending[gtHash(t, add)].Status != PendingWithdrawn {
		t.Fatal("withdrawal did not end the change")
	}
	// A later checkpoint: the approval stands and the withdrawal is refused.
	if _, err := run(avSource{first: map[string]uint64{gtHash(t, ap): 3, gtHash(t, wd): 4}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("withdrawal after the admission checkpoint: %v, want ErrConflict", err)
	}
	// No checkpoint data: unchanged Gate 3 rule (refused).
	if _, err := run(nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("withdrawal with no checkpoint data: %v, want ErrConflict", err)
	}
	// The cleanup not yet checkpointed: the approval stands.
	if _, err := run(avSource{first: map[string]uint64{gtHash(t, ap): 3}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("uncheckpointed withdrawal: %v, want ErrConflict", err)
	}
}

// The binding follows the checkpoint source given to the Folder and the
// admission guard, so every state folded with them sees the same data.
func TestG3FX9_SourceBinding(t *testing.T) {
	src := avSource{first: map[string]uint64{}}
	f := NewFolder(allowAllVerifier{})
	f.SetCheckpointSource(src)
	if checkpointSourceOf(f.State()) == nil {
		t.Fatal("Folder.SetCheckpointSource did not bind the state")
	}
	st := NewState()
	_ = NewAdmissionGuard(src).AuthorizeAt(nil, st, entry.Entry{Kind: "x"})
	if checkpointSourceOf(st) == nil {
		t.Fatal("the admission guard did not bind the state")
	}
	if checkpointSourceOf(NewState()) != nil {
		t.Fatal("an unbound state has a source")
	}
}

// G3-FX9 (rebuild hook): a Folder given a CheckpointSource but a plain
// verifier binds the source on every state it builds: Rebuild and the refold
// from genesis when a late entry sorts before folded ones.
func TestG3FX9_RebuildAndFolderRefoldKeepSource(t *testing.T) {
	g := gtGenesis(t)
	var kids []entry.Entry
	for i := 0; i < 6; i++ {
		kids = append(kids, rvCreate(t, "cred-owner", uint64(1+i), "agent-r"+string(rune('0'+i)), g))
	}
	src := avSource{first: map[string]uint64{}}
	refolded := false
	for _, order := range [][]entry.Entry{kids, {kids[5], kids[4], kids[3], kids[2], kids[1], kids[0]}} {
		f := NewFolder(allowAllVerifier{})
		f.SetCheckpointSource(src)
		if _, err := f.Add(g); err != nil {
			t.Fatal(err)
		}
		for _, k := range order {
			before := f.State()
			if _, err := f.Add(k); err != nil {
				t.Fatal(err)
			}
			if f.State() != before {
				refolded = true
			}
			if checkpointSourceOf(f.State()) == nil {
				t.Fatal("the Folder's state lost its checkpoint source")
			}
		}
		if checkpointSourceOf(f.Rebuild()) == nil {
			t.Fatal("Rebuild state has no checkpoint source")
		}
	}
	if !refolded {
		t.Fatal("no arrival order refolded from genesis: the refold path did not run")
	}
}

// The revocation refold (rvRefold) replays into a fresh state: the FX9 rule
// must hold there too.
func TestG3FX9_RevocationRefoldKeepsRule(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ap := rvAdmitted(t, ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add), "node-a")
	wd := rvE(t, "cred-adult-x1", 1, KindPendingWithdraw, TargetBody{Target: gtHash(t, add)}, ap)
	bindCheckpointSource(st, avSource{first: map[string]uint64{gtHash(t, ap): 3, gtHash(t, wd): 3}})
	ppMust(t, st, add, ap, wd)
	var xs []entry.Entry
	for i := 0; i < 10; i++ {
		x := rvCreate(t, "cred-adult-z", uint64(1+i), "agent-z"+string(rune('0'+i)), log[1])
		xs = append(xs, x)
		_ = ppApply(t, st, x)
	}
	r := rvE(t, "cred-owner", 9, KindCredentialRevoke, TargetBody{Target: "cred-adult-z"}, wd)
	if err := ppApply(t, st, r); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	voided := 0
	for _, x := range xs {
		if len(voidsOf(st, gtHash(t, x))) > 0 {
			voided++
		}
	}
	if voided == 0 {
		t.Fatal("no entry voided: the revocation refold did not run")
	}
	if why, bad := st.Rejected[gtHash(t, wd)]; bad {
		t.Fatalf("withdrawal refused after the revocation refold: %s", why)
	}
	if c := st.Credentials["cred-x1b"]; c.Status == CredActive {
		t.Fatal("approval counts again after the revocation refold")
	}
}

// G3-FX10: an approval concurrent with a withdraw-then-cleanup pair resolves
// the same in every arrival order: the cleanup wins, the approval stands as
// an entry with no effect (never refused in one order and accepted in
// another), and the state hashes agree.
func TestG3FX10_ApprovalConcurrentWithWithdrawAndCleanup(t *testing.T) {
	_, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	wd := rvE(t, "cred-adult-x1", 1, KindPendingWithdraw, TargetBody{Target: gtHash(t, add)}, add)
	cl := rvE(t, "cred-adult-x1", 2, KindPendingCleanup, TargetBody{Target: gtHash(t, add)}, wd)
	ap := ppApprove(t, "adult-c", 1, add, ppDev("adult-c"), add)
	var hashes []string
	for _, order := range [][]entry.Entry{{add, wd, cl, ap}, {add, ap, wd, cl}, {add, wd, ap, cl}} {
		st, _ := ipState(t)
		for _, e := range order {
			_ = ppApply(t, st, e)
		}
		for _, e := range []entry.Entry{add, wd, cl, ap} {
			if why, bad := st.Rejected[gtHash(t, e)]; bad {
				t.Fatalf("order %d: %s refused: %s", len(hashes), e.Kind, why)
			}
		}
		if c := st.Credentials["cred-x1b"]; c.Status == CredActive {
			t.Fatalf("order %d: approval concurrent with the withdrawal took effect", len(hashes))
		}
		if p := st.Pending[gtHash(t, add)]; p.Status != PendingCleaned {
			t.Fatalf("order %d: status %s, want cleaned", len(hashes), p.Status)
		}
		h, _ := st.Hash()
		hashes = append(hashes, h)
	}
	if hashes[0] != hashes[1] || hashes[1] != hashes[2] {
		t.Fatalf("arrival orders disagree: %v", hashes)
	}
	// An approval with the withdrawal in its causal past is refused, whether
	// or not the cleanup has been folded.
	ap2 := ppApprove(t, "adult-c", 2, add, ppDev("adult-c"), wd)
	for _, order := range [][]entry.Entry{{add, wd, cl}, {add, wd}} {
		st, _ := ipState(t)
		ppMust(t, st, order...)
		if err := ppApply(t, st, ap2); !errors.Is(err, ErrConflict) {
			t.Fatalf("approval after the withdrawal (%d folded): %v, want ErrConflict", len(order), err)
		}
	}
}
