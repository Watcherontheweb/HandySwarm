package fold

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-37: concurrent peer recoveries lock and clear by resolve (plan 4.5 rule
// 6). Household of G3-30: adult-a and adult-z (equal-rank adults, independent
// of each other and of adult-c) both recover adult-c concurrently; admin-1 is
// the uninvolved independent user of higher rank.

type rcFix struct {
	log               []entry.Entry
	offA, regA, bindA entry.Entry
	offZ, regZ, bindZ entry.Entry
}

func rcSetup(t *testing.T) *rcFix {
	t.Helper()
	_, log := ipState(t)
	on := log[1]
	f := &rcFix{log: log}
	f.offA = prOffer(t, "adult-a", 10, "adult-c", "rec-a", prCode(21), on)
	f.regA = prRegister(t, prCode(21), "rec-a", "cred-ra", "dev-ra", "personal", f.offA)
	f.bindA = prBind(t, "adult-a", 11, "adult-c", "rec-a", "cred-ra", f.regA)
	f.offZ = prOffer(t, "adult-z", 10, "adult-c", "rec-z", prCode(22), on)
	f.regZ = prRegister(t, prCode(22), "rec-z", "cred-rz", "dev-rz", "personal", f.offZ)
	f.bindZ = prBind(t, "adult-z", 11, "adult-c", "rec-z", "cred-rz", f.regZ)
	return f
}

func rcState(t *testing.T, f *rcFix, extra ...entry.Entry) *State {
	t.Helper()
	return prState(t, f.log, append([]entry.Entry{f.offA, f.regA, f.bindA, f.offZ, f.regZ, f.bindZ}, extra...)...)
}

// rcBothOrders re-signs bindZ with seq values until the canonical apply
// has put it both before and after bindA, and returns one state of each.
// Concurrent binds must fold to the same outcome whichever applies first.
func rcBothOrders(t *testing.T, f *rcFix, extra func(f *rcFix) []entry.Entry) (first, second *State) {
	t.Helper()
	for seq := uint64(11); seq < 60 && (first == nil || second == nil); seq++ {
		g := *f
		g.bindZ = prBind(t, "adult-z", seq, "adult-c", "rec-z", "cred-rz", g.regZ)
		var more []entry.Entry
		if extra != nil {
			more = extra(&g)
		}
		st := rcState(t, &g, more...)
		pa, _ := st.PosOf(gtHash(t, g.bindA))
		pz, _ := st.PosOf(gtHash(t, g.bindZ))
		if pz < pa && first == nil {
			first = st
		} else if pz > pa && second == nil {
			second = st
		}
	}
	if first == nil || second == nil {
		t.Fatal("could not find both canonical orders of the two binds")
	}
	return first, second
}

func rcResolve(t *testing.T, who string, seq uint64, winner string, signers []string, parents ...entry.Entry) entry.Entry {
	return ppSigned(t, rvE(t, "cred-"+who, seq, KindRecoveryResolve, RecoveryResolveBody{Target: "adult-c", Winner: winner, Signers: signers}, parents...), "dev-"+who, who)
}

func rcWithdraw(t *testing.T, who string, seq uint64, rid string, parents ...entry.Entry) entry.Entry {
	return ppSigned(t, rvE(t, "cred-"+who, seq, KindRecoveryWithdraw, RecoveryWithdrawBody{RecoveryID: rid}, parents...), "dev-"+who, who)
}

func TestG3RecoveryContest_ConcurrentLocks(t *testing.T) {
	f := rcSetup(t)
	st := rcState(t, f)
	coApplied(t, st, f.bindA, f.bindZ)
	h0, _ := st.Hash()
	rec := st.Contested["adult-c"]
	if rec == nil || rec.Kind != ContestRecovery {
		t.Fatalf("no recovery contest: %+v", rec)
	}
	for _, c := range []string{"cred-ra", "cred-rz", "cred-adult-c"} {
		if !contains(rec.Locked, c) {
			t.Fatalf("%s not locked: %v", c, rec.Locked)
		}
	}
	// No earliest-wins: a locked credential cannot sign.
	use := rvE(t, "cred-ra", 1, KindSessionRevoke, SessionRevokeBody{SessionID: "s-1"}, f.bindA, f.bindZ)
	if err := mdErr(t, st, use); !errors.Is(err, ErrContested) {
		t.Fatalf("locked credential signs: %v", err)
	}
	// No earliest wins: whichever bind applies first, both lock.
	x, y := rcBothOrders(t, f, nil)
	for _, s := range []*State{x, y} {
		r := s.Contested["adult-c"]
		if r == nil || len(r.Entries) != 2 || !contains(r.Locked, "cred-ra") || !contains(r.Locked, "cred-rz") {
			t.Fatalf("one canonical order did not lock both: %+v", r)
		}
		if s.Credentials["cred-ra"].Status != s.Credentials["cred-rz"].Status {
			t.Fatal("the two candidates differ by order")
		}
	}
	if h1, _ := rcState(t, f).Hash(); h1 != h0 {
		t.Fatal("canonical apply is not stable")
	}
	// A single recovery is not contested.
	one := prState(t, f.log, f.offA, f.regA, f.bindA)
	if one.Contested["adult-c"] != nil {
		t.Fatal("a lone recovery is contested")
	}
}

func TestG3RecoveryContest_HigherUninvolvedResolves(t *testing.T) {
	f := rcSetup(t)
	st := rcState(t, f)
	r := rcResolve(t, "admin-1", 1, "cred-rz", []string{"admin-1"}, f.bindA, f.bindZ)
	if err := mdErr(t, st, r); err != nil {
		t.Fatalf("higher uninvolved resolve: %v", err)
	}
	st = rcState(t, f, r)
	if st.Contested["adult-c"] != nil {
		t.Fatal("contest not cleared")
	}
	if st.Credentials["cred-rz"].Status != CredActive || st.Credentials["cred-ra"].Status != CredRevoked {
		t.Fatalf("winner %s loser %s", st.Credentials["cred-rz"].Status, st.Credentials["cred-ra"].Status)
	}
	// An involved recoverer may not resolve while an uninvolved higher one
	// exists (unless senior; the junior is never).
	junior := "adult-a"
	if Senior(AtParents(st, f.bindA), "adult-a", "adult-z") {
		junior = "adult-z"
	}
	j := rcResolve(t, junior, 20, "cred-r"+junior[len(junior)-1:], []string{junior}, f.bindA, f.bindZ)
	if err := mdErr(t, rcState(t, f), j); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("junior involved resolve: %v", err)
	}
	// The winner must be a contested credential or none.
	bad := rcResolve(t, "admin-1", 1, "cred-other", []string{"admin-1"}, f.bindA, f.bindZ)
	if err := mdErr(t, rcState(t, f), bad); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("unknown winner: %v", err)
	}
	// Nothing to resolve without a contest.
	if err := mdErr(t, prState(t, f.log, f.offA, f.regA, f.bindA), rcResolve(t, "admin-1", 1, "cred-ra", []string{"admin-1"}, f.bindA)); !errors.Is(err, ErrConflict) {
		t.Fatalf("resolve without a contest: %v", err)
	}
}

func TestG3RecoveryContest_SeniorAloneTieBreak(t *testing.T) {
	f := rcSetup(t)
	st := rcState(t, f)
	senior, junior := "adult-a", "adult-z"
	if !Senior(AtParents(st, f.bindA), senior, junior) {
		senior, junior = junior, senior
	}
	// The senior may name either winner, alone, at any time.
	r := rcResolve(t, senior, 20, "cred-r"+junior[len(junior)-1:], []string{senior}, f.bindA, f.bindZ)
	if err := mdErr(t, st, r); err != nil {
		t.Fatalf("senior tie-break: %v", err)
	}
	st = rcState(t, f, r)
	if st.Contested["adult-c"] != nil || st.Credentials["cred-r"+junior[len(junior)-1:]].Status != CredActive {
		t.Fatal("senior tie-break did not clear the contest")
	}
}

func TestG3RecoveryContest_SameRecovererBothVoid(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	o1 := prOffer(t, "adult-a", 10, "adult-c", "rec-1", prCode(31), on)
	r1 := prRegister(t, prCode(31), "rec-1", "cred-r1", "dev-r1", "personal", o1)
	b1 := prBind(t, "adult-a", 11, "adult-c", "rec-1", "cred-r1", r1)
	o2 := prOffer(t, "adult-a", 12, "adult-c", "rec-2", prCode(32), on)
	r2 := prRegister(t, prCode(32), "rec-2", "cred-r2", "dev-r2", "personal", o2)
	b2 := prBind(t, "adult-a", 13, "adult-c", "rec-2", "cred-r2", r2)
	var hashes []string
	b2x := prBind(t, "adult-a", 14, "adult-c", "rec-2", "cred-r2", r2)
	for _, order := range [][]entry.Entry{{o1, r1, b1, o2, r2, b2}, {o1, r1, b1, o2, r2, b2x}} {
		st := prState(t, log, order...)
		for _, c := range []string{"cred-r1", "cred-r2"} {
			if x := st.Credentials[c]; x != nil && x.Status == CredActive {
				t.Fatalf("%s active after the same recoverer bound twice concurrently", c)
			}
		}
		if st.Contested["adult-c"] != nil {
			t.Fatal("same-recoverer double left a contest")
		}
		h, _ := st.Hash()
		hashes = append(hashes, h)
	}
	_ = hashes
}

func TestG3RecoveryContest_WithdrawLetsOtherStand(t *testing.T) {
	f := rcSetup(t)
	w := rcWithdraw(t, "adult-a", 20, "rec-a", f.bindA, f.bindZ)
	st := rcState(t, f, w)
	coApplied(t, st, w)
	if st.Contested["adult-c"] != nil {
		t.Fatal("contest not cleared by the withdrawal")
	}
	if st.Credentials["cred-rz"].Status != CredActive || st.Credentials["cred-ra"].Status != CredRevoked {
		t.Fatal("the other recovery does not stand")
	}
	// Only an involved recoverer withdraws, and only its own recovery.
	other := rcWithdraw(t, "adult-z", 20, "rec-a", f.bindA, f.bindZ)
	if err := mdErr(t, rcState(t, f), other); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("withdraw of another's recovery: %v", err)
	}
}

func TestG3RecoveryContest_WithdrawOnlyWhileContested(t *testing.T) {
	f := rcSetup(t)
	one := prState(t, f.log, f.offA, f.regA, f.bindA)
	w := rcWithdraw(t, "adult-a", 20, "rec-a", f.bindA)
	if err := mdErr(t, one, w); !errors.Is(err, ErrConflict) {
		t.Fatalf("withdraw without a contest: %v", err)
	}
}

func TestG3RecoveryContest_EmptySignerSetRefused(t *testing.T) {
	f := rcSetup(t)
	r := rcResolve(t, "admin-1", 1, "cred-rz", nil, f.bindA, f.bindZ)
	if err := mdErr(t, rcState(t, f), r); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("empty signer set: %v", err)
	}
	// The listed signers must include the entry's own signer.
	r = rcResolve(t, "admin-1", 1, "cred-rz", []string{"adult-x1"}, f.bindA, f.bindZ)
	if err := mdErr(t, rcState(t, f), r); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("signer set without its signer: %v", err)
	}
}

func TestG3RecoveryContest_ThreeNode(t *testing.T) {
	f := rcSetup(t)
	r := rcResolve(t, "admin-1", 1, "cred-ra", []string{"admin-1"}, f.bindA, f.bindZ)
	_ = r
	x, y := rcBothOrders(t, f, func(g *rcFix) []entry.Entry {
		return []entry.Entry{rcResolve(t, "admin-1", 1, "cred-ra", []string{"admin-1"}, g.bindA, g.bindZ)}
	})
	for _, st := range []*State{x, y} {
		if st.Contested["adult-c"] != nil || st.Credentials["cred-ra"].Status != CredActive || st.Credentials["cred-rz"].Status != CredRevoked {
			t.Fatal("a canonical order did not resolve the contest")
		}
	}
}

// rcSeeded is the G3-30 household with mutate run after the seed.
func rcSeeded(t *testing.T, log []entry.Entry, mutate func(*State), extra ...entry.Entry) *State {
	t.Helper()
	seed := ipSeed(gtHash(t, log[1]))
	return rvApply(t, append(append([]entry.Entry{}, log...), extra...), func(st *State) {
		seed(st)
		g := st.Genesis
		before := snapshotFacts(st)
		mutate(st)
		recordFacts(st, before, snapshotFacts(st), g, st.pos[g])
	})
}

func rcCosign(e entry.Entry, creds ...string) entry.Entry {
	for _, c := range creds {
		e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: c}, Sig: []byte{1}})
	}
	return e
}

func TestG3RecoveryContest_UninvolvedPeersJointly(t *testing.T) {
	f := rcSetup(t)
	// admin-1 loses its passkey: no one uninvolved ranks higher; the
	// uninvolved independent adults are imp-1 and imp-2 (adult-x1/x2 depend
	// on adult-a).
	mut := func(st *State) {
		st.Credentials["cred-admin-1"].Status = CredRevoked
		st.Principals["imp-2"] = &Principal{ID: "imp-2", AccountType: AccountHuman, Rank: RankAdult, Imported: true, CreatedIn: st.Genesis}
		st.Devices["dev-imp-2"] = &Device{ID: "dev-imp-2", Node: "dev-imp-2", Principal: "imp-2", Tier: devTierPersonal, RegisteredIn: st.Genesis}
		st.Credentials["cred-imp-2"] = &Credential{ID: "cred-imp-2", Principal: "imp-2", Alg: -7, Device: "dev-imp-2", Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
	}
	binds := []entry.Entry{f.offA, f.regA, f.bindA, f.offZ, f.regZ, f.bindZ}
	alone := rcResolve(t, "imp-1", 1, "cred-ra", []string{"imp-1"}, f.bindA, f.bindZ)
	st := rcSeeded(t, f.log, mut, append(binds, alone)...)
	if why := prRefused(t, st, alone); why == "" {
		t.Fatal("one of two uninvolved peers resolved alone")
	}
	joint := rcCosign(rcResolve(t, "imp-1", 1, "cred-ra", []string{"imp-1", "imp-2"}, f.bindA, f.bindZ), "cred-imp-2")
	st = rcSeeded(t, f.log, mut, append(binds, joint)...)
	coApplied(t, st, joint)
	if st.Contested["adult-c"] != nil || st.Credentials["cred-ra"].Status != CredActive || st.Credentials["cred-rz"].Status != CredRevoked {
		t.Fatal("joint peer resolve did not clear the contest")
	}
	// A listed signer must have signed.
	lied := rcResolve(t, "imp-1", 1, "cred-ra", []string{"imp-1", "imp-2"}, f.bindA, f.bindZ)
	st = rcSeeded(t, f.log, mut, append(binds, lied)...)
	if why := prRefused(t, st, lied); why == "" {
		t.Fatal("a listed signer who did not sign was counted")
	}
}

func TestG3RecoveryContest_InvolvedJointResolveNamesOneOrNone(t *testing.T) {
	f := rcSetup(t)
	// No uninvolved resolver at all: admin-1 and imp-1 lose their passkeys.
	mut := func(st *State) {
		st.Credentials["cred-admin-1"].Status = CredRevoked
		st.Credentials["cred-imp-1"].Status = CredRevoked
	}
	binds := []entry.Entry{f.offA, f.regA, f.bindA, f.offZ, f.regZ, f.bindZ}
	base := rcSeeded(t, f.log, mut, binds...)
	senior, junior := "adult-a", "adult-z"
	if !Senior(AtParents(base, f.bindA), senior, junior) {
		senior, junior = junior, senior
	}
	alone := rcResolve(t, junior, 20, "", []string{junior}, f.bindA, f.bindZ)
	st := rcSeeded(t, f.log, mut, append(binds, alone)...)
	if why := prRefused(t, st, alone); why == "" {
		t.Fatal("the junior recoverer resolved alone")
	}
	none := rcCosign(rcResolve(t, junior, 20, "", []string{junior, senior}, f.bindA, f.bindZ), "cred-"+senior)
	st = rcSeeded(t, f.log, mut, append(binds, none)...)
	coApplied(t, st, none)
	if st.Contested["adult-c"] != nil || st.Credentials["cred-ra"].Status != CredRevoked || st.Credentials["cred-rz"].Status != CredRevoked {
		t.Fatal("a joint resolve naming none left a candidate standing")
	}
	one := rcCosign(rcResolve(t, junior, 20, "cred-ra", []string{junior, senior}, f.bindA, f.bindZ), "cred-"+senior)
	st = rcSeeded(t, f.log, mut, append(binds, one)...)
	coApplied(t, st, one)
	if st.Credentials["cred-ra"].Status != CredActive || st.Credentials["cred-rz"].Status != CredRevoked {
		t.Fatal("a joint resolve naming one did not let it stand")
	}
}

func TestG3RecoveryContest_SheetResolves(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	// Two imported co-owners, independent of the owner and of each other,
	// recover the owner concurrently; the owner holds the household sheet.
	mut := func(st *State) {
		for _, id := range []string{"co-2", "co-3"} {
			st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: RankCoOwner, Imported: true, CreatedIn: st.Genesis}
			st.Devices["dev-"+id] = &Device{ID: "dev-" + id, Node: "dev-" + id, Principal: id, Tier: devTierPersonal, RegisteredIn: st.Genesis}
			st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Alg: -7, Device: "dev-" + id, Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
		}
	}
	o2 := prOffer(t, "co-2", 10, gtOwner, "rec-2", prCode(41), on)
	r2 := prRegister(t, prCode(41), "rec-2", "cred-o2", "dev-o2", "personal", o2)
	b2 := prBind(t, "co-2", 11, gtOwner, "rec-2", "cred-o2", r2)
	o3 := prOffer(t, "co-3", 10, gtOwner, "rec-3", prCode(42), on)
	r3 := prRegister(t, prCode(42), "rec-3", "cred-o3", "dev-o3", "personal", o3)
	b3 := prBind(t, "co-3", 11, gtOwner, "rec-3", "cred-o3", r3)
	binds := []entry.Entry{o2, r2, b2, o3, r3, b3}
	st := rcSeeded(t, log, mut, binds...)
	coApplied(t, st, binds...)
	if st.Contested[gtOwner] == nil {
		t.Fatal("concurrent recoveries of the owner did not lock")
	}
	sheet := rvSheet(t, rvE(t, "", 30, KindRecoveryResolve, RecoveryResolveBody{Target: gtOwner, Winner: "cred-o3", Signers: []string{"sheet"}}, b2, b3))
	st = rcSeeded(t, log, mut, append(binds, sheet)...)
	coApplied(t, st, sheet)
	if st.Contested[gtOwner] != nil || st.Credentials["cred-o3"].Status != CredActive || st.Credentials["cred-o2"].Status != CredRevoked {
		t.Fatal("the target's sheet did not resolve")
	}
	// The sheet resolves only a contest over its holder.
	f := rcSetup(t)
	other := rvSheet(t, rvE(t, "", 30, KindRecoveryResolve, RecoveryResolveBody{Target: "adult-c", Winner: "cred-ra", Signers: []string{"sheet"}}, f.bindA, f.bindZ))
	if err := mdErr(t, rcState(t, f), other); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("sheet resolving another's recovery: %v", err)
	}
}
