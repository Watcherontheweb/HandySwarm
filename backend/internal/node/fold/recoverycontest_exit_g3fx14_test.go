package fold

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX14: the Gate 3 exit test for three co-owners recovering concurrently (plan 4.6, section 12, step (c)): two
// co-owners recover the third at once, the contest locks identically whatever order the binds arrive in and
// whichever bind folds first, and with no uninvolved resolver anywhere it clears only by the joint resolve of the
// involved recoverers. It lives beside the contest fixtures it reuses; the exit-list sweep finds it by name.

func TestG3Exit_ThreeCoownersConcurrentRecovery(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	mut := func(st *State) {
		// No uninvolved resolver: the higher-ranked and imported peers have lost their passkeys.
		for _, c := range []string{"cred-admin-1", "cred-imp-1"} {
			st.Credentials[c].Status = CredRevoked
		}
		for _, id := range []string{"co-2", "co-3"} {
			st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: RankCoOwner, Imported: true, CreatedIn: st.Genesis}
			st.Devices["dev-"+id] = &Device{ID: "dev-" + id, Node: "dev-" + id, Principal: id, Tier: devTierPersonal, RegisteredIn: st.Genesis}
			st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Alg: -7, Device: "dev-" + id, Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
		}
	}
	build := func(seq3 uint64) (o2, r2, b2, o3, r3, b3 entry.Entry) {
		o2 = prOffer(t, "co-2", 10, gtOwner, "rec-2", prCode(41), on)
		r2 = prRegister(t, prCode(41), "rec-2", "cred-o2", "dev-o2", "personal", o2)
		b2 = prBind(t, "co-2", 11, gtOwner, "rec-2", "cred-o2", r2)
		o3 = prOffer(t, "co-3", seq3, gtOwner, "rec-3", prCode(42), on)
		r3 = prRegister(t, prCode(42), "rec-3", "cred-o3", "dev-o3", "personal", o3)
		b3 = prBind(t, "co-3", seq3+1, gtOwner, "rec-3", "cred-o3", r3)
		return
	}
	// Both canonical orders of the two binds, and three shuffled arrivals of each: every one locks the same way.
	locked := map[string]bool{}
	for seqB := uint64(10); seqB < 90 && len(locked) < 2; seqB++ {
		o2, r2, b2, o3, r3, b3 := build(seqB)
		binds := [][]entry.Entry{{o2, r2, b2, o3, r3, b3}, {o3, r3, b3, o2, r2, b2}, {r3, o2, b2, r2, o3, b3}}
		var order string
		for i, es := range binds {
			st := rcSeeded(t, log, mut, es...)
			coApplied(t, st, es...)
			if st.Contested[gtOwner] == nil || st.Credentials["cred-o2"].Status == CredRevoked || st.Credentials["cred-o3"].Status == CredRevoked {
				t.Fatalf("seq %d arrival %d: concurrent recoveries of the owner did not lock", seqB, i)
			}
			p2, _ := st.PosOf(gtHash(t, b2))
			p3, _ := st.PosOf(gtHash(t, b3))
			o := "2first"
			if p3 < p2 {
				o = "3first"
			}
			if order != "" && o != order {
				t.Fatalf("seq %d: the canonical order of the binds depends on arrival", seqB)
			}
			order = o
		}
		locked[order] = true
	}
	if len(locked) < 2 {
		t.Fatal("could not exercise both canonical orders of the two binds")
	}

	// The contest clears by a joint resolve of the involved recoverers, whoever binds first.
	o2, r2, b2, o3, r3, b3 := build(11)
	binds := []entry.Entry{o2, r2, b2, o3, r3, b3}
	base := rcSeeded(t, log, mut, binds...)
	senior, junior := "co-2", "co-3"
	if !Senior(AtParents(base, b2), senior, junior) {
		senior, junior = junior, senior
	}
	alone := rcResolve2(t, junior, 20, "", []string{junior}, b2, b3)
	st := rcSeeded(t, log, mut, append(binds, alone)...)
	if prRefused(t, st, alone) == "" {
		t.Fatal("the junior recoverer cleared the contest alone")
	}
	joint := rcCosign(rcResolve2(t, junior, 20, "cred-o3", []string{junior, senior}, b2, b3), "cred-"+senior)
	st = rcSeeded(t, log, mut, append(binds, joint)...)
	coApplied(t, st, joint)
	if st.Contested[gtOwner] != nil || st.Credentials["cred-o3"].Status != CredActive || st.Credentials["cred-o2"].Status != CredRevoked {
		t.Fatal("the joint resolve of the involved recoverers did not clear the contest")
	}
}

// rcResolve2 is rcResolve for a contest over the owner.
func rcResolve2(t *testing.T, who string, seq uint64, winner string, signers []string, parents ...entry.Entry) entry.Entry {
	return ppSigned(t, rvE(t, "cred-"+who, seq, KindRecoveryResolve, RecoveryResolveBody{Target: gtOwner, Winner: winner, Signers: signers}, parents...), "dev-"+who, who)
}
