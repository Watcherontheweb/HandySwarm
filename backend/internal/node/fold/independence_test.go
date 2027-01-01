package fold

import (
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-30 tests: dependence components and the independent-peer test. The
// household is in multi-user mode; its people are seeded after genesis (their
// creation rules are later slices) and attributed to genesis in the fact
// history, all created in the mode switch entry.
//
//	owner-1 -> adult-a -> adult-x1, adult-x2      (one component)
//	owner-1 -> co-1 (released by retire)          -> adult-z
//	admin-1 (no creator: a root)                   -> adult-c
//	imp-1 (imported, first credential activated by adult-a)

type ipPerson struct{ id, rank, creator string }

var ipPeople = []ipPerson{
	{"adult-a", RankAdult, gtOwner},
	{"adult-x1", RankAdult, "adult-a"},
	{"adult-x2", RankAdult, "adult-a"},
	{"co-1", RankCoOwner, gtOwner},
	{"adult-z", RankAdult, "co-1"},
	{"admin-1", RankAdmin, ""},
	{"adult-c", RankAdult, "admin-1"},
}

func ipSeed(on string) func(*State) {
	return func(st *State) {
		g := st.Genesis
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		add := func(id, rank, creator string, imported bool) {
			st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: rank, CreatedBy: creator, CreatedIn: on, Imported: imported}
			if creator != "" {
				st.CreatedBy[id] = creator
			}
			dev := "dev-" + id
			st.Devices[dev] = &Device{ID: dev, Node: dev, Principal: id, Tier: devTierPersonal, RegisteredIn: g}
			st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Alg: -7, Device: dev, Status: CredActive, AddedBy: g, ActivatedBy: g}
		}
		for _, p := range ipPeople {
			add(p.id, p.rank, p.creator, false)
		}
		add("imp-1", RankAdult, "", true)
		// The owner has a passkey on a personal device too.
		st.Devices["dev-owner"] = &Device{ID: "dev-owner", Node: "dev-owner", Principal: gtOwner, Tier: devTierPersonal, RegisteredIn: g}
		st.Credentials["cred-owner-p"] = &Credential{ID: "cred-owner-p", Principal: gtOwner, Alg: -7, Device: "dev-owner", Status: CredActive, AddedBy: g, ActivatedBy: g}
	}
}

func ipState(t *testing.T, extra ...entry.Entry) (*State, []entry.Entry) {
	t.Helper()
	log := rkLog(t, TemplateHousehold)
	st := rvApply(t, append(append([]entry.Entry{}, log...), extra...), ipSeed(gtHash(t, log[1])))
	return st, log
}

func TestG3Indep_CreatorNeverIndependentEvenAfterThirdPartyApproval(t *testing.T) {
	st, log := ipState(t)
	on := log[1]
	// adult-z (another component) approves a passkey of adult-x1, adult-a's
	// creation: the approval links nothing and cuts nothing.
	add := rvE(t, "cred-x1b", 1, KindCredentialAdd, CredentialAddBody{Principal: "adult-x1", CredentialID: "cred-x1b", PubCOSE: []byte{3, 3}, Alg: -7, Device: "dev-adult-x1", AuthorPendingSeq: 1}, on)
	appr := rvE(t, "cred-adult-z", 1, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	for _, e := range []entry.Entry{add, appr} {
		_, _ = Apply(st, e, allowAllVerifier{})
	}
	v := rkView(t, st, appr)
	for _, pair := range [][2]string{{"adult-a", "adult-x1"}, {"adult-x1", "adult-a"}, {gtOwner, "adult-x1"}, {"adult-x1", gtOwner}} {
		if Independent(v, pair[0], pair[1]) {
			t.Errorf("%s independent of %s", pair[0], pair[1])
		}
	}
	if ok, why := IndependentWhy(v, "adult-a", "adult-x1"); ok || !strings.Contains(strings.Join(why, ";"), "dependent") {
		t.Errorf("reasons: %v", why)
	}
}

func TestG3Indep_SiblingsDependent(t *testing.T) {
	st, log := ipState(t)
	v := rkView(t, st, log[1])
	if !Dependent(v, "adult-x1", "adult-x2") || Independent(v, "adult-x1", "adult-x2") || Independent(v, "adult-x2", "adult-x1") {
		t.Fatal("siblings are dependent")
	}
	// Different components with everything else in order: independent.
	if Dependent(v, "adult-c", "adult-x1") || !Independent(v, "adult-c", "adult-x1") {
		t.Fatal("people in different components with an active personal passkey are independent")
	}
}

func TestG3Indep_NoApprovalCutsLink(t *testing.T) {
	st, log := ipState(t)
	before := Component(rkView(t, st, log[1]), "adult-x1")
	add := rvE(t, "cred-x1b", 1, KindCredentialAdd, CredentialAddBody{Principal: "adult-x1", CredentialID: "cred-x1b", PubCOSE: []byte{3, 3}, Alg: -7, Device: "dev-adult-x1", AuthorPendingSeq: 1}, log[1])
	appr := rvE(t, "cred-adult-c", 1, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	appr2 := rvE(t, "cred-x1b", 2, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, appr)
	for _, e := range []entry.Entry{add, appr, appr2} {
		_, _ = Apply(st, e, allowAllVerifier{})
	}
	after := Component(rkView(t, st, appr2), "adult-x1")
	if strings.Join(before, ",") != strings.Join(after, ",") || len(after) != 6 {
		t.Fatalf("component changed by approvals: %v -> %v", before, after)
	}
}

func TestG3Indep_RetiringEntryReleasesHolderLink(t *testing.T) {
	st, log := ipState(t)
	on := log[1]
	retire := rvCreate(t, "cred-owner", 3, "agent-retire", on) // stands in for G3-32's retiring entry
	_, _ = Apply(st, retire, allowAllVerifier{})
	if Independent(rkView(t, st, retire), "co-1", gtOwner) {
		t.Fatal("a co-owner is independent of its holder before the retiring entry")
	}
	if err := Release(st, "co-1", gtHash(t, retire)); err != nil {
		t.Fatal(err)
	}
	if err := Release(st, "co-1", gtHash(t, retire)); err == nil {
		t.Fatal("a link released twice")
	}
	if err := Release(st, "nobody", gtHash(t, retire)); err == nil {
		t.Fatal("released an unknown principal")
	}
	v := rkView(t, st, retire)
	ok1, why1 := IndependentWhy(v, "co-1", gtOwner)
	ok2, why2 := IndependentWhy(v, gtOwner, "co-1")
	if Dependent(v, "co-1", gtOwner) || !ok1 || !ok2 {
		t.Fatalf("the retiring entry releases the holder link: %v %v", why1, why2)
	}
	// adult-z, created by co-1, follows co-1 out of the owner's component.
	if !Dependent(v, "adult-z", "co-1") || Dependent(v, "adult-z", gtOwner) {
		t.Fatal("co-1's own creations stay linked to it")
	}
}

func TestG3Indep_PromotionReleasesOnlyOwnLink(t *testing.T) {
	st, log := ipState(t)
	on := log[1]
	rel := rvCreate(t, "cred-owner", 3, "agent-rel", on)
	_, _ = Apply(st, rel, allowAllVerifier{})
	// adult-a is promoted and its own creation link is released.
	if err := Release(st, "adult-a", gtHash(t, rel)); err != nil {
		t.Fatal(err)
	}
	v := rkView(t, st, rel)
	if Dependent(v, "adult-a", gtOwner) {
		t.Fatal("the promoted principal's own link stands")
	}
	if !Dependent(v, "adult-a", "adult-x1") || !Dependent(v, "adult-x1", "adult-x2") {
		t.Fatal("a promotion released the links of the promoted principal's creations")
	}
}

func TestG3Indep_HigherCreatorOverride(t *testing.T) {
	st, log := ipState(t)
	v := rkView(t, st, log[1])
	if !CreatorOverride(v, "admin-1", "adult-c") {
		t.Error("a creator of strictly higher rank may act for its creation")
	}
	for name, pair := range map[string][2]string{
		"equal rank":  {"adult-a", "adult-x1"},
		"not creator": {"admin-1", "adult-x1"},
		"reverse":     {"adult-c", "admin-1"},
		"unknown":     {"nobody", "adult-c"},
	} {
		if CreatorOverride(v, pair[0], pair[1]) {
			t.Errorf("%s: override granted", name)
		}
	}
}

func TestG3Indep_IgnoresPeersWithoutActiveCredential(t *testing.T) {
	st, log := ipState(t)
	v := rkView(t, st, log[1])
	if !Independent(v, "adult-c", "adult-x1") {
		t.Fatal("baseline")
	}
	for _, status := range []string{CredPending, CredRevoked} {
		st, log := ipState(t)
		st.Credentials["cred-adult-c"].Status = status
		recordFacts(st, map[factKey]any{}, snapshotFacts(st), gtHash(t, log[1]), st.pos[gtHash(t, log[1])])
		if ok, why := IndependentWhy(rkView(t, st, log[1]), "adult-c", "adult-x1"); ok {
			t.Errorf("%s credential counted (%v)", status, why)
		}
	}
}

func TestG3Indep_CredentialOnTargetsDeviceDoesNotCount(t *testing.T) {
	st, log := ipState(t)
	st.Credentials["cred-adult-c"].Device = "dev-adult-x1" // registered to the target
	recordFacts(st, map[factKey]any{}, snapshotFacts(st), gtHash(t, log[1]), st.pos[gtHash(t, log[1])])
	if Independent(rkView(t, st, log[1]), "adult-c", "adult-x1") {
		t.Fatal("a passkey on the target's device counted")
	}
	// On a shared device it does not count either.
	st, log = ipState(t)
	st.Devices["dev-adult-c"].Tier = devTierShared
	if Independent(rkView(t, st, log[1]), "adult-c", "adult-x1") {
		t.Fatal("a passkey on a shared device counted")
	}
}

func TestG3Indep_ImportedActivatorIsCreator(t *testing.T) {
	st, log := ipState(t)
	on := log[1]
	add := rvE(t, "cred-imp-2", 1, KindCredentialAdd, CredentialAddBody{Principal: "imp-1", CredentialID: "cred-imp-2", PubCOSE: []byte{3, 3}, Alg: -7, Device: "dev-imp-1", AuthorPendingSeq: 1}, on)
	appr := rvE(t, "cred-adult-a", 1, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	for _, e := range []entry.Entry{add, appr} {
		_, _ = Apply(st, e, allowAllVerifier{})
	}
	// Before: imp-1's first credential came with the import, nobody activated it.
	if Dependent(rkView(t, st, appr), "imp-1", "adult-a") {
		t.Fatal("an import with no activator is linked")
	}
	// imp-1's first credential is the one adult-a activated alone. (The
	// multi-user approval rule is G3-31's: the activation is written here and
	// attributed to a later applied entry.)
	at := rvCreate(t, "cred-owner", 3, "agent-at", appr)
	_, _ = Apply(st, at, allowAllVerifier{})
	before := snapshotFacts(st)
	delete(st.Credentials, "cred-imp-1")
	st.Credentials["cred-imp-2"] = &Credential{ID: "cred-imp-2", Principal: "imp-1", Alg: -7, Device: "dev-imp-1", Status: CredActive, AddedBy: gtHash(t, add), ActivatedBy: gtHash(t, appr)}
	recordFacts(st, before, snapshotFacts(st), gtHash(t, at), st.pos[gtHash(t, at)])
	v := rkView(t, st, at)
	if CreatorOf(v, "imp-1") != "adult-a" || !Dependent(v, "imp-1", "adult-x1") {
		t.Fatalf("imported account: creator %q", CreatorOf(v, "imp-1"))
	}
	// A non-imported account keeps its creation link.
	if CreatorOf(v, "adult-c") != "admin-1" || CreatorOf(v, "admin-1") != "" {
		t.Fatal("creation links")
	}
}

func TestG3Indep_EvaluatedAtCausalPosition(t *testing.T) {
	st, log := ipState(t)
	on := log[1]
	a := rvCreate(t, "cred-owner", 3, "agent-1", on)
	b := rvCreate(t, "cred-owner", 4, "agent-2", a)
	for _, e := range []entry.Entry{a, b} {
		_, _ = Apply(st, e, allowAllVerifier{})
	}
	if err := Release(st, "co-1", gtHash(t, b)); err != nil {
		t.Fatal(err)
	}
	if !Dependent(rkView(t, st, a), "co-1", gtOwner) || Dependent(rkView(t, st, b), "co-1", gtOwner) {
		t.Fatal("a release counts only from its entry's causal position")
	}
	// A principal created later is not in an earlier view's component.
	if Component(rkView(t, st, on), "agent-1") != nil || !Dependent(rkView(t, st, a), "agent-1", gtOwner) {
		t.Fatal("component of a principal that did not exist yet")
	}
}

func TestG3Indep_ThreeNode(t *testing.T) {
	// Log only: in solo mode the owner creates an admin and two adults at once
	// (all one component), then switches to multi-user mode.
	g := gtGenesis(t)
	log := []entry.Entry{g}
	seq := uint64(2)
	for _, p := range []struct{ id, rank string }{{"admin-1", RankAdmin}, {"adult-1", RankAdult}, {"adult-2", RankAdult}} {
		log = append(log, rvE(t, "cred-owner", seq, KindPrincipalCreate, PrincipalCreateBody{ID: p.id, AccountType: AccountHuman, Rank: p.rank, DisplayNameOpaque: "opaque-" + p.id}, last(log)))
		seq++
	}
	log = append(log, mdSwitch(t, seq, ModeMulti, TemplateHousehold, last(log)))
	st := rvFold(t, log) // three arrival orders, rebuild and canonical apply agree
	v := rkView(t, st, last(log))
	ids := []string{gtOwner, "admin-1", "adult-1", "adult-2"}
	for _, a := range ids {
		if len(Component(v, a)) != 4 {
			t.Fatalf("%s: component %v", a, Component(v, a))
		}
		for _, b := range ids {
			if a != b && (Independent(v, a, b) || !Dependent(v, a, b)) {
				t.Fatalf("%s and %s", a, b)
			}
		}
	}
}

func TestG3Indep_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("independence.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\"time\"", "time.", "rand."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("independence.go uses %s", bad)
		}
	}
}
