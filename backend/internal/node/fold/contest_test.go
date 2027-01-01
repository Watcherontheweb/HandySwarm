package fold

import (
	"encoding/hex"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-34: equal-rank revocation and contests. A seeded household: the owner
// (cred-owner on the genesis device, cred-owner-p on a personal device) plus
// root people of the given ranks, each with cred-<id> on dev-<id>.

type ctP struct{ id, rank string }

func ctSeed(on string, people []ctP) func(*State) {
	return func(st *State) {
		g := st.Genesis
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		for _, p := range people {
			st.Principals[p.id] = &Principal{ID: p.id, AccountType: AccountHuman, Rank: p.rank, CreatedIn: on}
			dev := "dev-" + p.id
			st.Devices[dev] = &Device{ID: dev, Node: dev, Principal: p.id, Tier: devTierPersonal, RegisteredIn: g}
			st.Credentials["cred-"+p.id] = &Credential{ID: "cred-" + p.id, Principal: p.id, Alg: -7, Device: dev, Status: CredActive, AddedBy: g, ActivatedBy: g}
		}
		st.Devices["dev-owner"] = &Device{ID: "dev-owner", Node: "dev-owner", Principal: gtOwner, Tier: devTierPersonal, RegisteredIn: g}
		st.Credentials["cred-owner-p"] = &Credential{ID: "cred-owner-p", Principal: gtOwner, Alg: -7, Device: "dev-owner", Status: CredActive, AddedBy: g, ActivatedBy: g}
		st.Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAdult, CreatedIn: on}
		for _, n := range []string{"node-h1", "node-h2"} {
			st.Nodes[n] = &Node{Key: n, Tier: TierTrusted, EnrolledIn: g}
		}
	}
}

func ctState(t *testing.T, people []ctP, extra ...entry.Entry) (*State, []entry.Entry) {
	t.Helper()
	log := rkLog(t, TemplateHousehold)
	return rvApply(t, append(append([]entry.Entry{}, log...), extra...), ctSeed(gtHash(t, log[1]), people)), log
}

func ctOn(t *testing.T) entry.Entry { return rkLog(t, TemplateHousehold)[1] }

func ctCred(who string) string {
	if who == gtOwner {
		return "cred-owner-p"
	}
	return "cred-" + who
}

func ctRevoke(t *testing.T, who string, seq uint64, cred string, parents ...entry.Entry) entry.Entry {
	return rvE(t, ctCred(who), seq, KindCredentialRevoke, TargetBody{Target: cred}, parents...)
}

func ctResolve(t *testing.T, who string, seq uint64, target string, winner entry.Entry, parents ...entry.Entry) entry.Entry {
	return rvE(t, ctCred(who), seq, KindOwnershipResolve, OwnershipResolveBody{Target: target, Winner: gtHash(t, winner)}, parents...)
}

func ctSheet(e entry.Entry) entry.Entry {
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(smPub(0x53))}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

// ctErr applies e to the state of people plus log and returns its error.
func ctErr(t *testing.T, people []ctP, e entry.Entry, log ...entry.Entry) error {
	t.Helper()
	st, _ := ctState(t, people, log...)
	return mdErr(t, st, e)
}

func ctStatus(st *State, cred string) string {
	if c := st.Credentials[cred]; c != nil {
		return c.Status
	}
	return "missing"
}

// ctOwnerLeft: some top-rank human still holds an active credential.
func ctOwnerLeft(t *testing.T, st *State) {
	t.Helper()
	for _, c := range st.Credentials {
		if p := st.Principals[c.Principal]; p != nil && c.Status == CredActive && topRank(p.Rank) {
			return
		}
	}
	t.Fatal("the group ended with no owner")
}

var (
	ctAdmins = []ctP{{"adm-a", RankAdmin}, {"adm-b", RankAdmin}, {"adm-c", RankAdmin}, {"adult-q", RankAdult}}
	ctTwoTop = []ctP{{"co-1", RankCoOwner}}
)

func TestG3Contest_HigherRankWinsOutright(t *testing.T) {
	on := ctOn(t)
	rev := ctRevoke(t, "adm-a", 1, "cred-adult-q", on)
	st, _ := ctState(t, ctAdmins, rev)
	if got := ctStatus(st, "cred-adult-q"); got != CredRevoked {
		t.Fatalf("higher rank revoke: %s", got)
	}
	if err := ctErr(t, ctAdmins, ctRevoke(t, "adult-q", 1, "cred-adm-a", on)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("lower rank revoking higher: %v", err)
	}
}

func TestG3Contest_EqualRankNeedsIndependentThirdPeer(t *testing.T) {
	on := ctOn(t)
	rev := ctRevoke(t, "adm-a", 1, "cred-adm-b", on)
	st, _ := ctState(t, ctAdmins, rev)
	if got := ctStatus(st, "cred-adm-b"); got != CredActive {
		t.Fatalf("equal-rank revoke applied at once: %s", got)
	}
	p := st.Pending[gtHash(t, rev)]
	if p == nil || p.Kind != KindCredentialRevoke || p.Status != PendingOpen {
		t.Fatalf("no pending revoke: %+v", p)
	}
	if err := ctErr(t, ctAdmins, ppApprove(t, "adm-a", 2, rev, ppDev("adm-a"), rev), rev); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("author approved its own equal-rank revoke: %v", err)
	}
	ok := ppApprove(t, "adm-c", 1, rev, ppDev("adm-c"), rev)
	st, _ = ctState(t, ctAdmins, rev, ok)
	if got := ctStatus(st, "cred-adm-b"); got != CredRevoked {
		t.Fatalf("third peer approval did not revoke: %s", got)
	}
	// Equal-rank demotion takes the same path.
	dem := rkRank(t, "cred-adm-a", 1, "adm-b", RankAdult, on)
	st, _ = ctState(t, ctAdmins, dem)
	if st.Principals["adm-b"].Rank != RankAdmin || st.Pending[gtHash(t, dem)] == nil {
		t.Fatalf("equal-rank demotion not pending: rank %s", st.Principals["adm-b"].Rank)
	}
	st, _ = ctState(t, ctAdmins, dem, ppApprove(t, "adm-c", 1, dem, ppDev("adm-c"), dem))
	if st.Principals["adm-b"].Rank != RankAdult {
		t.Fatalf("approved demotion: rank %s", st.Principals["adm-b"].Rank)
	}
}

func TestG3Contest_TwoTopPeersSeniorActsAlone(t *testing.T) {
	on := ctOn(t)
	st, _ := ctState(t, ctTwoTop, ctRevoke(t, gtOwner, 1, "cred-co-1", on))
	if got := ctStatus(st, "cred-co-1"); got != CredRevoked {
		t.Fatalf("senior of two top peers did not revoke alone: %s", got)
	}
	ctOwnerLeft(t, st)
	st, _ = ctState(t, ctTwoTop, rkRank(t, "cred-owner-p", 1, "co-1", RankAdmin, on))
	if st.Principals["co-1"].Rank != RankAdmin {
		t.Fatalf("senior demotion: %s", st.Principals["co-1"].Rank)
	}
}

func TestG3Contest_JuniorWaitsForSeniorConsent(t *testing.T) {
	on := ctOn(t)
	rev := ctRevoke(t, "co-1", 1, "cred-owner-p", on)
	st, _ := ctState(t, ctTwoTop, rev)
	if got := ctStatus(st, "cred-owner-p"); got != CredActive {
		t.Fatalf("junior revoked the senior alone: %s", got)
	}
	if err := ctErr(t, ctTwoTop, ppApprove(t, "co-1", 2, rev, ppDev("co-1"), rev), rev); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("junior approved its own change: %v", err)
	}
	st, _ = ctState(t, ctTwoTop, rev, ppApprove(t, gtOwner, 1, rev, ppDev(gtOwner), rev))
	if got := ctStatus(st, "cred-owner-p"); got != CredRevoked {
		t.Fatalf("senior consent did not complete: %s", got)
	}
	ctOwnerLeft(t, st)
	// The senior revokes the junior first: the junior's change is void.
	cut := ctRevoke(t, gtOwner, 1, "cred-co-1", rev)
	if err := ctErr(t, ctTwoTop, ppApprove(t, gtOwner, 2, rev, ppDev(gtOwner), cut), rev, cut); !errors.Is(err, ErrConflict) {
		t.Fatalf("completing a revoked author's change: %v", err)
	}
}

// ctPick returns mk(seq) for the first seq whose entry folds before other
// (first) or after it (!first) in canonical order; both cite the switch.
func ctPick(t *testing.T, mk func(seq uint64) entry.Entry, other entry.Entry, first bool) entry.Entry {
	t.Helper()
	log := rkLog(t, TemplateHousehold)
	for seq := uint64(1); seq < 64; seq++ {
		e := mk(seq)
		known := map[string]entry.Entry{gtHash(t, e): e, gtHash(t, other): other}
		for _, l := range log {
			known[gtHash(t, l)] = l
		}
		order, _ := canonicalOrder(known)
		pos := map[string]int{}
		for i, h := range order {
			pos[h] = i
		}
		if (pos[gtHash(t, e)] < pos[gtHash(t, other)]) == first {
			return e
		}
	}
	t.Fatal("no sequence gives that order")
	return entry.Entry{}
}

func TestG3Contest_ConcurrentMutualRevocationSeniorWins(t *testing.T) {
	on := ctOn(t)
	y := ctRevoke(t, "co-1", 1, "cred-owner-p", on)
	for _, seniorFirst := range []bool{true, false} {
		x := ctPick(t, func(seq uint64) entry.Entry { return ctRevoke(t, gtOwner, seq, "cred-co-1", on) }, y, seniorFirst)
		st, _ := ctState(t, ctTwoTop, x, y)
		if ctStatus(st, "cred-co-1") != CredRevoked || ctStatus(st, "cred-owner-p") != CredActive {
			t.Fatalf("senior first %v: junior %s senior %s", seniorFirst, ctStatus(st, "cred-co-1"), ctStatus(st, "cred-owner-p"))
		}
		if p := st.Pending[gtHash(t, y)]; p != nil && p.Status == PendingOpen {
			t.Fatalf("senior first %v: junior's revocation still pending", seniorFirst)
		}
		if _, ok := st.pos[gtHash(t, x)]; !ok {
			t.Fatalf("senior first %v: senior's revocation not applied", seniorFirst)
		}
		ctOwnerLeft(t, st)
	}
}

func ctVoided(st *State, h string) bool {
	for _, a := range st.Annotations {
		if a.Kind == AnnotationVoid && a.Subject == h {
			return true
		}
	}
	return false
}

// ctContest: adm-a and adm-b concurrently revoke adm-c's credential.
func ctContest(t *testing.T) (x, y entry.Entry) {
	on := ctOn(t)
	return ctRevoke(t, "adm-a", 1, "cred-adm-c", on), ctRevoke(t, "adm-b", 1, "cred-adm-c", on)
}

func TestG3Contest_ConcurrentChangesLockTarget(t *testing.T) {
	x, y := ctContest(t)
	st, _ := ctState(t, ctAdmins, x, y)
	rec := st.Contested["adm-c"]
	if rec == nil || rec.Kind != ContestOwnership || len(rec.Entries) != 2 {
		t.Fatalf("not contested: %+v", rec)
	}
	if err := ctErr(t, ctAdmins, ctRevoke(t, "adm-c", 1, "cred-adult-q", x, y), x, y); !errors.Is(err, ErrContested) {
		t.Fatalf("locked credential signed: %v", err)
	}
	if err := ctErr(t, ctAdmins, ppApprove(t, gtOwner, 1, x, ppDev(gtOwner), x, y), x, y); !errors.Is(err, ErrContested) {
		t.Fatalf("contested change approved: %v", err)
	}
}

func TestG3Contest_SheetResolvesWhenSoleTopAdmin(t *testing.T) {
	x, y := ctContest(t)
	if err := ctErr(t, ctAdmins, ctResolve(t, gtOwner, 1, "adm-c", x, x, y), x, y); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("passkey resolve while the sheet holder is sole top admin: %v", err)
	}
	res := ctSheet(ctResolve(t, gtOwner, 1, "adm-c", x, x, y))
	st, _ := ctState(t, ctAdmins, x, y, res)
	if st.Contested["adm-c"] != nil {
		t.Fatal("contest not cleared")
	}
	if p := st.Pending[gtHash(t, y)]; p == nil || p.Status != PendingSuperseded {
		t.Fatalf("loser: %+v", p)
	}
	if p := st.Pending[gtHash(t, x)]; p == nil || p.Status != PendingOpen {
		t.Fatalf("winner: %+v", p)
	}
}

func TestG3Contest_HigherUninvolvedResolves(t *testing.T) {
	people := append([]ctP{{"co-1", RankCoOwner}}, ctAdmins...)
	x, y := ctContest(t)
	if err := ctErr(t, people, ctResolve(t, "adm-a", 2, "adm-c", x, x, y), x, y); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("involved party resolved: %v", err)
	}
	st, _ := ctState(t, people, x, y, ctResolve(t, "co-1", 1, "adm-c", y, x, y))
	if st.Contested["adm-c"] != nil || st.Pending[gtHash(t, x)].Status != PendingSuperseded {
		t.Fatal("higher uninvolved resolve did not apply")
	}
}

func TestG3Contest_JointTopPeersResolve(t *testing.T) {
	people := []ctP{{"co-1", RankCoOwner}, {"co-2", RankCoOwner}, {"co-3", RankCoOwner}, {"co-4", RankCoOwner}}
	on := ctOn(t)
	x, y := ctRevoke(t, "co-1", 1, "cred-co-3", on), ctRevoke(t, "co-2", 1, "cred-co-3", on)
	st, _ := ctState(t, people, x, y)
	if st.Contested["co-3"] == nil {
		t.Fatal("top-rank contest not recorded")
	}
	if err := ctErr(t, people, ctResolve(t, "co-1", 2, "co-3", x, x, y), x, y); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("involved top peer resolved: %v", err)
	}
	alone := ctResolve(t, gtOwner, 1, "co-3", x, x, y)
	if err := ctErr(t, people, alone, x, y); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("one of two uninvolved top peers resolved alone: %v", err)
	}
	joint := alone
	joint.Signatures = append(joint.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-co-4"}, Sig: []byte{1}})
	st, _ = ctState(t, people, x, y, joint)
	if st.Contested["co-3"] != nil {
		t.Fatal("joint resolve did not apply")
	}
}

func TestG3Contest_SeniorityWhenNoResolverNeverEmptySet(t *testing.T) {
	people := []ctP{{"co-1", RankCoOwner}, {"co-2", RankCoOwner}}
	on := ctOn(t)
	x, y := ctRevoke(t, gtOwner, 1, "cred-co-2", on), ctRevoke(t, "co-1", 1, "cred-co-2", on)
	st, _ := ctState(t, people, x, y)
	if st.Contested["co-2"] == nil {
		t.Fatal("not contested")
	}
	// No uninvolved top peer: the empty set never resolves; seniority does.
	if err := ctErr(t, people, ctResolve(t, "co-1", 2, "co-2", y, x, y), x, y); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("junior's entry won with no resolver: %v", err)
	}
	st, _ = ctState(t, people, x, y, ctResolve(t, "co-1", 2, "co-2", x, x, y))
	if st.Contested["co-2"] != nil || st.Pending[gtHash(t, y)].Status != PendingSuperseded {
		t.Fatal("seniority resolve did not apply")
	}
}

func TestG3Contest_AgentHostFieldResolvedTheSameWay(t *testing.T) {
	on := ctOn(t)
	h1 := rvE(t, "cred-adm-a", 1, KindAgentHostSet, AgentHostSetBody{Agent: "agent-1", Node: "node-h1"}, on)
	h2 := rvE(t, "cred-adm-b", 1, KindAgentHostSet, AgentHostSetBody{Agent: "agent-1", Node: "node-h2"}, on)
	st, _ := ctState(t, ctAdmins, h1, h2)
	if rec := st.Contested["agent-1"]; rec == nil || rec.Kind != "agent_host" {
		t.Fatalf("agent host not contested: %+v", rec)
	}
	res := ctSheet(ctResolve(t, gtOwner, 1, "agent-1", h2, h1, h2))
	st, _ = ctState(t, ctAdmins, h1, h2, res)
	if st.Contested["agent-1"] != nil || st.AgentHosts["agent-1"] == nil || st.AgentHosts["agent-1"].Host != "node-h2" {
		t.Fatalf("agent host resolve: %+v", st.AgentHosts["agent-1"])
	}
}

func TestG3Contest_ResolveNeedsAContest(t *testing.T) {
	x, _ := ctContest(t)
	if err := ctErr(t, ctAdmins, ctSheet(ctResolve(t, gtOwner, 1, "adm-c", x, x)), x); !errors.Is(err, ErrConflict) {
		t.Fatalf("resolve without a contest: %v", err)
	}
}

// Three arrival orders of one contest log give one state (fold-level
// ThreeNode, D12).
func TestG3Contest_ThreeArrivalOrdersAgree(t *testing.T) {
	x, y := ctContest(t)
	res := ctSheet(ctResolve(t, gtOwner, 1, "adm-c", x, x, y))
	log := rkLog(t, TemplateHousehold)
	seed := ctSeed(gtHash(t, log[1]), ctAdmins)
	var want string
	for _, extra := range [][]entry.Entry{{x, y, res}, {res, y, x}, {y, res, x}} {
		st := rvApply(t, append(append([]entry.Entry{}, log...), extra...), seed)
		h, err := st.Hash()
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = h
		} else if h != want {
			t.Fatal("arrival orders disagree")
		}
	}
}

// ctGrant is a grant.issue of id for adult-q by who, from who's personal
// device; ctUngrant revokes it.
func ctGrant(t *testing.T, who string, seq uint64, id string, parents ...entry.Entry) entry.Entry {
	e := rvE(t, ctCred(who), seq, KindGrantIssue, gtIssueBody(id, "adult-q", gtExpiry, gtNowMs), parents...)
	return ppSigned(t, e, ppDev(who), who)
}

func ctUngrant(t *testing.T, who string, seq uint64, id string, parents ...entry.Entry) entry.Entry {
	return rvE(t, ctCred(who), seq, KindGrantRevoke, GrantRevokeBody{ID: id}, parents...)
}

// ctFlips is n rounds of granter issuing a grant for adult-q and revoker
// revoking it, in a chain.
func ctFlips(t *testing.T, granter, revoker string, n int) []entry.Entry {
	var out []entry.Entry
	tip := ctOn(t)
	for i := 1; i <= n; i++ {
		id := "grant-f" + string(rune('0'+i))
		g := ctGrant(t, granter, uint64(2*i), id, tip)
		r := ctUngrant(t, revoker, uint64(2*i+1), id, g)
		out = append(out, g, r)
		tip = r
	}
	return out
}

func ctCards(st *State, kind string) int {
	n := 0
	for _, c := range st.OwnerCards {
		if c.Kind == kind {
			n++
		}
	}
	return n
}

// Rule 8: three grant-and-revoke flip-flops between two users on one subject
// in a row raise one informational owner card; the revokes apply as usual.
func TestG3Contest_FlipFlopOwnerCardInformational(t *testing.T) {
	two := ctFlips(t, "adm-a", "adm-b", 2)
	st, _ := ctState(t, ctAdmins, two...)
	if ctCards(st, OwnerCardFlipFlop) != 0 {
		t.Fatal("card after two flip-flops")
	}
	three := ctFlips(t, "adm-a", "adm-b", 3)
	st, _ = ctState(t, ctAdmins, three...)
	if len(st.Rejected) != 0 {
		t.Fatalf("flip-flop entries refused: %v", st.Rejected)
	}
	if ctCards(st, OwnerCardFlipFlop) != 1 {
		t.Fatalf("cards after three flip-flops: %d", ctCards(st, OwnerCardFlipFlop))
	}
	card := st.OwnerCards[len(st.OwnerCards)-1]
	if card.Subject != "adult-q" || card.Entry != gtHash(t, three[5]) {
		t.Fatalf("card: %+v", card)
	}
	for _, id := range []string{"grant-f1", "grant-f2", "grant-f3"} {
		if g := st.Grants[id]; g == nil || g.RevokedIn == "" {
			t.Fatalf("%s: the card changed the grants", id)
		}
	}
	// One user issuing and revoking is no flip-flop between two users.
	st, _ = ctState(t, ctAdmins, ctFlips(t, "adm-a", "adm-a", 3)...)
	if ctCards(st, OwnerCardFlipFlop) != 0 {
		t.Fatal("card for one user's own grants")
	}
	// Three orders agree.
	log := rkLog(t, TemplateHousehold)
	seed := ctSeed(gtHash(t, log[1]), ctAdmins)
	var want string
	for _, order := range [][]entry.Entry{three, {three[5], three[3], three[1], three[4], three[2], three[0]}} {
		h, err := rvApply(t, append(append([]entry.Entry{}, log...), order...), seed).Hash()
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = h
		} else if h != want {
			t.Fatal("orders disagree")
		}
	}
}

// G3-FX7: a pending revoke from a live junior voids none of the senior's
// entries; the void runs only when it completes, causally from the
// completing approval.
func TestG3Contest_PendingRevokeDoesNotVoid(t *testing.T) {
	people := append([]ctP{{"adult-q", RankAdult}}, ctTwoTop...)
	on := ctOn(t)
	y := ctRevoke(t, "co-1", 1, "cred-owner-p", on)
	e := ctPick(t, func(seq uint64) entry.Entry { return ctRevoke(t, gtOwner, seq, "cred-adult-q", on) }, y, true)
	st, _ := ctState(t, people, e, y)
	if p := st.Pending[gtHash(t, y)]; p == nil || p.Status != PendingOpen {
		t.Fatalf("junior's revoke not pending: %+v", p)
	}
	if ctVoided(st, gtHash(t, e)) || ctStatus(st, "cred-adult-q") != CredRevoked {
		t.Fatalf("a pending revoke voided the senior's entry: %s", ctStatus(st, "cred-adult-q"))
	}
	// The senior consents without having seen its own entry e: e is void.
	a := ppApprove(t, gtOwner, 7, y, ppDev(gtOwner), y)
	st, _ = ctState(t, people, e, y, a)
	if ctStatus(st, "cred-owner-p") != CredRevoked {
		t.Fatalf("approval did not complete: %s", ctStatus(st, "cred-owner-p"))
	}
	if !ctVoided(st, gtHash(t, e)) || ctStatus(st, "cred-adult-q") != CredActive {
		t.Fatalf("completion did not void the concurrent entry: %s", ctStatus(st, "cred-adult-q"))
	}
}

// G3-FX7: a refused revoke voids nothing.
func TestG3Contest_RefusedRevokeVoidsNothing(t *testing.T) {
	people := append([]ctP{{"adult-r", RankAdult}}, ctAdmins...)
	on := ctOn(t)
	z := ctRevoke(t, "adult-r", 1, "cred-adm-a", on)
	e := ctPick(t, func(seq uint64) entry.Entry { return ctRevoke(t, "adm-a", seq, "cred-adult-q", on) }, z, true)
	st, _ := ctState(t, people, e, z)
	if _, refused := st.Rejected[gtHash(t, z)]; !refused {
		t.Fatal("lower rank revoke was not refused")
	}
	if ctVoided(st, gtHash(t, e)) || ctStatus(st, "cred-adult-q") != CredRevoked {
		t.Fatalf("a refused revoke voided an entry: %s", ctStatus(st, "cred-adult-q"))
	}
}
