package fold

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-29 tests: ranks, rank changes, capability superset and seniority by
// tenure. The household runs in multi-user mode; its people are seeded after
// genesis (their creation rules are later slices), all created in the mode
// switch entry.

var rkPeople = []struct{ id, rank, cred string }{
	{"co-1", RankCoOwner, "cred-co"},
	{"admin-1", RankAdmin, "cred-admin"},
	{"adult-1", RankAdult, "cred-a1"},
	{"adult-2", RankAdult, "cred-a2"},
	{"conv-1", RankConverted, "cred-conv"},
	{"minor-1", RankMinor, "cred-minor"},
}

func rkSeed(on string) func(*State) {
	return func(st *State) {
		g := st.Genesis
		// The seed is attributed to genesis in the fact history, so views see it.
		before := snapshotFacts(st)
		defer func() { recordFacts(st, before, snapshotFacts(st), g, st.pos[g]) }()
		for _, p := range rkPeople {
			st.Principals[p.id] = &Principal{ID: p.id, AccountType: AccountHuman, Rank: p.rank, CreatedBy: gtOwner, CreatedIn: on}
			st.Credentials[p.cred] = &Credential{ID: p.cred, Principal: p.id, Alg: -7, Device: "dev-" + p.id, Status: CredActive, AddedBy: g, ActivatedBy: g}
			st.Devices["dev-"+p.id] = &Device{ID: "dev-" + p.id, Node: "dev-" + p.id, Principal: p.id, Tier: devTierPersonal, RegisteredIn: g}
		}
	}
}

// rkLog is genesis plus the switch to multi-user mode with template.
func rkLog(t *testing.T, template string) []entry.Entry {
	g := gtGenesis(t)
	return []entry.Entry{g, mdSwitch(t, 2, ModeMulti, template, g)}
}

func rkState(t *testing.T, log []entry.Entry, extra ...entry.Entry) *State {
	t.Helper()
	return rvApply(t, append(append([]entry.Entry{}, log...), extra...), rkSeed(gtHash(t, log[1])))
}

func rkRank(t *testing.T, cred string, seq uint64, principal, rank string, parents ...entry.Entry) entry.Entry {
	return rvE(t, cred, seq, KindRankChange, RankChangeBody{Principal: principal, Rank: rank}, parents...)
}

func rkErr(t *testing.T, log []entry.Entry, e entry.Entry) error {
	t.Helper()
	return mdErr(t, rkState(t, log), e)
}

func rkApplied(t *testing.T, st *State, es ...entry.Entry) {
	t.Helper()
	for _, e := range es {
		if why, bad := st.Rejected[gtHash(t, e)]; bad {
			t.Fatalf("%s refused: %s", e.Kind, why)
		}
	}
}

// rkView is the view at the given heads.
func rkView(t *testing.T, st *State, heads ...entry.Entry) *View {
	t.Helper()
	probe := rvE(t, "cred-owner", 999, "probe", map[string]string{}, heads...)
	v := AtParents(st, probe)
	if v == nil {
		t.Fatal("no view at the heads")
	}
	return v
}

func TestG3Ranks_PromotionPending(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	p := rkRank(t, "cred-admin", 1, "adult-1", RankAdmin, on)
	st := rkState(t, log, p)
	rkApplied(t, st, p)
	pc := st.Pending[gtHash(t, p)]
	if pc == nil || pc.Kind != KindRankChange || pc.Status != PendingOpen || pc.Subject != "adult-1" || pc.Author != "admin-1" {
		t.Fatalf("pending: %+v", pc)
	}
	if RankOf(rkView(t, st, p), "adult-1") != RankAdult || st.Principals["adult-1"].Rank != RankAdult {
		t.Fatal("a promotion applied before its approval")
	}
	ev, err := CompleteRankChange(st, pc, "approval-1")
	if err != nil || len(ev) != 1 || ev[0].Kind != EventRankChanged {
		t.Fatalf("complete: %v %+v", err, ev)
	}
	if st.Principals["adult-1"].Rank != RankAdmin || st.Ranks["adult-1"] != RankAdmin || st.Tenure["adult-1"] != "approval-1" || pc.Status != PendingApproved {
		t.Fatalf("after approval: %+v %q %+v", st.Principals["adult-1"], st.Tenure["adult-1"], pc)
	}
	if _, err := CompleteRankChange(st, pc, "approval-2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second completion: %v", err)
	}
	// Refusals, each on a fresh state.
	for name, c := range map[string]struct {
		e    entry.Entry
		want error
	}{
		"above the author's rank": {rkRank(t, "cred-a1", 1, "adult-2", RankAdmin, on), ErrNotAuthorized},
		"to owner":                {rkRank(t, "cred-owner", 3, "adult-1", RankOwner, on), ErrInvalidBody},
		"to agent":                {rkRank(t, "cred-owner", 3, "adult-1", RankAgent, on), ErrInvalidBody},
		"unknown rank":            {rkRank(t, "cred-owner", 3, "adult-1", "duke", on), ErrInvalidBody},
		"same rank":               {rkRank(t, "cred-owner", 3, "adult-1", RankAdult, on), ErrConflict},
		"unknown principal":       {rkRank(t, "cred-owner", 3, "nobody", RankAdmin, on), ErrNotAuthorized},
		"own rank":                {rkRank(t, "cred-admin", 1, "admin-1", RankCoOwner, on), ErrNotAuthorized},
		"co-owner by an admin":    {rkRank(t, "cred-admin", 1, "adult-1", RankCoOwner, on), ErrNotAuthorized},
		"unknown field":           {rvE(t, "cred-owner", 3, KindRankChange, map[string]string{"principal": "adult-1", "rank": RankAdmin, "x": "y"}, on), ErrInvalidBody},
	} {
		if err := rkErr(t, log, c.e); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
	// An agent's rank never changes.
	st = rkState(t, log)
	st.Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAgent, CreatedIn: gtHash(t, on)}
	if err := mdErr(t, st, rkRank(t, "cred-owner", 3, "agent-1", RankAdult, on)); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("agent rank: %v", err)
	}
}

func TestG3Ranks_DemotionLowerAtOnce(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	d := rkRank(t, "cred-owner", 3, "adult-1", RankConverted, on)
	st := rkState(t, log, d)
	rkApplied(t, st, d)
	if st.Principals["adult-1"].Rank != RankConverted || st.Ranks["adult-1"] != RankConverted || len(st.Pending) != 0 {
		t.Fatalf("demotion: %+v pending %d", st.Principals["adult-1"], len(st.Pending))
	}
	if RankOf(rkView(t, st, d), "adult-1") != RankConverted || RankOf(rkView(t, st, on), "adult-1") != RankAdult {
		t.Fatal("RankOf does not follow the view")
	}
	by := rkRank(t, "cred-admin", 1, "adult-2", RankMinor, on)
	rkApplied(t, rkState(t, log, by), by)
	for name, c := range map[string]struct {
		e    entry.Entry
		want error
	}{
		"equal rank (G3-34)":   {rkRank(t, "cred-owner", 3, "co-1", RankAdmin, on), nil}, // contest.go decides; contest_test.go covers it
		"higher-ranked target": {rkRank(t, "cred-a1", 1, "admin-1", RankAdult, on), ErrNotAuthorized},
		"by a converted":       {rkRank(t, "cred-conv", 1, "minor-1", RankMinor, on), ErrNotAuthorized},
	} {
		if err := rkErr(t, log, c.e); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
	// Household ranks need the household template.
	company := rkLog(t, TemplateCompany)
	if err := rkErr(t, company, rkRank(t, "cred-owner", 3, "adult-1", RankConverted, company[1])); !errors.Is(err, ErrNotInTemplate) {
		t.Errorf("converted outside the household template: %v", err)
	}
	if err := rkErr(t, company, rkRank(t, "cred-owner", 3, "adult-1", RankMinor, company[1])); !errors.Is(err, ErrNotInTemplate) {
		t.Errorf("minor outside the household template: %v", err)
	}
}

func TestG3Ranks_NoUnsignedChange(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	// Solo mode: the Gate 2 refusal.
	g := log[0]
	solo := rvApply(t, []entry.Entry{g}, nil)
	if err := mdErr(t, solo, rkRank(t, "cred-owner", 2, gtOwner, RankAdmin, g)); !errors.Is(err, ErrNotInSoloMode) {
		t.Errorf("solo: %v", err)
	}
	node := rkRank(t, "", 1, "adult-1", RankConverted, on)
	node.Signer = entry.Signer{Kind: entry.SignerNode, ID: gtHexKey(t, gtNodeA)}
	sheet := smBySheet(rkRank(t, "", 1, "adult-1", RankConverted, on), 0x53)
	unknown := rkRank(t, "cred-nobody", 1, "adult-1", RankConverted, on)
	for name, e := range map[string]entry.Entry{"node-signed": node, "sheet-signed": sheet, "unknown credential": unknown} {
		if err := rkErr(t, log, e); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Other entries never move a rank.
	st := rkState(t, log)
	before := map[string]string{}
	for id, p := range st.Principals {
		before[id] = p.Rank
	}
	others := rkOthers(t, 3, on)
	st = rkState(t, log, others...)
	rkApplied(t, st, others...)
	for id, p := range st.Principals {
		if before[id] != p.Rank {
			t.Errorf("%s moved from %s to %s without a rank entry", id, before[id], p.Rank)
		}
	}
	if len(st.Ranks) != 0 || len(st.Tenure) != 0 {
		t.Errorf("ranks or tenure written without a rank entry: %v %v", st.Ranks, st.Tenure)
	}
	// Only ranks.go writes the rank and tenure maps.
	files, _ := filepath.Glob("*.go")
	write := regexp.MustCompile(`\.(Ranks|Tenure)\[[^\]]*\]\s*=[^=]`)
	for _, f := range files {
		if f == "ranks.go" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if write.Match(src) {
			t.Errorf("%s writes the rank or tenure map", f)
		}
	}
}

// rkOthers are entries that are not rank changes: role edits, a credential
// change for adult-1 and a sheet recovery.
func rkOthers(t *testing.T, seq uint64, on entry.Entry) []entry.Entry {
	ws := rvE(t, "cred-owner", seq, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "opaque-ws"}, on)
	mem := rvE(t, "cred-owner", seq+1, KindMemberAdd, MemberAddBody{Workspace: "ws-1", Principal: "adult-1"}, ws)
	role := rvE(t, "cred-owner", seq+2, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "opaque-role"}, mem)
	edit := rvE(t, "cred-owner", seq+3, KindRoleEdit, RoleEditBody{ID: "role-1", Name: "opaque-role-2"}, role)
	add := rvE(t, "cred-a1b", 1, KindCredentialAdd, CredentialAddBody{Principal: "adult-1", CredentialID: "cred-a1b", PubCOSE: []byte{3, 3}, Alg: -7, Device: "dev-adult-1", AuthorPendingSeq: 1}, edit)
	appr := rvE(t, "cred-a1", 1, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	return []entry.Entry{ws, mem, role, edit, add, appr}
}

func TestG3Ranks_SeniorityByTenure(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	d1 := rkRank(t, "cred-owner", 3, "adult-1", RankConverted, on)
	d2 := rkRank(t, "cred-admin", 1, "adult-2", RankConverted, on)
	st := rkState(t, log, d1, d2)
	rkApplied(t, st, d1, d2)
	v := rkView(t, st, d1, d2)
	if !Senior(v, gtOwner, "co-1") || Senior(v, "co-1", gtOwner) {
		t.Error("the owner's tenure starts at genesis")
	}
	if !Senior(v, "conv-1", "adult-1") || Senior(v, "adult-1", "conv-1") {
		t.Error("a tenure in the causal past is senior")
	}
	h1, h2 := gtHash(t, d1), gtHash(t, d2)
	if Senior(v, "adult-1", "adult-2") != (h1 < h2) || Senior(v, "adult-2", "adult-1") != (h2 < h1) {
		t.Error("concurrent tenures are ordered by entry hash")
	}
	// Same tenure entry: ordered by principal id, never both.
	if Senior(v, "admin-1", "co-1") == Senior(v, "co-1", "admin-1") {
		t.Error("seniority is not a strict order")
	}
	if Senior(v, "adult-1", "adult-1") {
		t.Error("a principal is senior to itself")
	}
}

func TestG3Ranks_SeniorityNotFlippedByRoleEditOrRecovery(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	d1 := rkRank(t, "cred-owner", 3, "adult-1", RankConverted, on)
	d2 := rkRank(t, "cred-admin", 1, "adult-2", RankConverted, on)
	st := rkState(t, log, d1, d2)
	ids := []string{gtOwner, "co-1", "admin-1", "adult-1", "adult-2", "conv-1", "minor-1"}
	order := func(v *View) map[string]bool {
		out := map[string]bool{}
		for _, a := range ids {
			for _, b := range ids {
				out[a+">"+b] = Senior(v, a, b)
			}
		}
		return out
	}
	want := order(rkView(t, st, d1, d2))
	tenure := map[string]string{}
	for _, id := range ids {
		tenure[id] = TenureOf(rkView(t, st, d1, d2), id)
	}
	others := rkOthers(t, 4, d1)
	rec := smBySheet(rvE(t, "", 1, KindSheetRecover, SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("0", 31) + "1", PreviousRecoveryHash: gtHash(t, log[0]),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: "node-rec"},
		NewSheet:   &SheetSpec{Generation: 2, SignPub: smPub(0x55), AgeRecipient: []byte{5, 5}},
	}, d2), 0x53)
	all := append(append([]entry.Entry{d1, d2}, others...), rec)
	st = rkState(t, log, all...)
	rkApplied(t, st, all...)
	heads := []entry.Entry{last(others), rec}
	got := order(rkView(t, st, heads...))
	for k, w := range want {
		if got[k] != w {
			t.Errorf("seniority %s flipped", k)
		}
	}
	for _, id := range ids {
		if TenureOf(rkView(t, st, heads...), id) != tenure[id] {
			t.Errorf("%s: a new tenure started without a rank change", id)
		}
	}
}

func TestG3Ranks_DemotionEndsTenure(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	st := rkState(t, log)
	if TenureOf(rkView(t, st, on), "adult-1") != gtHash(t, on) || TenureOf(rkView(t, st, on), gtOwner) != gtHash(t, log[0]) {
		t.Fatal("tenure starts at the activating entry, at genesis for the owner")
	}
	d := rkRank(t, "cred-owner", 3, "adult-1", RankConverted, on)
	st = rkState(t, log, d)
	if TenureOf(rkView(t, st, d), "adult-1") != gtHash(t, d) {
		t.Fatal("a demotion below the rank ends the tenure")
	}
	// A pending promotion does not.
	p := rkRank(t, "cred-owner", 3, "adult-1", RankAdmin, on)
	st = rkState(t, log, p)
	if TenureOf(rkView(t, st, p), "adult-1") != gtHash(t, on) {
		t.Fatal("a pending promotion started a tenure")
	}
}

func TestG3Ranks_OwnersCompareAuthorityCapabilities(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	st := rkState(t, log)
	// co-1 and adult-2 hold a data role the owner and adult-1 do not.
	st.SetB = &SetBTables{
		Members:     map[string]map[string]string{"m-co": {"id": "m-co", "workspace": "ws-1", "principal": "co-1", "status": setBStatusActive}, "m-a2": {"id": "m-a2", "workspace": "ws-1", "principal": "adult-2", "status": setBStatusActive}},
		MemberRoles: map[string]map[string]string{"mr-co": {"id": "mr-co", "member": "m-co", "role": "role-1"}, "mr-a2": {"id": "mr-a2", "member": "m-a2", "role": "role-1"}},
	}
	v := rkView(t, st, on)
	if !CapabilitySuperset(v, gtOwner, "co-1") || !CapabilitySuperset(v, "co-1", gtOwner) {
		t.Error("owners and co-owners compare authority capabilities, not data roles")
	}
	if CapabilitySuperset(v, "adult-1", "adult-2") || !CapabilitySuperset(v, "adult-2", "adult-1") {
		t.Error("data roles count below co-owner")
	}
	// The rank rule reads it: the admin lacks adult-2's data role.
	if err := mdErr(t, st, rkRank(t, "cred-admin", 1, "adult-2", RankConverted, on)); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("demotion without a capability superset: %v", err)
	}
	// Guardian links and acting-for count as capabilities.
	st = rkState(t, log)
	st.GuardianLinks["minor-1"] = []string{"adult-2"}
	v = rkView(t, st, on)
	if CapabilitySuperset(v, "adult-1", "adult-2") || !CapabilitySuperset(v, "adult-2", "adult-1") {
		t.Error("a guardian link is a capability")
	}
	st = rkState(t, log)
	st.Grants["grant-1"] = &GrantRecord{ID: "grant-1", ActingFor: "minor-1", IssuedIn: gtHash(t, on)}
	recordGrantIssuer(st, "grant-1", "adult-1")
	v = rkView(t, st, on)
	if CapabilitySuperset(v, "adult-2", "adult-1") || !CapabilitySuperset(v, "adult-1", "adult-2") {
		t.Error("acting-for is a capability")
	}
	if CapabilitySuperset(v, "adult-1", "nobody") || CapabilitySuperset(v, "nobody", "adult-1") {
		t.Error("an unknown principal has no capability set")
	}
}

func TestG3Ranks_ConvertedCannotApproveOrRecover(t *testing.T) {
	log := rkLog(t, TemplateHousehold)
	on := log[1]
	st := rkState(t, log)
	if st.CanApprove("conv-1") || CanRecover(rkView(t, st, on), "conv-1") {
		t.Error("a converted account approves or recovers")
	}
	if !st.CanApprove("adult-1") || !CanRecover(rkView(t, st, on), "adult-1") {
		t.Error("an adult approves and recovers")
	}
	d := rkRank(t, "cred-owner", 3, "adult-1", RankConverted, on)
	st = rkState(t, log, d)
	if st.CanApprove("adult-1") || CanRecover(rkView(t, st, d), "adult-1") {
		t.Error("a converted account approves or recovers after demotion")
	}
	if CanRecover(rkView(t, st, d), "minor-1") || CanRecover(rkView(t, st, d), "nobody") {
		t.Error("a minor or an unknown principal recovers")
	}
	// Until promoted.
	p := rkRank(t, "cred-owner", 3, "conv-1", RankAdult, on)
	st = rkState(t, log, p)
	if _, err := CompleteRankChange(st, st.Pending[gtHash(t, p)], "approval-1"); err != nil {
		t.Fatal(err)
	}
	if !st.CanApprove("conv-1") {
		t.Error("a promoted account cannot approve")
	}
}

func TestG3Ranks_ThreeNode(t *testing.T) {
	// Built from the log alone (no seed): in solo mode the owner creates an
	// admin and two adults at once, then switches to multi-user mode.
	g := gtGenesis(t)
	log := []entry.Entry{g}
	seq := uint64(2)
	ownerE := func(kind string, body any, parents ...entry.Entry) entry.Entry {
		e := rvE(t, "cred-owner", seq, kind, body, parents...)
		seq++
		log = append(log, e)
		return e
	}
	for _, p := range []struct{ id, rank string }{{"admin-1", RankAdmin}, {"adult-1", RankAdult}, {"adult-2", RankAdult}} {
		ownerE(KindPrincipalCreate, PrincipalCreateBody{ID: p.id, AccountType: AccountHuman, Rank: p.rank, DisplayNameOpaque: "opaque-" + p.id}, last(log))
	}
	on := mdSwitch(t, seq, ModeMulti, TemplateHousehold, last(log))
	seq++
	log = append(log, on)
	p := rkRank(t, "cred-owner", seq, "adult-1", RankAdmin, on)
	d1 := rkRank(t, "cred-owner", seq+1, "adult-2", RankConverted, p)
	d2 := rkRank(t, "cred-owner", seq+2, "admin-1", RankAdult, d1)
	others := rkOthers(t, seq+3, d1)[:4] // role edits
	all := append(append(append([]entry.Entry{}, log...), p, d1, d2), others...)
	st := rvFold(t, all) // three arrival orders, rebuild and canonical apply agree
	rkApplied(t, st, append(append(append([]entry.Entry{}, log...), p, d1, d2), others...)...)
	if st.Pending[gtHash(t, p)] == nil || st.Principals["adult-1"].Rank != RankAdult {
		t.Fatal("the promotion is not pending")
	}
	if st.Principals["adult-2"].Rank != RankConverted || st.Principals["admin-1"].Rank != RankAdult || st.Tenure["admin-1"] != gtHash(t, d2) {
		t.Fatal("demotions")
	}
}

func TestG3Ranks_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("ranks.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"time.", "\"time\"", "rand."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("ranks.go uses %s", bad)
		}
	}
}

func TestG3Ranks_RoleAndChannelInAWorkspace(t *testing.T) {
	// G3-FX3: a role or channel names its workspace, checked as a workspace
	// (it was checked as a principal).
	log := rkLog(t, TemplateHousehold)
	ws := rvE(t, "cred-owner", 3, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-1", Name: "opaque-ws"}, log[1])
	role := rvE(t, "cred-owner", 4, KindRoleCreate, RoleCreateBody{ID: "role-1", Name: "opaque-role", Workspace: "ws-1"}, ws)
	ch := rvE(t, "cred-owner", 5, KindChannelCreate, ChannelCreateBody{ID: "ch-1", Name: "opaque-ch", Workspace: "ws-1"}, role)
	st := rkState(t, log, ws, role, ch)
	rkApplied(t, st, ws, role, ch)
	if st.SetB.Roles["role-1"]["workspace"] != "ws-1" || st.SetB.Channels["ch-1"]["workspace"] != "ws-1" {
		t.Fatal("workspace not recorded")
	}
	// An unknown workspace is refused, and a principal id is not a workspace.
	for name, w := range map[string]string{"unknown workspace": "ws-none", "principal id": "adult-1"} {
		r := rvE(t, "cred-owner", 4, KindRoleCreate, RoleCreateBody{ID: "role-2", Name: "opaque-role", Workspace: w}, ws)
		c := rvE(t, "cred-owner", 4, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "opaque-ch", Workspace: w}, ws)
		for _, e := range []entry.Entry{r, c} {
			if err := mdErr(t, rkState(t, log, ws), e); err == nil {
				t.Errorf("%s %s: applied", e.Kind, name)
			}
		}
	}
}
