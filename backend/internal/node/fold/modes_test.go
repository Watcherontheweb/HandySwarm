package fold

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-28 tests: mode.switch and templates, and the Gate 2 refusals turned into
// mode checks. Internal package: reuses the G3-22 rv* helpers and seeds
// people straight into a state where the log cannot create them yet.

func mdSwitch(t *testing.T, seq uint64, mode, template string, parents ...entry.Entry) entry.Entry {
	return rvE(t, "cred-owner", seq, KindModeSwitch, ModeSwitchBody{Mode: mode, Template: template}, parents...)
}

// mdMulti folds genesis and a switch to multi with template, then returns
// the state and the log.
func mdMulti(t *testing.T, template string) (*State, []entry.Entry) {
	t.Helper()
	g := gtGenesis(t)
	on := mdSwitch(t, 2, ModeMulti, template, g)
	log := []entry.Entry{g, on}
	st := rvApply(t, log, nil)
	if why, bad := st.Rejected[gtHash(t, on)]; bad {
		t.Fatalf("switch on refused: %s", why)
	}
	return st, log
}

func mdErr(t *testing.T, st *State, e entry.Entry) error {
	t.Helper()
	_, err := Apply(st, e, allowAllVerifier{})
	return err
}

func TestG3Modes_SoloOwnerSwitchesOn(t *testing.T) {
	st, log := mdMulti(t, TemplateHousehold)
	if !Multi(st) || !Household(st) || st.Mode == ModeSolo {
		t.Fatalf("mode %q", st.Mode)
	}
	g := log[0]
	cases := map[string]struct {
		e    entry.Entry
		want error
	}{
		"unknown mode":       {mdSwitch(t, 2, "many", TemplateCompany, g), ErrInvalidBody},
		"unknown template":   {mdSwitch(t, 2, ModeMulti, "club", g), ErrInvalidBody},
		"no template":        {mdSwitch(t, 2, ModeMulti, "", g), ErrInvalidBody},
		"solo to solo":       {mdSwitch(t, 2, ModeSolo, "", g), ErrConflict},
		"solo with template": {mdSwitch(t, 2, ModeSolo, TemplateCompany, g), ErrInvalidBody},
	}
	for name, c := range cases {
		fresh := rvApply(t, []entry.Entry{g}, nil)
		if err := mdErr(t, fresh, c.e); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// Only the owner switches.
	fresh := rvApply(t, []entry.Entry{g}, nil)
	fresh.Principals["adult-1"] = &Principal{ID: "adult-1", AccountType: AccountHuman, Rank: RankAdult, CreatedIn: fresh.Genesis}
	fresh.Credentials["cred-adult"] = &Credential{ID: "cred-adult", Principal: "adult-1", Status: CredActive, AddedBy: fresh.Genesis, ActivatedBy: fresh.Genesis}
	byAdult := rvE(t, "cred-adult", 1, KindModeSwitch, ModeSwitchBody{Mode: ModeMulti, Template: TemplateCompany}, g)
	if err := mdErr(t, fresh, byAdult); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("switch by an adult: %v", err)
	}
	// Multi to multi with another template is not a solo change.
	again := mdSwitch(t, 3, ModeMulti, TemplateHousehold, log[1])
	if err := mdErr(t, st, again); !errors.Is(err, ErrConflict) {
		t.Fatalf("same template again: %v", err)
	}
}

func TestG3Modes_SwitchOffNeedsPeer(t *testing.T) {
	st, log := mdMulti(t, TemplateCompany)
	off := mdSwitch(t, 3, ModeSolo, "", log[1])
	if err := mdErr(t, st, off); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	p := st.Pending[gtHash(t, off)]
	if p == nil || p.Kind != KindModeSwitch || p.Status != PendingOpen || !Multi(st) {
		t.Fatalf("switch off must be pending: %+v mode %q", p, st.Mode)
	}
	// A second pending switch-off is refused.
	off2 := mdSwitch(t, 4, ModeSolo, "", off)
	if err := mdErr(t, st, off2); !errors.Is(err, ErrConflict) {
		t.Fatalf("second switch-off: %v", err)
	}
	// The peer approval (G3-31) completes it through CompleteModeSwitch.
	if err := CompleteModeSwitch(st, gtHash(t, off), "approval-entry"); err != nil {
		t.Fatal(err)
	}
	if Multi(st) || st.Pending[gtHash(t, off)].Status != PendingApproved {
		t.Fatalf("after approval: mode %q pending %+v", st.Mode, st.Pending[gtHash(t, off)])
	}
	if err := CompleteModeSwitch(st, gtHash(t, off), "again"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second completion: %v", err)
	}
	// Refused while another adult or higher exists (flag 1 default).
	st, log = mdMulti(t, TemplateCompany)
	st.Principals["adult-1"] = &Principal{ID: "adult-1", AccountType: AccountHuman, Rank: RankAdult, CreatedIn: st.Genesis}
	if err := mdErr(t, st, mdSwitch(t, 3, ModeSolo, "", log[1])); !errors.Is(err, ErrConflict) {
		t.Fatalf("switch off with another adult: %v", err)
	}
	// An agent or a minor does not block it.
	st, log = mdMulti(t, TemplateHousehold)
	st.Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAgent, CreatedIn: st.Genesis}
	if err := mdErr(t, st, mdSwitch(t, 3, ModeSolo, "", log[1])); err != nil {
		t.Fatalf("switch off with only an agent: %v", err)
	}
}

func TestG3Modes_SoloRefusalsUnchanged(t *testing.T) {
	if !errors.Is(ErrNotInSoloMode, ErrNotInGate2) || !errors.Is(ErrNotInGate2, ErrNotInSoloMode) {
		t.Fatal("ErrNotInSoloMode and ErrNotInGate2 must be the same refusal")
	}
	g := gtGenesis(t)
	for name, e := range map[string]entry.Entry{
		"rank.change":    rvE(t, "cred-owner", 2, KindRankChange, map[string]string{}, g),
		"peer.approve":   rvE(t, "cred-owner", 2, KindPeerApprove, map[string]string{}, g),
		"coowner create": rvCreateRank(t, 2, "co-1", AccountHuman, RankCoOwner, g),
		"minor create":   rvCreateRank(t, 2, "minor-1", AccountHuman, RankMinor, g),
	} {
		st := rvApply(t, []entry.Entry{g}, nil)
		if err := mdErr(t, st, e); !errors.Is(err, ErrNotInSoloMode) {
			t.Errorf("%s in solo mode: %v", name, err)
		}
	}
}

func rvCreateRank(t *testing.T, seq uint64, id, typ, rank string, parents ...entry.Entry) entry.Entry {
	return rvE(t, "cred-owner", seq, KindPrincipalCreate, PrincipalCreateBody{ID: id, AccountType: typ, Rank: rank, DisplayNameOpaque: "opaque-" + id}, parents...)
}

func TestG3Modes_MultiKindsReachRules(t *testing.T) {
	st, log := mdMulti(t, TemplateHousehold)
	on := log[1]
	// No rule registered yet: refused as not yet available, not as solo.
	// (minor creation: G3-29 registered rank.change, G3-31 peer.approve,
	// G3-32 co-owner creation.)
	probe := rvCreateRank(t, 3, "minor-1", AccountHuman, RankMinor, on)
	err := mdErr(t, st, probe)
	if !errors.Is(err, ErrNotYet) || errors.Is(err, ErrNotInSoloMode) {
		t.Fatalf("minor creation in multi without a rule: %v", err)
	}
	called := map[string]int{}
	fake := func(name string) MultiRule {
		return func(_ *State, _ entry.Entry, hash string) ([]Event, error) {
			called[name]++
			return []Event{{Kind: "test." + name, Subject: hash}}, nil
		}
	}
	for _, name := range []string{KindRankChange, KindPeerApprove, MultiOwnership, MultiHouseholdRank, MultiPeerApproval, MultiOtherPerson} {
		restore := setMultiRule(name, fake(name))
		defer restore()
	}
	st, log = mdMulti(t, TemplateHousehold)
	on = log[1]
	st.Principals["adult-1"] = &Principal{ID: "adult-1", AccountType: AccountHuman, Rank: RankAdult, CreatedIn: st.Genesis}
	st.Credentials["cred-adult"] = &Credential{ID: "cred-adult", Principal: "adult-1", Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
	entries := []entry.Entry{
		rvE(t, "cred-owner", 3, KindRankChange, map[string]string{}, on),
		rvE(t, "cred-owner", 4, KindPeerApprove, map[string]string{}, on),
		rvCreateRank(t, 5, "co-1", AccountHuman, RankCoOwner, on),
		rvCreateRank(t, 6, "minor-1", AccountHuman, RankMinor, on),
		rvCreateRank(t, 7, "adult-2", AccountHuman, RankAdult, on),
		rvE(t, "cred-owner", 8, KindNodeEnrol, NodeEnrolBody{Key: gtHexKey(t, "node-m"), Tier: TierTrusted}, on),
		rvE(t, "cred-owner", 9, KindCredentialRevoke, TargetBody{Target: "cred-adult"}, on),
	}
	for _, e := range entries {
		if err := mdErr(t, st, e); err != nil {
			t.Fatalf("%s in multi mode did not reach its rule: %v", e.Kind, err)
		}
	}
	want := map[string]int{KindRankChange: 1, KindPeerApprove: 1, MultiOwnership: 1, MultiHouseholdRank: 1, MultiPeerApproval: 2, MultiOtherPerson: 1}
	for k, n := range want {
		if called[k] != n {
			t.Errorf("rule %s called %d times, want %d", k, called[k], n)
		}
	}
}

func TestG3Modes_HouseholdFeaturesOnlyInHouseholdTemplate(t *testing.T) {
	restore := setMultiRule(MultiHouseholdRank, func(*State, entry.Entry, string) ([]Event, error) { return nil, nil })
	defer restore()
	for _, tpl := range []string{TemplateCompany, TemplateOther, TemplateHousehold} {
		st, log := mdMulti(t, tpl)
		if TemplateAllows(st, FeatureHousehold) != (tpl == TemplateHousehold) {
			t.Errorf("%s: TemplateAllows household = %v", tpl, TemplateAllows(st, FeatureHousehold))
		}
		if !TemplateAllows(st, FeatureMultiUser) || TemplateAllows(st, "no-such-feature") {
			t.Errorf("%s: feature answers wrong", tpl)
		}
		err := mdErr(t, st, rvCreateRank(t, 3, "minor-1", AccountHuman, RankMinor, log[1]))
		if tpl == TemplateHousehold && err != nil {
			t.Errorf("household template refused a minor: %v", err)
		}
		if tpl != TemplateHousehold && !errors.Is(err, ErrNotInTemplate) {
			t.Errorf("%s template: minor create %v, want ErrNotInTemplate", tpl, err)
		}
	}
	solo := rvApply(t, []entry.Entry{gtGenesis(t)}, nil)
	if TemplateAllows(solo, FeatureHousehold) || TemplateAllows(solo, FeatureMultiUser) || Multi(solo) || Household(solo) {
		t.Fatal("solo mode allows a multi-user feature")
	}
}

func TestG3Modes_IdleNeverRefusedInMulti(t *testing.T) {
	g := gtGenesis(t)
	never := rvE(t, "cred-owner", 2, KindSessionIdleLimit, IdleLimitBody{Principal: gtOwner, Never: true}, g)
	st := rvApply(t, []entry.Entry{g, never}, nil)
	if why, bad := st.Rejected[gtHash(t, never)]; bad {
		t.Fatalf("never refused in solo with one user: %s", why)
	}
	st, log := mdMulti(t, TemplateCompany)
	never = rvE(t, "cred-owner", 3, KindSessionIdleLimit, IdleLimitBody{Principal: gtOwner, Never: true}, log[1])
	if err := mdErr(t, st, never); !errors.Is(err, ErrIdleNeverInMulti) {
		t.Fatalf("never in multi mode: %v", err)
	}
	finite := rvE(t, "cred-owner", 4, KindSessionIdleLimit, IdleLimitBody{Principal: gtOwner, LimitMs: IdleLimitMinMs}, log[1])
	if err := mdErr(t, st, finite); err != nil {
		t.Fatalf("finite limit in multi mode: %v", err)
	}
}

func TestG3Modes_ThreeNode(t *testing.T) {
	g := gtGenesis(t)
	on := mdSwitch(t, 2, ModeMulti, TemplateHousehold, g)
	x := rvCreate(t, "cred-owner", 3, "agent-m", on)
	off := mdSwitch(t, 4, ModeSolo, "", on) // concurrent with x
	st := rvFold(t, []entry.Entry{g, on, x, off})
	if !Multi(st) || st.Pending[gtHash(t, off)] == nil || st.Principals["agent-m"] == nil {
		t.Fatalf("mode %q pending %v", st.Mode, st.Pending[gtHash(t, off)])
	}
}
