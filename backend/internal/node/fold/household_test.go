package fold

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-38: household guardian links, minor modes and conversion (plan 4.8,
// 3.7, 6.4a A1). The G3-30 household plus minor-m (created by adult-a, a
// minor-used device) and a pending passkey of adult-a.

const hhDay = int64(86_400_000)

func hhMut(st *State) {
	st.Principals["minor-m"] = &Principal{ID: "minor-m", AccountType: AccountHuman, Rank: RankMinor, CreatedBy: "adult-a", CreatedIn: st.Genesis}
	st.CreatedBy["minor-m"] = "adult-a"
	st.Devices["dev-minor-m"] = &Device{ID: "dev-minor-m", Node: "dev-minor-m", Principal: "minor-m", Tier: devTierPersonal, Tag: TagMinorUsed, RegisteredIn: st.Genesis}
	st.Credentials["cred-minor-m"] = &Credential{ID: "cred-minor-m", Principal: "minor-m", Alg: -7, Device: "dev-minor-m", Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
	st.Credentials["cred-adult-a-pend"] = &Credential{ID: "cred-adult-a-pend", Principal: "adult-a", Alg: -7, Device: "dev-adult-a", Status: CredPending, AddedBy: st.Genesis}
}

func hhCred(who string) string {
	if who == gtOwner {
		return "cred-owner-p"
	}
	return "cred-" + who
}

func hhE(t *testing.T, who string, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	return ppSigned(t, rvE(t, hhCred(who), seq, kind, body, parents...), ppDev(who), who)
}

// hhMinorUsed signs e with a client record of the tier minor_used.
func hhMinorUsed(t *testing.T, e entry.Entry, dev, who string) entry.Entry {
	t.Helper()
	if err := SignClientRecord(&e, ClientRecord{ClientNode: dev, Tier: TagMinorUsed, Principal: who}, gtDeviceKey(t, dev)); err != nil {
		t.Fatal(err)
	}
	return e
}

// hhFix links adult-a as minor-m's guardian (by the owner).
func hhFix(t *testing.T) (log []entry.Entry, link entry.Entry) {
	_, log = ipState(t)
	link = hhE(t, gtOwner, 10, KindGuardianLink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-a"}, log[1])
	return log, link
}

func hhState(t *testing.T, log []entry.Entry, extra ...entry.Entry) *State {
	return rcSeeded(t, log, hhMut, extra...)
}

func hhErr(t *testing.T, log []entry.Entry, e entry.Entry, before ...entry.Entry) string {
	t.Helper()
	st := hhState(t, log, append(before, e)...)
	return prRefused(t, st, e)
}

func hhMode(t *testing.T, who string, seq uint64, mode string, claimed, notAfter int64, parents ...entry.Entry) entry.Entry {
	return hhE(t, who, seq, KindMinorModeSet, MinorModeSetBody{Minor: "minor-m", Mode: mode, Scope: []string{"chat"}, NotAfterMs: notAfter, ClaimedMs: claimed}, parents...)
}

func TestG3Household_GuardianLinkByOwnerOrGuardian(t *testing.T) {
	log, link := hhFix(t)
	st := hhState(t, log, link)
	coApplied(t, st, link)
	if !contains(st.GuardianLinks["minor-m"], "adult-a") {
		t.Fatalf("guardian not linked: %v", st.GuardianLinks)
	}
	// An existing guardian links another; a stranger may not.
	more := hhE(t, "adult-a", 20, KindGuardianLink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-z"}, link)
	if why := hhErr(t, log, more, link); why != "" {
		t.Fatalf("guardian linking another: %s", why)
	}
	stranger := hhE(t, "adult-z", 20, KindGuardianLink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-z"}, link)
	if why := hhErr(t, log, stranger, link); why == "" {
		t.Fatal("a non-guardian linked itself")
	}
	un := hhE(t, gtOwner, 11, KindGuardianUnlink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-a"}, link)
	st = hhState(t, log, link, un)
	coApplied(t, st, un)
	if contains(st.GuardianLinks["minor-m"], "adult-a") {
		t.Fatal("unlink kept the guardian")
	}
}

func TestG3Household_SelfGrantImpossible(t *testing.T) {
	log, link := hhFix(t)
	for _, kind := range []string{KindMinorModeSet, KindMinorConvert} {
		var body any = MinorModeSetBody{Minor: "minor-m", Mode: "c"}
		if kind == KindMinorConvert {
			body = MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}
		}
		self := hhMinorUsed(t, rvE(t, "cred-minor-m", 1, kind, body, link), "dev-minor-m", "minor-m")
		if why := hhErr(t, log, self, link); why == "" {
			t.Fatalf("%s by its subject applied", kind)
		}
		// Not even from an adult device.
		self2 := ppSigned(t, rvE(t, "cred-minor-m", 1, kind, body, link), "dev-adult-a", "minor-m")
		if why := hhErr(t, log, self2, link); why == "" {
			t.Fatalf("%s by its subject from another device applied", kind)
		}
	}
}

const hhPhrase = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"

func TestG3Household_NonGuardianRefused(t *testing.T) {
	log, link := hhFix(t)
	m := hhMode(t, "adult-z", 20, "c", 0, 0, link)
	if why := hhErr(t, log, m, link); why == "" {
		t.Fatal("a non-guardian set a minor mode")
	}
	c := hhE(t, "adult-z", 20, KindMinorConvert, MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}, link)
	if why := hhErr(t, log, c, link); why == "" {
		t.Fatal("a non-guardian converted a minor")
	}
}

func TestG3Household_FromMinorUsedDeviceRefused(t *testing.T) {
	log, link := hhFix(t)
	m := hhMinorUsed(t, rvE(t, "cred-adult-a", 20, KindMinorModeSet, MinorModeSetBody{Minor: "minor-m", Mode: "c"}, link), "dev-minor-m", "adult-a")
	if why := hhErr(t, log, m, link); why == "" {
		t.Fatal("a guardian set a mode from a minor-used device")
	}
}

func TestG3Household_ModeBExpiryHonoured(t *testing.T) {
	log, link := hhFix(t)
	at := int64(1_000 * hhDay)
	ok := hhMode(t, "adult-a", 20, "b", at, at+hhDay, link)
	if why := hhErr(t, log, ok, link); why != "" {
		t.Fatalf("mode b window: %s", why)
	}
	expired := hhMode(t, "adult-a", 20, "b", at+2*hhDay, at+hhDay, link)
	if why := hhErr(t, log, expired, link); why == "" {
		t.Fatal("an already expired mode b window applied")
	}
	st := hhState(t, log, link, ok)
	if r := st.MinorModes["minor-m"]; r == nil || r.Mode != "b" || r.WindowMs != uint64(at+hhDay) {
		t.Fatalf("mode b record: %+v", r)
	}
}

func TestG3Household_ModeBMaxWindow(t *testing.T) {
	log, link := hhFix(t)
	at := int64(1_000 * hhDay)
	if why := hhErr(t, log, hhMode(t, "adult-a", 20, "b", at, at+7*hhDay, link), link); why != "" {
		t.Fatalf("seven-day window: %s", why)
	}
	if why := hhErr(t, log, hhMode(t, "adult-a", 20, "b", at, at+7*hhDay+1, link), link); why == "" {
		t.Fatal("a window over seven days applied")
	}
	if why := hhErr(t, log, hhMode(t, "adult-a", 20, "b", at, 0, link), link); why == "" {
		t.Fatal("a mode b window with no end applied")
	}
}

func TestG3Household_ModeBHasNoStartBound(t *testing.T) {
	log, link := hhFix(t)
	body := map[string]any{"minor": "minor-m", "mode": "b", "scope": []string{"chat"}, "not_after_ms": 2 * hhDay, "claimed_ms": hhDay, "from_ms": hhDay}
	e := hhE(t, "adult-a", 20, KindMinorModeSet, body, link)
	if why := hhErr(t, log, e, link); why == "" {
		t.Fatal("a mode b body with a start field applied")
	}
}

func TestG3Household_ModeCByOneGuardianImmediate(t *testing.T) {
	log, link := hhFix(t)
	m := hhMode(t, "adult-a", 20, "c", 0, 0, link)
	st := hhState(t, log, link, m)
	coApplied(t, st, m)
	if r := st.MinorModes["minor-m"]; r == nil || r.Mode != "c" {
		t.Fatalf("mode c not in force at once: %+v", r)
	}
	for _, p := range st.Pending {
		if p.Subject == "minor-m" {
			t.Fatal("mode c left a pending change")
		}
	}
	if _, ok := st.SessionsRevokedAt["minor-m"]; !ok {
		t.Fatal("mode c did not reset the minor's sessions")
	}
}

func TestG3Household_ConversionConvertedRankCannotApprove(t *testing.T) {
	log, link := hhFix(t)
	c := hhE(t, "adult-a", 20, KindMinorConvert, MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}, link)
	st := hhState(t, log, link, c)
	coApplied(t, st, c)
	if st.Principals["minor-m"].Rank != RankConverted {
		t.Fatalf("rank %s", st.Principals["minor-m"].Rank)
	}
	if st.CanApprove("minor-m") {
		t.Fatal("a converted account can approve")
	}
	if why := hhErr(t, log, hhE(t, "adult-a", 20, KindMinorConvert, MinorConvertBody{Minor: "minor-m"}, link), link); why == "" {
		t.Fatal("conversion without the typed confirmation applied")
	}
}

func TestG3Household_ConversionResetsSessionsSuspendsRules(t *testing.T) {
	log, link := hhFix(t)
	c := hhE(t, "adult-a", 20, KindMinorConvert, MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}, link)
	st := hhState(t, log, link, c)
	pos, _ := st.PosOf(gtHash(t, c))
	if st.SessionsRevokedAt["minor-m"] != pos {
		t.Fatalf("sessions reset at %d, want %d", st.SessionsRevokedAt["minor-m"], pos)
	}
	evs, err := Apply(hhState(t, log, link), c, allowAllVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.Kind+"/"+ev.Subject] = true
	}
	if !seen[EventMinorConverted+"/adult-z"] || !seen[EventMinorConverted+"/admin-1"] {
		t.Fatalf("push to every adult missing: %v", seen)
	}
}

func TestG3Household_PendingCredentialCannotConvert(t *testing.T) {
	log, link := hhFix(t)
	c := ppSigned(t, rvE(t, "cred-adult-a-pend", 1, KindMinorConvert, MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}, link), "dev-adult-a", "adult-a")
	if why := hhErr(t, log, c, link); why == "" {
		t.Fatal("a pending credential converted a minor")
	}
}

func TestG3Household_MinorUsedCeremoniesRefused(t *testing.T) {
	log, link := hhFix(t)
	// An adult's authority entry from a minor-used client is refused.
	e := hhMinorUsed(t, rvE(t, "cred-adult-a", 20, KindSessionRevoke, SessionRevokeBody{SessionID: "s-1"}, link), "dev-minor-m", "adult-a")
	if why := hhErr(t, log, e, link); why == "" {
		t.Fatal("an adult entry from a minor-used client applied")
	}
}

func TestG3Household_A1OnlyPowerReducing(t *testing.T) {
	log, link := hhFix(t)
	// The minor's own non-reducing entry from its minor-used device is refused.
	e := hhMinorUsed(t, rvE(t, "cred-minor-m", 1, KindSessionRevoke, SessionRevokeBody{SessionID: "s-1"}, link), "dev-minor-m", "minor-m")
	if why := hhErr(t, log, e, link); why == "" {
		t.Fatal("a non-reducing entry from a minor-used client applied")
	}
	// grant.revoke of a grant the minor does not act for is refused too.
	g := hhMinorUsed(t, rvE(t, "cred-minor-m", 1, KindGrantRevoke, GrantRevokeBody{ID: "g-other"}, link), "dev-minor-m", "minor-m")
	if why := hhErr(t, log, g, link); why == "" {
		t.Fatal("A1 let a minor-used client revoke another's grant")
	}
}

func TestG3Household_ThreeNode(t *testing.T) {
	log, link := hhFix(t)
	m := hhMode(t, "adult-a", 20, "c", 0, 0, link)
	c := hhE(t, "adult-a", 21, KindMinorConvert, MinorConvertBody{Minor: "minor-m", ConfirmPhraseHash: hhPhrase}, m)
	st := hhState(t, log, link, m, c)
	coApplied(t, st, link, m, c)
	h0, _ := st.Hash()
	if h1, _ := hhState(t, log, c, m, link).Hash(); h1 != h0 {
		t.Fatal("arrival order changed the household fold")
	}
	_ = errors.Is
}

func TestG3Household_MinorRecoveredOnlyByGuardianOrOwner(t *testing.T) {
	log, link := hhFix(t)
	// A guardian of the minor may recover it, and the owner may.
	g := prOffer(t, "adult-a", 20, "minor-m", "rec-m1", prCode(61), link)
	if why := hhErr(t, log, g, link); why != "" {
		t.Fatalf("guardian recovering the minor: %s", why)
	}
	o := prOfferBy(t, "cred-owner-p", "dev-owner", gtOwner, 20, "minor-m", "rec-m2", prCode(62), link)
	if why := hhErr(t, log, o, link); why != "" {
		t.Fatalf("owner recovering the minor: %s", why)
	}
	// Nobody else: not an independent adult, not a higher admin, and not the
	// guardian before the link.
	for _, who := range []string{"adult-z", "admin-1", "co-1"} {
		e := prOffer(t, who, 20, "minor-m", "rec-x-"+who, prCode(63), link)
		if why := hhErr(t, log, e, link); why == "" {
			t.Fatalf("%s, not a guardian, recovered the minor", who)
		}
	}
	early := prOffer(t, "adult-a", 20, "minor-m", "rec-m3", prCode(64), log[1])
	if why := hhErr(t, log, early); why == "" {
		t.Fatal("recovery of a minor with no guardian link applied")
	}
	// The whole flow binds a credential of the minor.
	reg := prRegister(t, prCode(61), "rec-m1", "cred-m-new", "dev-m-new", "personal", g)
	bind := prBind(t, "adult-a", 21, "minor-m", "rec-m1", "cred-m-new", reg)
	st := hhState(t, log, link, g, reg, bind)
	coApplied(t, st, g, reg, bind)
	if c := st.Credentials["cred-m-new"]; c == nil || c.Principal != "minor-m" || c.Status != CredActive {
		t.Fatalf("minor's recovered credential: %+v", c)
	}
}

// hhGuardMut adds adult-g and adult-h, adults whose only passkey is
// pending (so they are not approvers), and grant g-m acting for minor-m.
func hhGuardMut(st *State) {
	hhMut(st)
	for _, id := range []string{"adult-g", "adult-h"} {
		st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: RankAdult, Imported: true, CreatedIn: st.Genesis}
		st.Devices["dev-"+id] = &Device{ID: "dev-" + id, Node: "dev-" + id, Principal: id, Tier: devTierPersonal, RegisteredIn: st.Genesis}
		st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Alg: -7, Device: "dev-" + id, Status: CredPending, AddedBy: st.Genesis}
	}
	st.Grants["g-m"] = &GrantRecord{ID: "g-m", ActingFor: "minor-m", IssuedIn: st.Genesis, Generation: 1}
}

func TestG3Household_GuardianGrantPathsEnabled(t *testing.T) {
	_, log := ipState(t)
	link := hhE(t, gtOwner, 10, KindGuardianLink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-g"}, log[1])
	rv := ppSigned(t, rvE(t, "cred-adult-g", 1, KindGrantRevoke, GrantRevokeBody{ID: "g-m"}, link), "dev-adult-g", "adult-g")
	st := rcSeeded(t, log, hhGuardMut, link, rv)
	coApplied(t, st, link, rv)
	if st.Grants["g-m"].RevokedIn != gtHash(t, rv) {
		t.Fatal("the guardian's revoke of the minor's grant did not apply")
	}
	other := ppSigned(t, rvE(t, "cred-adult-h", 1, KindGrantRevoke, GrantRevokeBody{ID: "g-m"}, link), "dev-adult-h", "adult-h")
	st = rcSeeded(t, log, hhGuardMut, link, other)
	if why := prRefused(t, st, other); why == "" {
		t.Fatal("a non-guardian non-approver revoked the minor's grant")
	}
	// G3-18: a guardian sets a minor-used device's settings; others may not.
	_, link2 := hhFix(t)
	set := hhE(t, "adult-a", 20, KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-minor-m", Value: "off"}, link2)
	st = hhState(t, log, link2, set)
	coApplied(t, st, set)
	if st.DeviceSettings == nil || st.DeviceSettings.BackgroundMode != "off" {
		t.Fatal("the guardian's device setting did not apply")
	}
	bad := hhE(t, "adult-z", 20, KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-minor-m", Value: "off"}, link2)
	if why := hhErr(t, log, bad, link2); why == "" {
		t.Fatal("a non-guardian set the minor's device setting")
	}
}

// No clock unlocks anything: a grant.reduce may not move the expiry later.
func TestG3Household_ReduceNeverExtendsExpiry(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	body := gtReduceBody("grant-1")
	body.ExpiresAtMs = gtExpiry + 1000
	later := gtEntry(t, KindGrantReduce, "cred-adult", 2, []string{issueHash}, body, gtDevAdult, gtAdult, devTierPersonal)
	st := gtFold(t, append(entries, later))
	if st.Rejected[gtHash(t, later)] == "" {
		t.Fatal("a reduce extended the grant's expiry")
	}
	body.ExpiresAtMs = gtExpiry - 1000
	sooner := gtEntry(t, KindGrantReduce, "cred-adult", 2, []string{issueHash}, body, gtDevAdult, gtAdult, devTierPersonal)
	st = gtFold(t, append(entries, sooner))
	if why := st.Rejected[gtHash(t, sooner)]; why != "" {
		t.Fatalf("a reduce shortening the expiry was refused: %s", why)
	}
}

// G3-38c: concurrent guardian edits of one minor lock the minor (G3-34
// contest, kind "guardian") until an ownership.resolve picks the edit that
// stands. Sequential edits never contest.

// hcFix: the owner links adult-a, then adult-z, as guardians of minor-m.
func hcFix(t *testing.T) (log []entry.Entry, l2 entry.Entry) {
	log, l1 := hhFix(t)
	l2 = hhE(t, gtOwner, 11, KindGuardianLink, GuardianLinkBody{Minor: "minor-m", Guardian: "adult-z"}, l1)
	return append(log, l1), l2
}

func hcModes(t *testing.T, l2 entry.Entry, zSeq uint64) (a, z entry.Entry) {
	a = hhMode(t, "adult-a", 20, "a", 0, 0, l2)
	z = hhMode(t, "adult-z", zSeq, "c", 0, 0, l2)
	return a, z
}

func TestG3HouseholdContest_ConcurrentEditsLock(t *testing.T) {
	log, l2 := hcFix(t)
	seen := map[bool]bool{}
	for seq := uint64(20); seq < 60 && len(seen) < 2; seq++ {
		a, z := hcModes(t, l2, seq)
		st := hhState(t, log, l2, a, z)
		coApplied(t, st, l2, a, z)
		pa, _ := st.PosOf(gtHash(t, a))
		pz, _ := st.PosOf(gtHash(t, z))
		seen[pa < pz] = true
		rec := st.Contested["minor-m"]
		if rec == nil || rec.Kind != ContestGuardian || len(rec.Entries) != 2 || !contains(rec.Entries, gtHash(t, a)) || !contains(rec.Entries, gtHash(t, z)) {
			t.Fatalf("concurrent guardian edits did not lock (a first: %v): %+v", pa < pz, rec)
		}
	}
	if len(seen) != 2 {
		t.Fatal("did not see both canonical orders")
	}
	// Sequential edits do not contest.
	a := hhMode(t, "adult-a", 20, "a", 0, 0, l2)
	z := hhMode(t, "adult-z", 20, "c", 0, 0, a)
	if st := hhState(t, log, l2, a, z); st.Contested["minor-m"] != nil {
		t.Fatal("sequential guardian edits contested")
	}
}

func TestG3HouseholdContest_LockedRefusesFurtherEdits(t *testing.T) {
	log, l2 := hcFix(t)
	a, z := hcModes(t, l2, 21)
	more := hhMode(t, "adult-a", 22, "c", 0, 0, a, z)
	if why := hhErr(t, log, more, l2, a, z); why == "" {
		t.Fatal("a guardian edit applied while the minor is contested")
	}
}

func TestG3HouseholdContest_ResolvePicksWinnerInEveryOrder(t *testing.T) {
	log, l2 := hcFix(t)
	// The guardian links tie everyone here to the minor's component, so no
	// uninvolved resolver exists: the senior guardian's edit wins (G3-34).
	for seq := uint64(20); seq < 30; seq++ {
		a, z := hcModes(t, l2, seq)
		v := AtParents(hhState(t, log, l2, a, z), a)
		win, mode, by := a, "a", "adult-a"
		if Senior(v, "adult-z", "adult-a") {
			win, mode, by = z, "c", "adult-z"
		}
		r := hhE(t, by, 30, KindOwnershipResolve, OwnershipResolveBody{Target: "minor-m", Winner: gtHash(t, win)}, a, z)
		st := hhState(t, log, l2, a, z, r)
		coApplied(t, st, r)
		if st.Contested["minor-m"] != nil {
			t.Fatal("resolve did not clear the guardian contest")
		}
		if m := st.MinorModes["minor-m"]; m == nil || m.Mode != mode || m.SetIn != gtHash(t, win) {
			t.Fatalf("seq %d: the winner's mode does not stand: %+v", seq, m)
		}
		lose := a
		if mode == "a" {
			lose = z
		}
		jr := hhE(t, by, 30, KindOwnershipResolve, OwnershipResolveBody{Target: "minor-m", Winner: gtHash(t, lose)}, a, z)
		if why := hhErr(t, log, jr, l2, a, z); why == "" {
			t.Fatal("the junior guardian's edit won by resolve")
		}
	}
	// One of the involved guardians may not resolve alone unless senior; an
	// uninvolved stranger never.
	a, z := hcModes(t, l2, 21)
	bad := hhE(t, "adult-x1", 30, KindOwnershipResolve, OwnershipResolveBody{Target: "minor-m", Winner: gtHash(t, a)}, a, z)
	if why := hhErr(t, log, bad, l2, a, z); why == "" {
		t.Fatal("a lower uninvolved person resolved")
	}
}
