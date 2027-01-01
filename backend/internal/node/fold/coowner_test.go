package fold

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-32 tests: the staged co-owner and the sheet-retiring entry. Internal
// package: reuses the rv*, sm* and pp* helpers and the gt* genesis (sheet
// generation 1 is key 0x53). The household is in multi-user mode (household
// template); the owner (H) has personal devices dev-o1 and dev-o2 with active
// passkeys cred-p1 and cred-p2 when ownerDevs is 2.

const coID = "co-1"

func coCodeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// coFix is the co-owner fixture: the log and its named entries.
type coFix struct {
	log    []entry.Entry
	create entry.Entry
	offer  entry.Entry
	adds   map[string]entry.Entry
	seq    uint64 // next cred-owner seq
}

func (f *coFix) next() uint64 { f.seq++; return f.seq - 1 }

// coSetup builds genesis, the switch to multi, ownerDevs owner personal
// devices with one passkey each, the staged co-owner, the two-device offer
// and the co-owner's pending credentials coCreds (credential -> device).
func coSetup(t *testing.T, ownerDevs int, coCreds [][2]string) *coFix {
	t.Helper()
	g := gtGenesis(t)
	on := mdSwitch(t, 2, ModeMulti, TemplateHousehold, g)
	f := &coFix{log: []entry.Entry{g, on}, adds: map[string]entry.Entry{}, seq: 3}
	for i := 1; i <= ownerDevs; i++ {
		dev := "dev-o" + string(rune('0'+i))
		cred := "cred-p" + string(rune('0'+i))
		reg := rvE(t, "cred-owner", f.next(), KindDeviceRegister, DeviceRegisterBody{Node: dev, Tag: "personal", Principal: gtOwner}, last(f.log))
		add := rvE(t, cred, 1, KindCredentialAdd, CredentialAddBody{Principal: gtOwner, CredentialID: cred, PubCOSE: []byte{3, 3}, Alg: -7, Device: dev, AuthorPendingSeq: uint64(i)}, reg)
		appr := rvE(t, "cred-owner", f.next(), KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
		f.log = append(f.log, reg, add, appr)
	}
	f.create = rvCreateRank(t, f.next(), coID, AccountHuman, RankCoOwner, last(f.log))
	f.offer = rvE(t, "cred-owner", f.next(), KindOnboardingOffer, OfferBody{
		OfferID: "offer-co", Account: coID, AllowedTiers: []string{"personal"}, DeviceCount: 2,
		CodeHashes: []string{coCodeHash("code-one"), coCodeHash("code-two")}, IssuedAtMs: 1,
	}, f.create)
	f.log = append(f.log, f.create, f.offer)
	for i, c := range coCreds {
		add := rvE(t, c[0], 1, KindCredentialAdd, CredentialAddBody{Principal: coID, CredentialID: c[0], PubCOSE: []byte{4, byte(i)}, Alg: -7, Device: c[1], AuthorPendingSeq: uint64(i + 1)}, last(f.log))
		f.adds[c[0]] = add
		f.log = append(f.log, add)
	}
	return f
}

var coTwo = [][2]string{{"cred-c1", "dev-c1"}, {"cred-c2", "dev-c2"}}

// coBackupKey is the co-owner's own backupKey, generation 1 of its line (G3-FX17).
func coBackupKey() *SheetSpec {
	k := smSpec(1, 0x6c)
	return &k
}

// coRetire is coowner.retire_sheet signed by signer, with a second signature
// by the sheet with key sheetTag (0: none).
func coRetire(t *testing.T, signer string, seq uint64, creds []string, sheetTag byte, parents ...entry.Entry) entry.Entry {
	e := rvE(t, signer, seq, KindCoownerRetire, CoownerRetireBody{Coowner: coID, Credentials: creds, CoownerSheet: coBackupKey()}, parents...)
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "ES256", Sig: []byte{1}}}
	if sheetTag != 0 {
		e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(smPub(sheetTag))}, Alg: "Ed25519", Sig: []byte{2}})
	}
	return e
}

func coApplied(t *testing.T, st *State, es ...entry.Entry) {
	t.Helper()
	for _, e := range es {
		if why, bad := st.Rejected[gtHash(t, e)]; bad {
			t.Fatalf("%s refused: %s", e.Kind, why)
		}
	}
}

// coFull is the setup plus an accepted retiring entry.
func coFull(t *testing.T) (*coFix, entry.Entry, *State) {
	t.Helper()
	f := coSetup(t, 2, coTwo)
	r := coRetire(t, "cred-p1", 2, []string{"cred-c1", "cred-c2"}, 0x53, last(f.log))
	f.log = append(f.log, r)
	st := rvApply(t, f.log, nil)
	coApplied(t, st, f.log...)
	return f, r, st
}

func TestG3Coowner_StagedEntryRetiresSheetOnlyOnActivation(t *testing.T) {
	f := coSetup(t, 2, coTwo)
	st := rvApply(t, f.log, nil)
	coApplied(t, st, f.log...)
	p := st.Principals[coID]
	if p == nil || p.Rank != RankPendingCoowner {
		t.Fatalf("staged co-owner: %+v", p)
	}
	if g := st.generation(st.Sheet.Generation); g == nil || g.Status != SheetActive {
		t.Fatal("the sheet is not active before the retiring entry")
	}
	if _, rel := st.Released[coID]; rel {
		t.Fatal("link released before the retiring entry")
	}
	for _, c := range []string{"cred-c1", "cred-c2"} {
		if st.Credentials[c].Status != CredPending {
			t.Fatalf("%s is %s before the retiring entry", c, st.Credentials[c].Status)
		}
	}
	_, r, st := coFull(t)
	rh := gtHash(t, r)
	if st.Principals[coID].Rank != RankCoOwner || st.Ranks[coID] != RankCoOwner || st.Tenure[coID] != rh {
		t.Fatalf("co-owner not activated: %+v tenure %q", st.Principals[coID], st.Tenure[coID])
	}
	if st.Released[coID] != rh {
		t.Fatal("the retiring entry did not release the holder link")
	}
	if rec := st.SheetHistory[genKey(1)]; rec != nil && rec.Status != SheetActive {
		t.Fatalf("the owner's generation 1 was ended by the activation: %+v", rec)
	}
	if g := st.generation(1); g == nil || g.Status != SheetActive || st.Sheet.Generation != 1 {
		t.Fatal("the owner's own backupKey is not active after the activation")
	}
	if cg := st.activeCoSheet(coID); cg == nil || cg.StartedIn != rh || cg.Generation != 1 || cg.Holder != coID {
		t.Fatalf("the co-owner's own backupKey: %+v", cg)
	}
	for c, dev := range map[string]string{"cred-c1": "dev-c1", "cred-c2": "dev-c2"} {
		cr := st.Credentials[c]
		if cr.Status != CredActive || cr.ActivatedBy != rh {
			t.Fatalf("%s: %+v", c, cr)
		}
		d := st.Devices[dev]
		if d == nil || d.Tier != devTierPersonal || d.Principal != coID {
			t.Fatalf("%s device: %+v", dev, d)
		}
		if pc := st.Pending[gtHash(t, f0add(t, c))]; pc == nil || pc.Status != PendingApproved || pc.ResolvedBy != rh {
			t.Fatalf("%s pending change: %+v", c, pc)
		}
	}
}

// f0add rebuilds the co-owner's credential.add for c (same bytes as coSetup).
func f0add(t *testing.T, c string) entry.Entry {
	return coSetup(t, 2, coTwo).adds[c]
}

func TestG3Coowner_PendingCoownerActsOnNobody(t *testing.T) {
	f := coSetup(t, 2, coTwo)
	st := rvApply(t, f.log, nil)
	tip := last(f.log)
	acts := []entry.Entry{
		rvE(t, "cred-c1", 2, KindCredentialRevoke, TargetBody{Target: "cred-p1"}, tip),
		rvE(t, "cred-c1", 3, KindPrincipalCreate, PrincipalCreateBody{ID: "x-1", AccountType: AccountAgent, Rank: RankAgent}, tip),
		rvE(t, "cred-c1", 4, KindRankChange, RankChangeBody{Principal: gtOwner, Rank: RankAdult}, tip),
		rvE(t, "cred-c1", 5, KindGrantRevoke, map[string]string{"id": "g-1"}, tip),
		rvE(t, "cred-c2", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, f.adds["cred-c1"])}, tip),
	}
	for _, e := range acts {
		if err := mdErr(t, st, e); !errors.Is(err, ErrPendingCoowner) {
			t.Errorf("pending co-owner %s: %v", e.Kind, err)
		}
	}
	// Its credentials are approvable only by the retiring entry.
	for i, e := range []entry.Entry{
		rvE(t, "cred-owner", f.seq, KindCredentialApprove, TargetBody{Target: gtHash(t, f.adds["cred-c1"])}, tip),
		ppSigned(t, rvE(t, "cred-p2", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, f.adds["cred-c2"])}, tip), "dev-o2", gtOwner),
	} {
		if err := mdErr(t, st, e); !errors.Is(err, ErrPendingCoowner) {
			t.Errorf("approval %d of a pending co-owner credential: %v", i, err)
		}
	}
	v := rkView(t, st, tip)
	if st.CanApprove(coID) || Independent(v, coID, gtOwner) {
		t.Fatal("a pending co-owner counts as an approver or peer")
	}
	// Its own credential registration and withdrawal stay open to it.
	add := rvE(t, "cred-c3", 1, KindCredentialAdd, CredentialAddBody{Principal: coID, CredentialID: "cred-c3", PubCOSE: []byte{5}, Alg: -7, Device: "dev-c3", AuthorPendingSeq: 3}, tip)
	if err := mdErr(t, st, add); err != nil {
		t.Fatalf("pending co-owner registers a credential: %v", err)
	}
}

func TestG3Coowner_OneCodePerDevice(t *testing.T) {
	f := coSetup(t, 0, nil)
	st := rvApply(t, f.log, nil)
	coApplied(t, st, f.log...)
	o := st.Offers["offer-co"]
	if o == nil || o.DeviceCount != 2 || len(o.CodeHashes) != 2 || o.CodeHashes[0] == o.CodeHashes[1] {
		t.Fatalf("two-device offer: %+v", o)
	}
	tip := last(f.log)
	for name, hashes := range map[string][]string{
		"one code for two devices": {coCodeHash("a")},
		"one code twice":           {coCodeHash("a"), coCodeHash("a")},
		"three codes":              {coCodeHash("a"), coCodeHash("b"), coCodeHash("c")},
	} {
		e := rvE(t, "cred-owner", f.seq, KindOnboardingOffer, OfferBody{OfferID: "offer-x", Account: coID, AllowedTiers: []string{"personal"}, DeviceCount: 2, CodeHashes: hashes, IssuedAtMs: 1}, tip)
		if err := mdErr(t, rvApply(t, f.log, nil), e); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestG3Coowner_RetireRefusedWithoutTwoCredentialsEach(t *testing.T) {
	cases := []struct {
		name      string
		ownerDevs int
		creds     [][2]string
		list      []string
	}{
		{"co-owner lists one credential", 2, coTwo, []string{"cred-c1"}},
		{"co-owner credentials on one device", 2, [][2]string{{"cred-c1", "dev-c1"}, {"cred-c2", "dev-c1"}}, []string{"cred-c1", "cred-c2"}},
		{"holder has one personal device", 1, coTwo, []string{"cred-c1", "cred-c2"}},
	}
	for _, c := range cases {
		f := coSetup(t, c.ownerDevs, c.creds)
		st := rvApply(t, f.log, nil)
		r := coRetire(t, "cred-p1", 2, c.list, 0x53, last(f.log))
		err := mdErr(t, st, r)
		if !errors.Is(err, ErrRetireCredentials) || !strings.Contains(err.Error(), "distinct personal devices") {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// Refused, not deadlocked: the sheet stays valid and the staging stays.
		if g := st.generation(1); g == nil || g.Status != SheetActive || st.Principals[coID].Rank != RankPendingCoowner {
			t.Errorf("%s: state moved", c.name)
		}
		sheet := smBySheet(rvE(t, "", 1, KindSheetRotate, smSpec(2, 0x58), last(f.log)), 0x53)
		if err := mdErr(t, st, sheet); err != nil {
			t.Errorf("%s: the sheet no longer works: %v", c.name, err)
		}
	}
	// Other refusals of the retiring entry, each its own rule.
	f := coSetup(t, 2, append(coTwo, [2]string{"cred-x", "dev-x"}))
	tip := last(f.log)
	other := rvE(t, "cred-o1", 1, KindCredentialAdd, CredentialAddBody{Principal: gtOwner, CredentialID: "cred-o1", PubCOSE: []byte{6}, Alg: -7, Device: "dev-o9", AuthorPendingSeq: 9}, tip)
	f.log = append(f.log, other)
	for name, list := range map[string][]string{
		"unknown credential":       {"cred-c1", "cred-zz"},
		"another person's pending": {"cred-c1", "cred-o1"},
		"repeated credential":      {"cred-c1", "cred-c1"},
	} {
		r := coRetire(t, "cred-p1", 2, list, 0x53, other)
		if err := mdErr(t, rvApply(t, f.log, nil), r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestG3Coowner_NotRefusedForWantOfCredentialsBeforeRetire(t *testing.T) {
	// The holder has no personal device and the co-owner no credential: the
	// creation and the offer are still accepted.
	f := coSetup(t, 0, nil)
	st := rvApply(t, f.log, nil)
	coApplied(t, st, f.create, f.offer)
	if st.Principals[coID].Rank != RankPendingCoowner {
		t.Fatal("not staged")
	}
	if g := st.generation(1); g.Status != SheetActive {
		t.Fatal("staging retired the sheet")
	}
	// Staging is the sole top admin's path only: a second staged co-owner
	// while one is pending is refused, and so is staging in solo mode.
	two := rvCreateRank(t, f.seq, "co-2", AccountHuman, RankCoOwner, last(f.log))
	if err := mdErr(t, st, two); !errors.Is(err, ErrConflict) {
		t.Fatalf("second staged co-owner: %v", err)
	}
	g := gtGenesis(t)
	solo := rvCreateRank(t, 2, coID, AccountHuman, RankCoOwner, g)
	if err := mdErr(t, rvApply(t, []entry.Entry{g}, nil), solo); !errors.Is(err, ErrNotInSoloMode) {
		t.Fatalf("co-owner in solo mode: %v", err)
	}
	// Creating an owner is not this path.
	owner := rvCreateRank(t, f.seq, "own-2", AccountHuman, RankOwner, last(f.log))
	if err := mdErr(t, rvApply(t, f.log, nil), owner); !errors.Is(err, ErrNotYet) {
		t.Fatalf("owner creation: %v", err)
	}
}

func TestG3Coowner_ReleasedCoownerCanApproveForHolder(t *testing.T) {
	f, r, st := coFull(t)
	v := rkView(t, st, r)
	if !Independent(v, coID, gtOwner) {
		_, why := IndependentWhy(v, coID, gtOwner)
		t.Fatalf("co-owner not independent of the holder: %v", why)
	}
	adult := rvCreateRank(t, f.seq, "adult-1", AccountHuman, RankAdult, r)
	if err := mdErr(t, st, adult); err != nil {
		t.Fatal(err)
	}
	if p := st.Pending[gtHash(t, adult)]; p == nil || p.Status != PendingOpen {
		t.Fatalf("creating an adult is not pending with a peer present: %+v", p)
	}
	appr := ppSigned(t, rvE(t, "cred-c1", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, adult)}, adult), "dev-c1", coID)
	if err := mdErr(t, st, appr); err != nil {
		t.Fatalf("released co-owner approves for the holder: %v", err)
	}
	if st.Principals["adult-1"] == nil {
		t.Fatal("approval did not apply the change")
	}
	// Before the retiring entry the same approval is refused.
	f2 := coSetup(t, 2, coTwo)
	st2 := rvApply(t, f2.log, nil)
	adult2 := rvCreateRank(t, f2.seq, "adult-1", AccountHuman, RankAdult, last(f2.log))
	_ = mdErr(t, st2, adult2)
	appr2 := ppSigned(t, rvE(t, "cred-c1", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, adult2)}, adult2), "dev-c1", coID)
	if err := mdErr(t, st2, appr2); err == nil {
		t.Fatal("a pending co-owner approved")
	}
}

func TestG3Coowner_PasskeyAloneCannotRetire(t *testing.T) {
	f := coSetup(t, 2, coTwo)
	tip := last(f.log)
	cases := map[string]entry.Entry{
		"passkey alone":           coRetire(t, "cred-p1", 2, []string{"cred-c1", "cred-c2"}, 0, tip),
		"sheet of another key":    coRetire(t, "cred-p1", 2, []string{"cred-c1", "cred-c2"}, 0x59, tip),
		"genesis passkey, no dev": coRetire(t, "cred-owner", f.seq, []string{"cred-c1", "cred-c2"}, 0x53, tip),
		"not the holder":          coRetire(t, "cred-c1", 2, []string{"cred-c1", "cred-c2"}, 0x53, tip),
	}
	sheetOnly := smBySheet(rvE(t, "", 1, KindCoownerRetire, CoownerRetireBody{Coowner: coID, Credentials: []string{"cred-c1", "cred-c2"}, CoownerSheet: coBackupKey()}, tip), 0x53)
	cases["sheet alone"] = sheetOnly
	for name, e := range cases {
		st := rvApply(t, f.log, nil)
		err := mdErr(t, st, e)
		if err == nil || !(errors.Is(err, ErrNotAuthorized) || errors.Is(err, ErrPendingCoowner)) {
			t.Errorf("%s: %v", name, err)
		}
		if st.generation(1).Status != SheetActive || st.Principals[coID].Rank != RankPendingCoowner {
			t.Errorf("%s: state moved", name)
		}
	}
}

func TestG3Coowner_OwnerSheetStaysActiveAfterActivationAndRemoval(t *testing.T) {
	f, r, st := coFull(t)
	// The co-owner drops one of its credentials; the owner's backupKey is untouched.
	drop := rvE(t, "cred-c2", 2, KindCredentialRevoke, TargetBody{Target: "cred-c1"}, r)
	if err := mdErr(t, st, drop); err != nil {
		t.Fatal(err)
	}
	check := func(st *State, label string) {
		t.Helper()
		if g := st.generation(1); g == nil || g.Status != SheetActive || st.Sheet.Generation != 1 {
			t.Errorf("%s: the owner's generation 1 moved: %+v", label, g)
		}
	}
	check(st, "after a departure")
	_, _, st2 := coFull(t)
	st2.Principals[coID].Rank = RankAdult
	st2.Ranks[coID] = RankAdult
	check(st2, "after removal")
	// The owner can still rotate its own backupKey by its sheet.
	rot := smBySheet(rvE(t, "", 1, KindSheetRotate, smSpec(2, 0x58), r), 0x53)
	if err := mdErr(t, st2, rot); err != nil {
		t.Errorf("the owner's backupKey no longer rotates: %v", err)
	}
	_ = f
}

func TestG3Coowner_ThreeNode(t *testing.T) {
	f, r, _ := coFull(t)
	adult := rvCreateRank(t, f.seq, "adult-1", AccountHuman, RankAdult, r)
	appr := ppSigned(t, rvE(t, "cred-c1", 2, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, adult)}, adult), "dev-c1", coID)
	// A concurrent pending-co-owner action and approval attempt next to the
	// retiring entry.
	pre := last(f.log[:len(f.log)-1])
	stray := rvE(t, "cred-c1", 9, KindCredentialRevoke, TargetBody{Target: "cred-p1"}, pre)
	st := rvFold(t, append(append([]entry.Entry{}, f.log...), adult, appr, stray))
	if st.Principals[coID].Rank != RankCoOwner || st.Principals["adult-1"] == nil {
		t.Fatal("three-node fold lost the activation")
	}
	if _, bad := st.Rejected[gtHash(t, stray)]; !bad {
		t.Fatal("the pending co-owner's concurrent action applied")
	}
}

func TestG3Coowner_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("coowner.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"time.", "rand.", "Sleep", "go func"} {
		if strings.Contains(string(src), bad) {
			t.Errorf("coowner.go uses %q", bad)
		}
	}
}
