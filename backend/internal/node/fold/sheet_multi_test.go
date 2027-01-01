package fold

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-23 tests: the multi-node sheet rules. Internal package: reuses the
// G3-22 rv* helpers and the gt* genesis (sheet generation 1 is key 0x53).

func smPub(tag byte) []byte {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func smSpec(gen uint32, tag byte) SheetSpec {
	return SheetSpec{Generation: gen, SignPub: smPub(tag), AgeRecipient: bytes.Repeat([]byte{tag}, 32)}
}

// smBySheet signs e as the sheet with key tag.
func smBySheet(e entry.Entry, tag byte) entry.Entry {
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(smPub(tag))}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

func smAdmit(t *testing.T, e entry.Entry, node, nonce string) entry.Entry {
	e.Admission = &entry.Admission{Node: gtHexKey(t, node), Parents: e.Parents, CheckpointSeq: 1, Nonce: nonce}
	return e
}

// smOffline is a sheet.recover of generation 1 self-admitted by a node that
// is not enrolled (an offline device on a stale copy).
func smOffline(t *testing.T, n byte, parents ...entry.Entry) entry.Entry {
	g := parents[0]
	b := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("0", 30) + hex.EncodeToString([]byte{n}), PreviousRecoveryHash: gtHash(t, g),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: "node-off"},
		NewSheet:   &SheetSpec{Generation: 2, SignPub: smPub(0x55), AgeRecipient: bytes.Repeat([]byte{5}, 32)},
	}
	return smAdmit(t, smBySheet(rvE(t, "", uint64(n), KindSheetRecover, b, parents...), 0x53), "node-off", "off-"+hex.EncodeToString([]byte{n}))
}

// smRotate is a sheet.rotate signed by the generation-1 sheet, admitted by
// the quorum node.
func smRotate(t *testing.T, seq uint64, tag byte, parents ...entry.Entry) entry.Entry {
	s := smSpec(2, tag)
	return smAdmit(t, smBySheet(rvE(t, "", seq, KindSheetRotate, s, parents...), 0x53), gtNodeA, "rot")
}

func TestG3SheetMulti_OfflineEntryUnverifiedUntilCovered(t *testing.T) {
	g := gtGenesis(t)
	x := smOffline(t, 1, g)
	st := rvFold(t, []entry.Entry{g, x})
	if why, bad := st.Rejected[gtHash(t, x)]; bad {
		t.Fatalf("offline recovery refused: %s", why)
	}
	rec := st.UnverifiedSheet[gtHash(t, x)]
	if rec == nil || !rec.SelfAdmitted || rec.Covered || !Unverified(st, gtHash(t, x)) {
		t.Fatalf("offline record: %+v", rec)
	}
	// Covered by a quorum checkpoint at apply: verified.
	f := NewFolder(allowAllVerifier{})
	f.SetCoverHook(func(e entry.Entry) ([]string, bool) { return []string{gtHash(t, g)}, true })
	for _, e := range []entry.Entry{g, x} {
		_, _ = f.Add(e)
	}
	if rec := f.State().UnverifiedSheet[gtHash(t, x)]; rec == nil || !rec.Covered || Unverified(f.State(), gtHash(t, x)) {
		t.Fatalf("covered record: %+v", rec)
	}
	// A sheet entry admitted by an enrolled trusted node is not self-admitted.
	r := smRotate(t, 1, 0x56, g)
	st = rvFold(t, []entry.Entry{g, r})
	if _, rec := st.UnverifiedSheet[gtHash(t, r)]; rec || Unverified(st, gtHash(t, r)) {
		t.Fatal("quorum-admitted sheet entry tracked as unverified")
	}
	if Unverified(st, "no-such-entry") {
		t.Fatal("unknown entry unverified")
	}
}

func TestG3SheetMulti_UnverifiedRefusesHighAndMediumProcess(t *testing.T) {
	g := gtGenesis(t)
	x := smOffline(t, 1, g)
	st := rvFold(t, []entry.Entry{g, x})
	xh := gtHash(t, x)
	for _, risk := range []string{RiskHigh, RiskMedium} {
		if err := SheetProcessAllowed(st, xh, risk); !errors.Is(err, ErrSheetUnverified) {
			t.Errorf("%s risk on an unverified sheet entry: %v", risk, err)
		}
	}
	if err := SheetProcessAllowed(st, xh, RiskLow); err != nil {
		t.Errorf("low risk: %v", err)
	}
	if err := SheetProcessAllowed(st, xh, "extreme"); !errors.Is(err, ErrInvalidBody) {
		t.Errorf("unknown risk: %v", err)
	}
	f := NewFolder(allowAllVerifier{})
	f.SetCoverHook(func(entry.Entry) ([]string, bool) { return []string{gtHash(t, g)}, true })
	_, _ = f.Add(g)
	_, _ = f.Add(x)
	if err := SheetProcessAllowed(f.State(), xh, RiskHigh); err != nil {
		t.Errorf("high risk once covered: %v", err)
	}
}

func TestG3SheetMulti_OfflineEntryVoidedByNewerGeneration(t *testing.T) {
	g := gtGenesis(t)
	r := smRotate(t, 1, 0x56, g)
	sawBefore, sawAfter := false, false
	for n := byte(1); n < 40 && !(sawBefore && sawAfter); n++ {
		x := smOffline(t, n, g)
		log := []entry.Entry{g, x, r}
		st := rvFold(t, log)
		if why, bad := st.Rejected[gtHash(t, r)]; bad {
			t.Fatalf("rotation refused: %s", why)
		}
		if st.Sheet.Generation != 2 || !bytes.Equal(st.Sheet.SignPub, smPub(0x56)) {
			t.Fatalf("the online rotation did not win: %+v", st.Sheet)
		}
		if c := st.Credentials["cred-rec"]; c != nil && c.Status == CredActive {
			t.Fatal("the offline recovery's credential is active")
		}
		if _, refused := st.Rejected[gtHash(t, x)]; !refused {
			t.Fatal("the offline entry applies")
		}
		if before(t, st, x, r) {
			sawBefore = true
			v := voidsOf(st, gtHash(t, x))
			if len(v) != 1 || v[0].Entry != gtHash(t, r) {
				t.Fatalf("void annotation: %+v", v)
			}
			// The alert is raised by the rotation.
			events := smEventsOf(t, log, r)
			found := false
			for _, ev := range events {
				if ev.Kind == EventSheetOfflineVoided && ev.Subject == gtHash(t, x) {
					found = true
				}
			}
			if !found {
				t.Fatalf("no offline-voided alert: %+v", events)
			}
		} else {
			sawAfter = true
			if !strings.Contains(st.Rejected[gtHash(t, x)], ErrGenerationRevoked.Error()) {
				t.Fatalf("late offline entry: %s", st.Rejected[gtHash(t, x)])
			}
		}
	}
	if !sawBefore || !sawAfter {
		t.Fatalf("want both orders (before %v, after %v)", sawBefore, sawAfter)
	}
	// A covered offline entry is not voided: the rotation of the old
	// generation is refused instead.
	x := smOffline(t, 1, g)
	f := NewFolder(allowAllVerifier{})
	f.SetCoverHook(func(entry.Entry) ([]string, bool) { return []string{gtHash(t, g)}, true })
	for _, e := range []entry.Entry{g, x, r} {
		_, _ = f.Add(e)
	}
	st := f.State()
	if st.idx[gtHash(t, x)] < st.idx[gtHash(t, r)] {
		if _, bad := st.Rejected[gtHash(t, x)]; bad {
			t.Fatal("a covered sheet entry was voided")
		}
	}
}

// smEventsOf folds log in canonical order and returns the events of target.
func smEventsOf(t *testing.T, log []entry.Entry, target entry.Entry) []Event {
	known := map[string]entry.Entry{}
	for _, e := range log {
		known[gtHash(t, e)] = e
	}
	order, _ := canonicalOrder(known)
	st := NewState()
	for _, h := range order {
		ev, _ := Apply(st, known[h], allowAllVerifier{})
		if h == gtHash(t, target) {
			return ev
		}
	}
	return nil
}

// smPasskeys registers personal devices dev-1 and dev-2 for the owner, with
// active passkeys cred-p1 (dev-1), cred-p2 (dev-2) and cred-p3 (dev-1), and a
// pending cred-p4 on dev-2.
func smPasskeys(t *testing.T) []entry.Entry {
	g := gtGenesis(t)
	d1 := rvE(t, "cred-owner", 2, KindDeviceRegister, DeviceRegisterBody{Node: "dev-1", Tag: "personal", Principal: gtOwner}, g)
	d2 := rvE(t, "cred-owner", 3, KindDeviceRegister, DeviceRegisterBody{Node: "dev-2", Tag: "personal", Principal: gtOwner}, d1)
	log := []entry.Entry{g, d1, d2}
	seq := uint64(4)
	for _, c := range []struct{ id, dev string }{{"cred-p1", "dev-1"}, {"cred-p2", "dev-2"}, {"cred-p3", "dev-1"}, {"cred-p4", "dev-2"}} {
		add := rvE(t, c.id, 1, KindCredentialAdd, CredentialAddBody{Principal: gtOwner, CredentialID: c.id, PubCOSE: []byte{3, 3}, Alg: -7, Device: c.dev, AuthorPendingSeq: 1}, last(log))
		log = append(log, add)
		if c.id != "cred-p4" {
			log = append(log, rvE(t, "cred-owner", seq, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add))
			seq++
		}
	}
	return log
}

// smTwo is a rotation signed by cred a with a second signature by cred b.
func smTwo(t *testing.T, a, b string, parents ...entry.Entry) entry.Entry {
	e := rvE(t, a, 2, KindSheetRotate, smSpec(2, 0x57), parents...)
	e.Signatures = []entry.Signature{
		{Signer: e.Signer, Alg: "ES256", Sig: []byte{1}},
		{Signer: entry.Signer{Kind: entry.SignerCredential, ID: b}, Alg: "ES256", Sig: []byte{2}},
	}
	return e
}

func TestG3SheetMulti_RotateWithOnePasskeyRefused(t *testing.T) {
	log := smPasskeys(t)
	st := rvApply(t, log, nil)
	// One active owner passkey on a personal device, alone (D30).
	one := rvE(t, "cred-p1", 2, KindSheetRotate, smSpec(2, 0x57), last(log))
	one.Signatures = []entry.Signature{{Signer: one.Signer, Alg: "ES256", Sig: []byte{1}}}
	if _, err := Apply(st, one, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("one passkey alone: %v", err)
	}
	if st.Sheet.Generation != 1 {
		t.Fatal("the sheet moved")
	}
	// The same entry with no signature list at all is refused too.
	bare := rvE(t, "cred-p2", 2, KindSheetRotate, smSpec(2, 0x57), last(log))
	if _, err := Apply(rvApply(t, log, nil), bare, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("bare passkey rotation: %v", err)
	}
	// A solo user can still rotate with the current sheet.
	g := log[0]
	sheet := smBySheet(rvE(t, "", 1, KindSheetRotate, smSpec(2, 0x58), g), 0x53)
	if _, err := Apply(rvApply(t, []entry.Entry{g}, nil), sheet, allowAllVerifier{}); err != nil {
		t.Fatalf("sheet-signed rotation: %v", err)
	}
}

func TestG3SheetMulti_RotateWithTwoDistinctDeviceCredentials(t *testing.T) {
	log := smPasskeys(t)
	rot := smTwo(t, "cred-p1", "cred-p2", last(log))
	st := rvApply(t, append(log, rot), nil)
	if why, bad := st.Rejected[gtHash(t, rot)]; bad {
		t.Fatalf("two-device rotation refused: %s", why)
	}
	if st.Sheet.Generation != 2 || st.SheetHistory["1"].Status != SheetRevoked {
		t.Fatalf("rotation: %+v", st.Sheet)
	}
	// Refusals: the second credential pending, unknown, or the signer itself.
	for name, second := range map[string]string{"pending": "cred-p4", "unknown": "cred-zz", "same credential": "cred-p1"} {
		e := smTwo(t, "cred-p1", second, last(log))
		base := rvApply(t, log, nil) // the hash leaves signatures out: a fresh state per case
		if _, err := Apply(base, e, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("%s second credential: %v", name, err)
		}
	}
}

func TestG3SheetMulti_RotateWithTwoCredentialsSameDeviceRefused(t *testing.T) {
	log := smPasskeys(t)
	st := rvApply(t, log, nil)
	e := smTwo(t, "cred-p1", "cred-p3", last(log))
	if _, err := Apply(st, e, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("two credentials on one device: %v", err)
	}
}

func TestG3SheetMulti_RetiredNeverRevived(t *testing.T) {
	g := gtGenesis(t)
	r := smRotate(t, 1, 0x56, g)
	st := rvApply(t, []entry.Entry{g, r}, nil)
	// The revoked generation-1 sheet can sign nothing any more.
	again := smAdmit(t, smBySheet(rvE(t, "", 2, KindSheetRotate, smSpec(3, 0x58), r), 0x53), gtNodeA, "again")
	if _, err := Apply(st, again, allowAllVerifier{}); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("revoked generation rotated: %v", err)
	}
	// Generation 2 cannot bring the generation-1 key back.
	back := smAdmit(t, smBySheet(rvE(t, "", 1, KindSheetRotate, smSpec(3, 0x53), r), 0x56), gtNodeA, "back")
	if _, err := Apply(st, back, allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("old key revived: %v", err)
	}
	if st.SheetHistory["1"].Status != SheetRevoked || st.Sheet.Generation != 2 {
		t.Fatal("state moved")
	}
}

func TestG3SheetMulti_ThreeNode(t *testing.T) {
	g := gtGenesis(t)
	r := smRotate(t, 1, 0x56, g)
	var log []entry.Entry
	for n := byte(1); n < 30; n++ {
		x := smOffline(t, n, g)
		st := rvApply(t, []entry.Entry{g, x, r}, nil)
		if before(t, st, x, r) {
			log = []entry.Entry{g, x, r}
			break
		}
	}
	if log == nil {
		t.Fatal("no offline entry sorts before the rotation")
	}
	tail := rvCreate(t, "cred-owner", 2, "agent-after", log[1], r)
	_ = rvFold(t, append(log, tail)) // three arrival orders, rebuild and canonical apply agree
}
