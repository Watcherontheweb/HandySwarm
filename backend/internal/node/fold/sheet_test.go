package fold_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// sheetPub is a synthetic sheet signing key; 0x53 is the genesis sheet.
func sheetPub(tag byte) []byte {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func spec(gen uint32, tag byte) *SheetSpec {
	return &SheetSpec{Generation: gen, SignPub: sheetPub(tag), AgeRecipient: bytes.Repeat([]byte{tag}, 32), Wraps: json.RawMessage(`{"owner":"wrapped"}`)}
}

// bySheet signs an entry as the sheet with key tag (fake signature bytes;
// allowAll stands in for the verifier).
func bySheet(t *testing.T, seq uint64, kind string, body any, tag byte, parents ...entry.Entry) entry.Entry {
	t.Helper()
	e := signed(t, ownerCred, seq, kind, body, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(sheetPub(tag))}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

func nonce(i byte) string { return strings.Repeat("0", 30) + hex.EncodeToString([]byte{i}) }

func recoverBody(gen uint32, prev, cred, node, tag string, next *SheetSpec, n byte) SheetRecoverBody {
	return SheetRecoverBody{
		Generation: gen, RecoveryNonce: nonce(n), PreviousRecoveryHash: prev,
		Credential: RecoveryCredential{ID: cred, PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: node, Tag: tag},
		NewSheet:   next,
	}
}

func applyErr(t *testing.T, base []entry.Entry, e entry.Entry) error {
	t.Helper()
	st, err := Fold(base, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Apply(st, e, allowAll{})
	return err
}

func TestG2FoldSheet_RecoveryOnNewDeviceRestoresAccess(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, g)
	use := signed(t, "cred-rec", 1, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-r", AccountType: AccountAgent, Rank: RankAgent}, rec)
	st := foldAll(t, []entry.Entry{g, rec, use})
	if len(st.Rejected) != 0 {
		t.Fatalf("rejected: %v", st.Rejected)
	}
	c := st.Credentials["cred-rec"]
	if c == nil || c.Status != CredActive || !c.SheetBound || c.ActivatedBy != h(t, rec) || c.Principal != ownerID || c.NotIndependent {
		t.Fatalf("recovered credential must be bound and active at once: %+v", c)
	}
	if st.Credentials[ownerCred].Status != CredActive {
		t.Fatal("the old credential must remain until separately revoked")
	}
	d := st.Devices["node-new"]
	if d == nil || d.Tier != "personal" || d.Principal != ownerID || !d.Recovery || d.RegisteredIn != h(t, rec) {
		t.Fatalf("recovery device: %+v", d)
	}
	if st.Sheet.Generation != 2 || !bytes.Equal(st.Sheet.SignPub, sheetPub(0x54)) {
		t.Fatalf("sheet not rotated: %+v", st.Sheet)
	}
	if g1, g2 := st.SheetHistory["1"], st.SheetHistory["2"]; g1 == nil || g1.Status != SheetRetired || g1.RetiredIn != h(t, rec) || g2 == nil || g2.Status != SheetActive || g2.StartedIn != h(t, rec) {
		t.Fatalf("history: %+v %+v", st.SheetHistory["1"], st.SheetHistory["2"])
	}
	if RecoveryChainHead(st) != h(t, rec) || st.Principals["agent-r"] == nil {
		t.Fatal("chain head or recovered access")
	}
}

func TestG2FoldSheet_RecoveryEventNamesPrincipalAndDevice(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, g)
	f := newFolder()
	var got []Event
	for _, e := range []entry.Entry{g, rec} {
		ev, _ := f.Add(e)
		got = append(got, ev...)
	}
	for _, e := range got {
		if e.Kind == EventSheetRecovered && e.Principal == ownerID && e.Device == "node-new" {
			return
		}
	}
	t.Fatalf("no sheet.recovered event: %+v", got)
}

func TestG2FoldSheet_SecondRecoveryWithOldGenerationRefused(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, g)
	again := bySheet(t, 2, KindSheetRecover, recoverBody(1, h(t, rec), "cred-x", "node-x", "", spec(2, 0x55), 2), 0x53, rec)
	if err := applyErr(t, []entry.Entry{g, rec}, again); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("want ErrGenerationRevoked, got %v", err)
	}
	// Claiming the new generation while signing with the old key is refused too.
	forged := bySheet(t, 2, KindSheetRecover, recoverBody(2, h(t, rec), "cred-x", "node-x", "", spec(3, 0x55), 2), 0x53, rec)
	if err := applyErr(t, []entry.Entry{g, rec}, forged); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("old key for the new generation: want ErrGenerationRevoked, got %v", err)
	}
	ok := bySheet(t, 1, KindSheetRecover, recoverBody(2, h(t, rec), "cred-y", "node-y", "", spec(3, 0x56), 3), 0x54, rec)
	if err := applyErr(t, []entry.Entry{g, rec}, ok); err != nil {
		t.Fatalf("recovery with the active generation: %v", err)
	}
}

// ownerTwoPersonal registers two personal devices for the owner, node-p and
// node-q, with passkeys cred-owner-2 and cred-owner-3 on them; approve
// activates both.
func ownerTwoPersonal(t *testing.T, g entry.Entry, approve bool) []entry.Entry {
	t.Helper()
	dp := signed(t, ownerCred, 2, KindDeviceRegister, DeviceRegisterBody{Node: "node-p", Tag: "personal", Principal: ownerID}, g)
	dq := signed(t, ownerCred, 3, KindDeviceRegister, DeviceRegisterBody{Node: "node-q", Tag: "personal", Principal: ownerID}, dp)
	out := []entry.Entry{dp, dq}
	seq := uint64(4)
	for _, c := range []struct{ id, dev string }{{"cred-owner-2", "node-p"}, {"cred-owner-3", "node-q"}} {
		add := signed(t, c.id, 1, KindCredentialAdd, CredentialAddBody{
			Principal: ownerID, CredentialID: c.id, PubCOSE: []byte{3, 3}, Alg: -7, Device: c.dev, AuthorPendingSeq: 1,
		}, out[len(out)-1])
		out = append(out, add)
		if approve {
			out = append(out, signed(t, ownerCred, seq, KindCredentialApprove, TargetBody{Target: h(t, add)}, add))
			seq++
		}
	}
	return out
}

// twoPasskeys adds the signatures of cred-owner-2 (the signer) and
// cred-owner-3 on the other personal device (G3-23, D30).
func twoPasskeys(e entry.Entry) entry.Entry {
	e.Signatures = []entry.Signature{
		{Signer: e.Signer, Alg: "ES256", Sig: []byte{1}},
		{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-3"}, Alg: "ES256", Sig: []byte{2}},
	}
	return e
}

func TestG2FoldSheet_RotationByPasskeyKillsOldKey(t *testing.T) {
	// D30: a rotation outside recovery needs two passkeys on distinct
	// personal devices; the point stays that the old key dies.
	g := genesisEntry(t)
	pre := ownerTwoPersonal(t, g, true)
	rot := twoPasskeys(signed(t, "cred-owner-2", 2, KindSheetRotate, spec(2, 0x54), pre[len(pre)-1]))
	base := append(append([]entry.Entry{g}, pre...), rot)
	st := foldAll(t, base)
	if len(st.Rejected) != 0 {
		t.Fatalf("rejected: %v", st.Rejected)
	}
	if st.Sheet.Generation != 2 || st.SheetHistory["1"].Status != SheetRevoked || st.SheetHistory["2"].Status != SheetActive {
		t.Fatalf("rotation: %+v %+v", st.Sheet, st.SheetHistory)
	}
	old := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x55), 1), 0x53, rot)
	if err := applyErr(t, base, old); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("killed key: want ErrGenerationRevoked, got %v", err)
	}
	cur := bySheet(t, 1, KindSheetRecover, recoverBody(2, h(t, g), "cred-rec", "node-new", "", spec(3, 0x55), 1), 0x54, rot)
	if err := applyErr(t, base, cur); err != nil {
		t.Fatalf("recovery with the rotated key: %v", err)
	}
}

func TestG2FoldSheet_RotationNeedsAnActivePersonalOwnerPasskey(t *testing.T) {
	g := genesisEntry(t)
	pending := ownerTwoPersonal(t, g, false)
	rot := twoPasskeys(signed(t, "cred-owner-2", 2, KindSheetRotate, spec(2, 0x54), pending[len(pending)-1]))
	if err := applyErr(t, append([]entry.Entry{g}, pending...), rot); err == nil {
		t.Fatal("pending credentials rotated the sheet")
	}
	// The genesis passkey is on no registered personal device.
	noDev := signed(t, ownerCred, 2, KindSheetRotate, spec(2, 0x54), g)
	if err := applyErr(t, []entry.Entry{g}, noDev); err == nil {
		t.Fatal("a passkey on no personal device rotated the sheet")
	}
	approved := ownerTwoPersonal(t, g, true)
	base := append([]entry.Entry{g}, approved...)
	last := approved[len(approved)-1]
	// One active personal passkey alone is refused (D30).
	if err := applyErr(t, base, signed(t, "cred-owner-2", 2, KindSheetRotate, spec(2, 0x54), last)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("one passkey alone: %v", err)
	}
	for name, b := range map[string]*SheetSpec{
		"skips a generation": spec(3, 0x54),
		"no sign pub":        {Generation: 2, AgeRecipient: bytes.Repeat([]byte{1}, 32)},
		"same key":           spec(2, 0x53),
	} {
		if err := applyErr(t, base, twoPasskeys(signed(t, "cred-owner-2", 2, KindSheetRotate, b, last))); err == nil {
			t.Fatalf("%s: applied", name)
		}
	}
}

func TestG2FoldSheet_RecoveryOnAnotherPersonsDeviceLandsShared(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	// In solo mode only the owner holds an active passkey, so the other
	// person's personal registration is put in place directly.
	prep, err := Fold([]entry.Entry{g, p}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	prep.Devices["node-x"] = &Device{ID: "node-x", Node: "node-x", Principal: "human-1", Tier: "personal"}
	prep.Nodes["node-x"] = &Node{Key: "node-x", Tier: TierTrusted}
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-x", "", spec(2, 0x54), 1), 0x53, g)
	if _, err := Apply(prep, rec, allowAll{}); err != nil {
		t.Fatal(err)
	}
	st := prep
	if d := st.Devices["node-x"]; d == nil || d.Principal != "human-1" || d.Tier != "personal" || d.Recovery {
		t.Fatalf("the other registration changed: %+v", d)
	}
	var mine *Device
	for _, d := range st.Devices {
		if d.Principal == ownerID && d.Node == "node-x" {
			mine = d
		}
	}
	if mine == nil || mine.Tier != "shared" || !mine.Recovery {
		t.Fatalf("recovery device: %+v", mine)
	}
	if c := st.Credentials["cred-rec"]; c == nil || !c.NotIndependent || c.Status != CredActive {
		t.Fatalf("credential on a shared device does not count as independent: %+v", c)
	}
	// Tagged shared lands shared too, and also does not count.
	rec2 := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec2", "node-s", "shared", spec(2, 0x54), 1), 0x53, g)
	st2 := foldAll(t, []entry.Entry{g, rec2})
	if d := st2.Devices["node-s"]; d == nil || d.Tier != "shared" || !st2.Credentials["cred-rec2"].NotIndependent {
		t.Fatalf("tagged shared: %+v", d)
	}
}

func TestG2FoldSheet_RecoveryChain(t *testing.T) {
	g := genesisEntry(t)
	if st, _ := Fold([]entry.Entry{g}, allowAll{}); RecoveryChainHead(st) != h(t, g) {
		t.Fatal("the first recovery cites the genesis hash")
	}
	r1 := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-r1", "node-1", "", spec(2, 0x54), 1), 0x53, g)
	r2 := bySheet(t, 1, KindSheetRecover, recoverBody(2, h(t, r1), "cred-r2", "node-2", "", spec(3, 0x55), 2), 0x54, r1)
	st := foldAll(t, []entry.Entry{g, r1, r2})
	if len(st.Rejected) != 0 || RecoveryChainHead(st) != h(t, r2) || st.Sheet.Generation != 3 {
		t.Fatalf("chain: %v head %s gen %d", st.Rejected, RecoveryChainHead(st), st.Sheet.Generation)
	}
	wrong := bySheet(t, 1, KindSheetRecover, recoverBody(2, h(t, g), "cred-w", "node-w", "", spec(3, 0x55), 3), 0x54, r1)
	if err := applyErr(t, []entry.Entry{g, r1}, wrong); err == nil {
		t.Fatal("a recovery citing the wrong previous hash applied")
	}
}

func TestG2FoldSheet_SamePreviousTwiceIsADuplicatePair(t *testing.T) {
	g := genesisEntry(t)
	a := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-a", "node-a", "", spec(2, 0x54), 1), 0x53, g)
	b := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-b", "node-b", "", spec(2, 0x55), 2), 0x53, g)
	st := foldAll(t, []entry.Entry{g, a, b})
	key := "1/" + h(t, g)
	got := append([]string{}, st.RecoveryKeys[key]...)
	want := []string{h(t, a), h(t, b)}
	if want[0] > want[1] {
		want[0], want[1] = want[1], want[0]
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("detection key %s: %v", key, got)
	}
	// Exactly one of the two took effect; the other is only recorded.
	active := 0
	for _, id := range []string{"cred-a", "cred-b"} {
		if st.Credentials[id] != nil {
			active++
		}
	}
	if active != 1 || st.Sheet.Generation != 2 {
		t.Fatalf("effects: %d credentials, generation %d", active, st.Sheet.Generation)
	}
}

func TestG2FoldSheet_RecoveryRefusals(t *testing.T) {
	g := genesisEntry(t)
	base := []entry.Entry{g}
	noSheet := recoverBody(1, h(t, g), "cred-r", "node-r", "", nil, 1)
	badGen := recoverBody(1, h(t, g), "cred-r", "node-r", "", spec(3, 0x54), 1)
	noNonce := recoverBody(1, h(t, g), "cred-r", "node-r", "", spec(2, 0x54), 1)
	noNonce.RecoveryNonce = ""
	badNonce := recoverBody(1, h(t, g), "cred-r", "node-r", "", spec(2, 0x54), 1)
	badNonce.RecoveryNonce = "not-hex"
	wrongPrev := recoverBody(1, keyHex(0x01), "cred-r", "node-r", "", spec(2, 0x54), 1)
	dupCred := recoverBody(1, h(t, g), ownerCred, "node-r", "", spec(2, 0x54), 1)
	cases := map[string]entry.Entry{
		"missing new_sheet":      bySheet(t, 1, KindSheetRecover, noSheet, 0x53, g),
		"generation jumps":       bySheet(t, 1, KindSheetRecover, badGen, 0x53, g),
		"missing nonce":          bySheet(t, 1, KindSheetRecover, noNonce, 0x53, g),
		"malformed nonce":        bySheet(t, 1, KindSheetRecover, badNonce, 0x53, g),
		"wrong previous":         bySheet(t, 1, KindSheetRecover, wrongPrev, 0x53, g),
		"credential id taken":    bySheet(t, 1, KindSheetRecover, dupCred, 0x53, g),
		"not the active sheet":   bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-r", "node-r", "", spec(2, 0x54), 1), 0x77, g),
		"signed by a credential": signed(t, ownerCred, 2, KindSheetRecover, recoverBody(1, h(t, g), "cred-r", "node-r", "", spec(2, 0x54), 1), g),
	}
	for name, e := range cases {
		if err := applyErr(t, base, e); err == nil {
			t.Fatalf("%s: applied", name)
		}
	}
	older := bySheet(t, 1, KindSheetRecover, recoverBody(0, h(t, g), "cred-r", "node-r", "", spec(1, 0x54), 1), 0x53, g)
	if err := applyErr(t, base, older); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("older generation: want ErrGenerationRevoked, got %v", err)
	}
}

// node.reenrol must be signed by the current sheet generation, not genesis.
func TestG2FoldSheet_ReenrolUsesTheCurrentSheet(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, g)
	body := NodeReenrolBody{OldNode: keyHex(0x4e), NewNode: keyHex(0x70), Tier: TierTrusted}
	withOld := bySheet(t, 2, KindNodeReenrol, body, 0x53, rec)
	withOld.Admission = &entry.Admission{Node: keyHex(0x70), Parents: []string{}, CheckpointSeq: 1, Nonce: "self"}
	if err := applyErr(t, []entry.Entry{g, rec}, withOld); !errors.Is(err, ErrNeedsSheet) {
		t.Fatalf("genesis sheet after rotation: want ErrNeedsSheet, got %v", err)
	}
	withNew := bySheet(t, 1, KindNodeReenrol, body, 0x54, rec)
	withNew.Admission = withOld.Admission
	st := foldAll(t, []entry.Entry{g, rec, withNew})
	if _, bad := st.Rejected[h(t, withNew)]; bad || st.Nodes[keyHex(0x4e)].Status != NodeRetired {
		t.Fatalf("current sheet: %v", st.Rejected)
	}
}

func TestG2FoldSheet_NoWaitingPeriodAnywhere(t *testing.T) {
	src, err := os.ReadFile("sheet.go")
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(src))
	for _, w := range []string{"wa" + "it", "del" + "ay", "cont" + "est", "cool" + "ing", "cool" + "off", "not" + "before", "not_" + "before", "unl" + "ock"} {
		if strings.Contains(low, w) {
			t.Fatalf("sheet.go mentions %q", w)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(SheetSpec{}), reflect.TypeOf(SheetRecoverBody{}), reflect.TypeOf(RecoveryCredential{}), reflect.TypeOf(RecoveryDevice{})} {
		for i := 0; i < typ.NumField(); i++ {
			n := strings.ToLower(typ.Field(i).Name + typ.Field(i).Tag.Get("json"))
			for _, w := range []string{"wa" + "it", "del" + "ay", "cont" + "est", "cool"} {
				if strings.Contains(n, w) {
					t.Fatalf("%s.%s", typ.Name(), typ.Field(i).Name)
				}
			}
		}
	}
}
