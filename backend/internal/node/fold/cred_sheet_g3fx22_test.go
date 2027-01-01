package fold

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX22 (trace G9, G10).

func TestG3FX22_TopAdminCannotDropToOnePersonalNodeUnlessAPeerHoldsTwo(t *testing.T) {
	f, r, st := coFull(t)
	_ = f
	// The co-owner drops to one device while the owner still holds two: allowed.
	if err := mdErr(t, st, rvE(t, "cred-c2", 2, KindCredentialRevoke, TargetBody{Target: "cred-c1"}, r)); err != nil {
		t.Fatalf("the co-owner's drop with the owner on two nodes: %v", err)
	}
	// Now the owner would drop to one while the co-owner is down to one: refused.
	own := rvE(t, "cred-p1", 3, KindCredentialRevoke, TargetBody{Target: "cred-p2"}, r)
	if err := mdErr(t, st, own); !errors.Is(err, ErrRetireCredentials) {
		t.Fatalf("the owner dropped to one node with no peer on two: %v", err)
	}
	if st.Credentials["cred-p2"].Status != CredActive {
		t.Fatal("the refused revocation changed the credential")
	}
}

func TestG3FX22_RecoveredPasskeyRotatesTheSheetOnceAlone(t *testing.T) {
	st, _ := soleHousehold(t)
	genesisSheet := &SheetSpec{Generation: 1, SignPub: st.Sheet.SignPub}
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("f", 32), PreviousRecoveryHash: RecoveryChainHead(st),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7}, Device: RecoveryDevice{Node: "node-rec"},
		NewSheet: soleSheetSpec(2, 0x91),
	}
	rec := soleEntry(t, KindSheetRecover, "genesis", fx16SheetSigner(genesisSheet), body)
	rec.Signatures = []entry.Signature{{Signer: rec.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	if err := soleApply(t, st, rec); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	rh, _ := entry.Hash(rec)
	rot := func(gen uint32, tag byte, seq uint64, parent string) entry.Entry {
		e := soleEntry(t, KindSheetRotate, parent, entry.Signer{Kind: entry.SignerCredential, ID: "cred-rec"}, soleSheetSpec(gen, tag))
		e.SignerSeq = seq
		e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "webauthn", Sig: []byte{1}}}
		return e
	}
	first := rot(3, 0x92, 1, rh)
	if err := soleApply(t, st, first); err != nil {
		t.Fatalf("the recovered passkey could not replace its own generation alone: %v", err)
	}
	if st.Sheet.Generation != 3 {
		t.Fatalf("generation %d", st.Sheet.Generation)
	}
	fh, _ := entry.Hash(first)
	if err := soleApply(t, st, rot(4, 0x93, 2, fh)); err == nil {
		t.Fatal("the same passkey rotated a second time alone")
	}
}
