package fold

import (
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX19 (D109): sheet.recover may carry revoke_others, the holder's choice: the holder's other credentials are
// revoked and their sessions end. Without the flag nothing else changes. The default is the UI's.

func TestG3FX19_RevokeOthersRevokesTheHoldersOtherPasskeysAndSessions(t *testing.T) {
	st, _ := soleHousehold(t)
	genesisSheet := &SheetSpec{Generation: 1, SignPub: st.Sheet.SignPub}
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("c", 32), PreviousRecoveryHash: RecoveryChainHead(st),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7}, Device: RecoveryDevice{Node: "node-rec"},
		NewSheet: soleSheetSpec(2, 0x81), RevokeOthers: true,
	}
	e := soleEntry(t, KindSheetRecover, "genesis", fx16SheetSigner(genesisSheet), body)
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("recovery with revoke_others refused: %v", err)
	}
	if st.Credentials["cred-owner-1"].Status != CredRevoked {
		t.Fatalf("the owner's old passkey is %s", st.Credentials["cred-owner-1"].Status)
	}
	if c := st.Credentials["cred-rec"]; c == nil || c.Status != CredActive {
		t.Fatalf("the recovered passkey: %+v", c)
	}
	if st.SessionsRevokedAt["owner-1"] == 0 {
		t.Fatal("the owner's sessions were not ended")
	}
}

func TestG3FX19_WithoutTheFlagNothingElseChanges(t *testing.T) {
	st, _ := soleHousehold(t)
	genesisSheet := &SheetSpec{Generation: 1, SignPub: st.Sheet.SignPub}
	if err := fx16Recover(t, st, genesisSheet, 1, soleSheetSpec(2, 0x82), "cred-rec", "node-rec"); err != nil {
		t.Fatal(err)
	}
	if st.Credentials["cred-owner-1"].Status != CredActive || st.SessionsRevokedAt["owner-1"] != 0 {
		t.Fatal("a recovery without revoke_others changed the holder's other passkeys or sessions")
	}
}

func TestG3FX19_RevokeOthersTouchesOnlyTheHolder(t *testing.T) {
	_, r, st := coFull(t)
	next := smSpec(2, 0x83)
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("d", 32), PreviousRecoveryHash: gtHash(t, r),
		Credential: RecoveryCredential{ID: "cred-co-new", PubCOSE: []byte{9}, Alg: -7}, Device: RecoveryDevice{Node: "dev-co-new"},
		NewSheet: &next, RevokeOthers: true,
	}
	e := smBySheet(rvE(t, "", 1, KindSheetRecover, body, r), 0x6c)
	if err := mdErr(t, st, e); err != nil {
		t.Fatalf("co-owner recovery with revoke_others: %v", err)
	}
	for _, c := range []string{"cred-c1", "cred-c2"} {
		if st.Credentials[c].Status != CredRevoked {
			t.Errorf("co-owner's %s is %s", c, st.Credentials[c].Status)
		}
	}
	for _, c := range []string{"cred-owner", "cred-p1"} {
		if cr := st.Credentials[c]; cr != nil && cr.Principal == gtOwner && cr.Status != CredActive {
			t.Errorf("the owner's %s was revoked by the co-owner's recovery", c)
		}
	}
	if st.SessionsRevokedAt[coID] == 0 || st.SessionsRevokedAt[gtOwner] != 0 {
		t.Fatalf("sessions: %+v", st.SessionsRevokedAt)
	}
}
