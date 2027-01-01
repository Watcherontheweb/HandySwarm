package fold

import (
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX15: peer.remove needs a human owner or co-owner at or above the target's rank, and nobody removes the owner.

func fx15Remove(t *testing.T, st *State, signer entry.Signer, target string, gen uint32) error {
	t.Helper()
	e := soleEntry(t, KindPeerRemove, "genesis", signer, PeerRemoveBody{Peer: target, NewSheet: soleSheetSpec(gen, 0x61)})
	return soleApply(t, st, e)
}

func TestG3FX15_CoOwnerCannotRemoveOwner(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	if err := fx15Remove(t, st, solePeerSigner("peer-1"), "owner-1", 2); err == nil {
		t.Fatal("a co-owner removed the owner")
	}
	if st.Credentials["cred-owner-1"].Status != CredActive || st.Sheet.Generation != 1 {
		t.Fatal("the refused removal changed the state")
	}
}

func TestG3FX15_MinorAndAdultCannotRemoveCoOwner(t *testing.T) {
	for _, rank := range []string{RankMinor, RankAdult} {
		st, _ := soleHousehold(t)
		soleAddPeer(t, st, "peer-1", RankCoOwner)
		soleAddPeer(t, st, "kid-1", rank)
		if err := fx15Remove(t, st, solePeerSigner("kid-1"), "peer-1", 2); err == nil {
			t.Fatalf("a %s removed a co-owner", rank)
		}
		if st.Credentials["cred-peer-1"].Status != CredActive {
			t.Fatalf("the refused %s removal revoked the co-owner", rank)
		}
	}
}

func TestG3FX15_AgentCannotRemoveCoOwner(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "bot-1", RankCoOwner)
	st.Principals["bot-1"].AccountType = AccountAgent
	if err := fx15Remove(t, st, solePeerSigner("bot-1"), "peer-1", 2); err == nil {
		t.Fatal("an agent removed a co-owner")
	}
}

func TestG3FX15_OwnerAndCoOwnerRemovalsStillWork(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	if err := soleApply(t, st, soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 0x62)})); err != nil {
		t.Fatalf("owner removal of a co-owner refused: %v", err)
	}
	st2, _ := soleHousehold(t)
	soleAddPeer(t, st2, "peer-1", RankCoOwner)
	soleAddPeer(t, st2, "peer-2", RankCoOwner)
	if err := soleApply(t, st2, soleEntry(t, KindPeerRemove, "genesis", solePeerSigner("peer-2"), PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 0x63)})); err != nil {
		t.Fatalf("co-owner removal of an equal co-owner refused: %v", err)
	}
}

// G3-FX16: sheet.recover binds the credential to the holder of the generation, not always to the owner.

func fx16SheetSigner(spec *SheetSpec) entry.Signer {
	return entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(spec.SignPub)}
}

func fx16Recover(t *testing.T, st *State, spec *SheetSpec, gen uint32, next *SheetSpec, cred, node string) error {
	t.Helper()
	body := SheetRecoverBody{
		Generation: gen, RecoveryNonce: "00000000000000000000000000000001", PreviousRecoveryHash: RecoveryChainHead(st),
		Credential: RecoveryCredential{ID: cred, PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: node},
		NewSheet:   next,
	}
	e := soleEntry(t, KindSheetRecover, "genesis", fx16SheetSigner(spec), body)
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return soleApply(t, st, e)
}

func TestG3FX16_CoOwnerBackupKeyRecoversTheCoOwnerNotTheOwner(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	gen2 := soleSheetSpec(2, 0x71)
	if err := soleApply(t, st, soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1", NewSheet: gen2})); err != nil {
		t.Fatalf("removal issuing the generation to peer-2: %v", err)
	}
	gen3 := soleSheetSpec(3, 0x72)
	if err := fx16Recover(t, st, gen2, 2, gen3, "cred-rec", "node-rec"); err != nil {
		t.Fatalf("recovery by the co-owner's backupKey refused: %v", err)
	}
	c := st.Credentials["cred-rec"]
	if c == nil || c.Status != CredActive {
		t.Fatal("recovery bound no active credential")
	}
	if c.Principal != "peer-2" {
		t.Fatalf("the recovered credential belongs to %q, want the holder peer-2", c.Principal)
	}
	// The next generation stays with the holder.
	if err := fx16Recover(t, st, gen3, 3, soleSheetSpec(4, 0x73), "cred-rec2", "node-rec2"); err != nil {
		t.Fatalf("second recovery by the same holder refused: %v", err)
	}
	if st.Credentials["cred-rec2"].Principal != "peer-2" {
		t.Fatalf("generation 3 recovered %q, want peer-2", st.Credentials["cred-rec2"].Principal)
	}
}

func TestG3FX16_GenesisBackupKeyStillRecoversTheOwner(t *testing.T) {
	st, _ := soleHousehold(t)
	genesisSheet := &SheetSpec{Generation: 1, SignPub: st.Sheet.SignPub}
	if err := fx16Recover(t, st, genesisSheet, 1, soleSheetSpec(2, 0x74), "cred-rec", "node-rec"); err != nil {
		t.Fatalf("owner recovery refused: %v", err)
	}
	if st.Credentials["cred-rec"].Principal != "owner-1" {
		t.Fatalf("genesis backupKey recovered %q, want owner-1", st.Credentials["cred-rec"].Principal)
	}
}

func TestG3FX16_RemovalNeedingTwoHoldersIsRefusedWhole(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	soleAddPeer(t, st, "peer-3", RankCoOwner)
	st.Principals["peer-2"].CreatedBy = "peer-3"
	st.Principals["peer-3"].CreatedBy = "peer-2"
	if got := affectedBy(st, "peer-1"); len(got) != 2 {
		t.Fatalf("fixture: affected = %v, want two users", got)
	}
	if err := soleApply(t, st, soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 0x75)})); err == nil {
		t.Fatal("a removal needing a backupKey for two users was accepted with a single slot")
	}
	if st.Credentials["cred-peer-1"].Status != CredActive || st.Sheet.Generation != 1 {
		t.Fatal("the refused removal changed the state")
	}
}
