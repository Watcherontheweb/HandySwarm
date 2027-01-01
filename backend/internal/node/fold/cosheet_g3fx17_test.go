package fold

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX17 (D107): every admin holds their own backupKey; each recovers only its holder.

func fx17Recover(t *testing.T, st *State, signTag byte, seq uint64, gen uint32, prev string, next SheetSpec, cred, node string, parent entry.Entry) (entry.Entry, error) {
	t.Helper()
	body := SheetRecoverBody{
		Generation: gen, RecoveryNonce: strings.Repeat("a", 31) + string(rune('0'+seq%10)), PreviousRecoveryHash: prev,
		Credential: RecoveryCredential{ID: cred, PubCOSE: []byte{9}, Alg: -7}, Device: RecoveryDevice{Node: node},
		NewSheet: &next,
	}
	e := smBySheet(rvE(t, "", seq, KindSheetRecover, body, parent), signTag)
	return e, mdErr(t, st, e)
}

func fx17LockOut(st *State) {
	for _, c := range st.Credentials {
		c.Status = CredRevoked
	}
}

func TestG3FX17_ActivationIssuesTheCoOwnerItsOwnBackupKeyAndKeepsTheOwners(t *testing.T) {
	_, r, st := coFull(t)
	if g := st.generation(1); g == nil || g.Status != SheetActive {
		t.Fatal("the owner's backupKey was ended by the activation")
	}
	cg := st.activeCoSheet(coID)
	if cg == nil || cg.StartedIn != gtHash(t, r) || cg.Holder != coID {
		t.Fatalf("co-owner backupKey: %+v", cg)
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("G8: invariant helper after the real activation flow: %v", got)
	}
	if !holdsSheet(st, coID) || !holdsSheet(st, gtOwner) {
		t.Fatal("both admins hold their own backupKey")
	}
}

func TestG3FX17_ActivationWithoutABackupKeyRefused(t *testing.T) {
	f := coSetup(t, 2, coTwo)
	e := rvE(t, "cred-p1", 2, KindCoownerRetire, CoownerRetireBody{Coowner: coID, Credentials: []string{"cred-c1", "cred-c2"}}, last(f.log))
	e = smBySheet(e, 0x53)
	e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-p1"}, Alg: "ES256", Sig: []byte{1}})
	e.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-p1"}
	st := rvApply(t, f.log, nil)
	if err := mdErr(t, st, e); err == nil || !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("activation without the co-owner's backupKey: %v", err)
	}
	if st.Principals[coID].Rank != RankPendingCoowner {
		t.Fatal("the refused activation moved the co-owner")
	}
}

func TestG3FX17_EveryAdminLockedOutEachRecoversWithTheirOwnKey(t *testing.T) {
	_, r, st := coFull(t)
	// A third admin with a backupKey of its own, seeded (the staging of a second co-owner is a later slice).
	st.Principals["co-2"] = &Principal{ID: "co-2", AccountType: AccountHuman, Rank: RankCoOwner, CreatedBy: gtOwner, CreatedIn: st.Genesis}
	st.Ranks["co-2"] = RankCoOwner
	third := smSpec(1, 0x6f)
	st.addCoSheet("co-2", &third, "seed-entry")
	fx17LockOut(st)

	// The co-owner recovers with its own key.
	next2 := smSpec(2, 0x71)
	e2, err := fx17Recover(t, st, 0x6c, 1, 1, gtHash(t, r), next2, "cred-co-new", "dev-co-new", r)
	if err != nil {
		t.Fatalf("co-owner recovery with its own backupKey refused: %v", err)
	}
	// The owner recovers with its own key.
	nextO := smSpec(2, 0x70)
	if _, err := fx17Recover(t, st, 0x53, 2, 1, RecoveryChainHead(st), nextO, "cred-owner-new", "dev-owner-new", e2); err != nil {
		t.Fatalf("owner recovery with its own backupKey refused: %v", err)
	}
	// The third admin recovers with its own key.
	if _, err := fx17Recover(t, st, 0x6f, 3, 1, "seed-entry", smSpec(2, 0x72), "cred-co2-new", "dev-co2-new", e2); err != nil {
		t.Fatalf("third admin recovery refused: %v", err)
	}
	for cred, who := range map[string]string{"cred-co-new": coID, "cred-owner-new": gtOwner, "cred-co2-new": "co-2"} {
		c := st.Credentials[cred]
		if c == nil || c.Principal != who || c.Status != CredActive {
			t.Errorf("%s: %+v, want an active credential of %s", cred, c, who)
		}
	}
	// A used key is spent: the co-owner's generation 1 recovers nothing again, generation 2 does.
	if _, err := fx17Recover(t, st, 0x6c, 4, 1, gtHash(t, r), smSpec(3, 0x73), "cred-again", "dev-again", e2); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("a spent co-owner backupKey recovered again: %v", err)
	}
	if _, err := fx17Recover(t, st, 0x71, 5, 2, gtHash(t, e2), smSpec(3, 0x74), "cred-co-new2", "dev-co-new2", e2); err != nil {
		t.Fatalf("the co-owner's next generation refused: %v", err)
	}
	if st.Credentials["cred-co-new2"].Principal != coID {
		t.Fatal("the next generation recovered the wrong principal")
	}
}

func TestG3FX17_RemovedCoOwnerBackupKeyIsRevoked(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	k := soleSheetSpec(1, 0x75)
	st.addCoSheet("peer-1", k, "seed-entry")
	if err := soleApply(t, st, soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 0x77)})); err != nil {
		t.Fatalf("removal: %v", err)
	}
	if st.activeCoSheet("peer-1") != nil {
		t.Fatal("a removed co-owner still has an active backupKey")
	}
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("b", 32), PreviousRecoveryHash: "seed-entry",
		Credential: RecoveryCredential{ID: "cred-x", PubCOSE: []byte{9}, Alg: -7}, Device: RecoveryDevice{Node: "node-x"},
		NewSheet: soleSheetSpec(2, 0x76),
	}
	e := soleEntry(t, KindSheetRecover, "genesis", fx16SheetSigner(k), body)
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	if err := soleApply(t, st, e); !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("a removed co-owner recovered with its backupKey: %v", err)
	}
}
