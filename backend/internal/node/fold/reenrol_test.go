package fold_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

func sheetSignerID() string {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return hex.EncodeToString(pub)
}

// reenrolEntry is a node.reenrol signed by the genesis sheet (the signature
// bytes are fake; allowAll stands in for the verifier).
func reenrolEntry(t *testing.T, seq uint64, oldTag, newTag byte, tier string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	e := signed(t, ownerCred, seq, KindNodeReenrol, NodeReenrolBody{OldNode: keyHex(oldTag), NewNode: keyHex(newTag), Tier: tier}, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: sheetSignerID()}
	e.Admission = &entry.Admission{Node: keyHex(newTag), Parents: []string{}, CheckpointSeq: 1, Nonce: "self"}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

func TestG2Reenrol_FoldRetiresOldNodeDeterministically(t *testing.T) {
	log := sampleLog(t)
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, log[0])
	all := append(append([]entry.Entry{}, log...), r)
	st := foldAll(t, all)
	if _, bad := st.Rejected[h(t, r)]; bad {
		t.Fatalf("refused: %s", st.Rejected[h(t, r)])
	}
	old, nw := st.Nodes[keyHex(0x4e)], st.Nodes[keyHex(0x70)]
	if old.Status != NodeRetired || old.RetiredIn != h(t, r) || old.ReplacedBy != keyHex(0x70) {
		t.Fatalf("old node: %+v", old)
	}
	if nw == nil || nw.Status != "" || nw.Tier != TierTrusted || nw.EnrolledIn != h(t, r) {
		t.Fatalf("new node: %+v", nw)
	}
	if len(st.Quorum) != 1 || st.Quorum[0] != keyHex(0x70) {
		t.Fatalf("quorum: %v", st.Quorum)
	}
}

func TestG2Reenrol_UnsignedBySheetRefused(t *testing.T) {
	g := genesisEntry(t)
	byOwner := reenrolEntry(t, 2, 0x4e, 0x70, TierTrusted, g)
	byOwner.Signer = entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}
	byOwner.Signatures = []entry.Signature{{Signer: byOwner.Signer, Alg: "ES256", Sig: []byte{1}}}
	noSig := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	noSig.Signatures = nil
	otherSheet := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	otherSheet.Signer.ID = keyHex(0x99)
	otherSheet.Signatures = []entry.Signature{{Signer: otherSheet.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	for name, e := range map[string]entry.Entry{"owner": byOwner, "unsigned": noSig, "other sheet": otherSheet} {
		st := NewState()
		if _, err := Apply(st, g, allowAll{}); err != nil {
			t.Fatal(err)
		}
		if _, err := Apply(st, e, allowAll{}); !errors.Is(err, ErrNeedsSheet) {
			t.Fatalf("%s: want ErrNeedsSheet, got %v", name, err)
		}
		if st.Nodes[keyHex(0x4e)].Status != "" {
			t.Fatalf("%s: refused entry changed the node", name)
		}
	}
}

func TestG2Reenrol_SecondReenrolRetiresTheFirstNewKey(t *testing.T) {
	g := genesisEntry(t)
	r1 := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	r2 := reenrolEntry(t, 2, 0x70, 0x71, TierTrusted, r1)
	r2.PrevSignerHash = h(t, r1)
	st := foldAll(t, []entry.Entry{g, r1, r2})
	if st.Nodes[keyHex(0x4e)].Status != NodeRetired || st.Nodes[keyHex(0x70)].Status != NodeRetired ||
		st.Nodes[keyHex(0x70)].ReplacedBy != keyHex(0x71) || st.Nodes[keyHex(0x71)].Status != "" {
		t.Fatalf("nodes: %+v %+v %+v", st.Nodes[keyHex(0x4e)], st.Nodes[keyHex(0x70)], st.Nodes[keyHex(0x71)])
	}
	if len(st.Quorum) != 1 || st.Quorum[0] != keyHex(0x71) {
		t.Fatalf("quorum: %v", st.Quorum)
	}
}

func TestG2Reenrol_RefusesBadTargets(t *testing.T) {
	g := genesisEntry(t)
	sh := enrol(t, 2, 0x61, TierShared, g)
	cases := map[string]entry.Entry{
		"unknown old node": reenrolEntry(t, 1, 0x33, 0x70, TierTrusted, sh),
		"new node exists":  reenrolEntry(t, 1, 0x4e, 0x61, TierTrusted, sh),
		"tier change":      reenrolEntry(t, 1, 0x61, 0x70, TierTrusted, sh),
		"same key":         reenrolEntry(t, 1, 0x4e, 0x4e, TierTrusted, sh),
	}
	for name, e := range cases {
		st, err := Fold([]entry.Entry{g, sh}, allowAll{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Apply(st, e, allowAll{}); err == nil {
			t.Fatalf("%s: applied", name)
		}
	}
	// Retired once, a node cannot be re-enrolled again.
	r1 := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	again := reenrolEntry(t, 2, 0x4e, 0x71, TierTrusted, r1)
	st := foldAll(t, []entry.Entry{g, r1, again})
	if _, bad := st.Rejected[h(t, again)]; !bad {
		t.Fatal("a retired node was re-enrolled twice")
	}
}

func TestG2Reenrol_RetiredNodeSignsNothing(t *testing.T) {
	g := genesisEntry(t)
	r := reenrolEntry(t, 1, 0x4e, 0x70, TierTrusted, g)
	o := signed(t, ownerCred, 2, KindOnboardingOffer, offerBody("offer-1", ownerID, 1), r)
	oldUse := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+10), o)
	newUse := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+10), o)
	newUse.Signer.ID = keyHex(0x70)
	st := foldAll(t, []entry.Entry{g, r, o, oldUse, newUse})
	if _, bad := st.Rejected[h(t, oldUse)]; !bad {
		t.Fatal("the retired node key signed an entry after its re-enrolment")
	}
	if _, bad := st.Rejected[h(t, newUse)]; bad {
		t.Fatalf("the new node key: %s", st.Rejected[h(t, newUse)])
	}
}

// quarantinedLog is genesis, a shared node 0x61 and a checkpoint fault that
// quarantines it.
func quarantinedLog(t *testing.T) []entry.Entry {
	t.Helper()
	g := genesisEntry(t)
	en := enrol(t, 2, 0x61, TierShared, g)
	fault := nodeSigned(t, 1, KindFaultCheckpoint, CheckpointFaultBody{Node: keyHex(0x61), Reason: "fork", Seq: 5}, en)
	return []entry.Entry{g, en, fault}
}

func TestG2Reenrol_QuarantinedNodeReenrolsWithTheCurrentSheet(t *testing.T) {
	log := quarantinedLog(t)
	if st, _ := Fold(log, allowAll{}); st.Nodes[keyHex(0x61)].Status != NodeQuarantined {
		t.Fatalf("setup: %+v", st.Nodes[keyHex(0x61)])
	}
	r := reenrolEntry(t, 1, 0x61, 0x70, TierShared, log[2])
	oldAdmitted := admittedBy(create(t, 3, "agent-old", AccountAgent, RankAgent, r), 0x61, "n-old")
	newAdmitted := admittedBy(create(t, 4, "agent-new", AccountAgent, RankAgent, oldAdmitted), 0x70, "n-new")
	st := foldAll(t, append(append([]entry.Entry{}, log...), r, oldAdmitted, newAdmitted))
	if reason, bad := st.Rejected[h(t, r)]; bad {
		t.Fatalf("re-enrolling a quarantined node: %s", reason)
	}
	old, nw := st.Nodes[keyHex(0x61)], st.Nodes[keyHex(0x70)]
	if old.Status != NodeRetired || old.ReplacedBy != keyHex(0x70) || nw == nil || nw.Status != "" {
		t.Fatalf("old %+v new %+v", old, nw)
	}
	if reason := st.Rejected[h(t, oldAdmitted)]; !strings.Contains(reason, ErrAdmittedByRetiredNode.Error()) {
		t.Fatalf("the old key after re-enrolment: %q", reason)
	}
	if _, bad := st.Rejected[h(t, newAdmitted)]; bad || st.Principals["agent-new"] == nil {
		t.Fatalf("the new key: %v", st.Rejected)
	}
}

func TestG2Reenrol_QuarantinedNodeStaleSheetRefused(t *testing.T) {
	log := quarantinedLog(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, log[0]), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, log[2])
	body := NodeReenrolBody{OldNode: keyHex(0x61), NewNode: keyHex(0x70), Tier: TierShared}
	stale := bySheet(t, 2, KindNodeReenrol, body, 0x53, rec)
	stale.Admission = &entry.Admission{Node: keyHex(0x70), Parents: []string{}, CheckpointSeq: 1, Nonce: "self"}
	base := append(append([]entry.Entry{}, log...), rec)
	if err := applyErr(t, base, stale); !errors.Is(err, ErrNeedsSheet) {
		t.Fatalf("stale sheet: want ErrNeedsSheet, got %v", err)
	}
	cur := bySheet(t, 1, KindNodeReenrol, body, 0x54, rec)
	cur.Admission = stale.Admission
	if err := applyErr(t, base, cur); err != nil {
		t.Fatalf("current sheet: %v", err)
	}
	// A passkey cannot re-enrol a quarantined node either.
	byKey := signed(t, ownerCred, 5, KindNodeReenrol, body, rec)
	byKey.Admission = stale.Admission
	if err := applyErr(t, base, byKey); err == nil {
		t.Fatal("a passkey re-enrolled a node")
	}
}
