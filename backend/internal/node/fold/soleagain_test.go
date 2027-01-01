package fold

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

type soleVerifier struct{}

func (soleVerifier) Authorize(*State, entry.Entry) error { return nil }

func soleKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	return priv
}

func soleBody(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func soleSheetSpec(gen uint32, tag byte) *SheetSpec {
	return &SheetSpec{
		Generation:   gen,
		SignPub:      []byte{tag, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31},
		AgeRecipient: []byte{tag, 9, 9, 9},
	}
}

// soleHousehold builds a state with an owner and one credential, plus a first
// node, without folding a genesis entry through Apply.
func soleHousehold(t *testing.T) (*State, ed25519.PrivateKey) {
	t.Helper()
	priv := soleKey(t)
	st := NewState()
	st.Household = "household-1"
	st.Genesis = "genesis"
	st.Owner = "owner-1"
	st.Mode = "multi"
	st.Quorum = []string{"node-a"}
	st.Sheet = genesis.SheetRef{Generation: 1, SignPub: []byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}, AgeRecipient: []byte{7}}
	st.Principals["owner-1"] = &Principal{ID: "owner-1", AccountType: AccountHuman, Rank: RankOwner, CreatedIn: st.Genesis}
	st.Credentials["cred-owner-1"] = &Credential{ID: "cred-owner-1", Principal: "owner-1", Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
	st.Nodes["node-a"] = &Node{Key: "node-a", Tier: TierTrusted, EnrolledIn: st.Genesis}
	st.CreatedBy["owner-1"] = ""
	st.idx["genesis"] = 0
	_ = priv
	return st, priv
}

func soleAddPeer(t *testing.T, st *State, id, rank string) {
	t.Helper()
	st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: rank, CreatedBy: "owner-1", CreatedIn: "genesis"}
	st.CreatedBy[id] = "owner-1"
	st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Status: CredActive, AddedBy: "genesis", ActivatedBy: "genesis"}
}

func soleEntry(t *testing.T, kind, parent string, signer entry.Signer, body any) entry.Entry {
	t.Helper()
	e := entry.Entry{
		V: 1, Kind: kind, Household: "household-1", Signer: signer,
		Parents:   []string{parent},
		Body:      soleBody(t, body),
		Admission: &entry.Admission{Node: "node-a", Parents: []string{parent}},
	}
	return e
}

func soleApply(t *testing.T, st *State, e entry.Entry) error {
	t.Helper()
	_, err := Apply(st, e, soleVerifier{})
	return err
}

func TestG3SoleAgain_OneCredentialHolderRemovesLostPeerWithGeneration(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	e := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 2)})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("removal with generation refused: %v", err)
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
	if st.Credentials["cred-peer-1"].Status != CredRevoked {
		t.Fatal("peer credential not revoked")
	}
	if st.Sheet.Generation != 2 {
		t.Fatalf("sheet generation not advanced: %d", st.Sheet.Generation)
	}
}

func TestG3SoleAgain_RemovalWithoutGenerationRefused(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	e := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		PeerRemoveBody{Peer: "peer-1"})
	err := soleApply(t, st, e)
	if err == nil {
		t.Fatal("removal without generation accepted")
	}
	if st.Credentials["cred-peer-1"].Status == CredRevoked {
		t.Fatal("refused removal changed the state")
	}
}

func TestG3SoleAgain_SelfDeparturePendingUntilHolderApprovesWithGeneration(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	// peer-1 is the holder's last peer: its departure leaves the holder with no independent peer, so it is pending
	// until the holder's approval entry carries the new generation.
	e := soleEntry(t, KindPeerDepart, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-peer-1"}, PeerDepartBody{})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	p := st.Pending[h]
	if p == nil || p.Status != PendingOpen || p.Subject != "owner-1" {
		t.Fatalf("departure not pending on the holder: %+v", p)
	}
	if st.Credentials["cred-peer-1"].Status == CredRevoked {
		t.Fatal("pending departure revoked the credential")
	}
	// Approval without a generation is refused.
	noGen := soleEntry(t, KindSoleApprove, h, entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		SoleApproveBody{Target: h})
	if err := soleApply(t, st, noGen); err == nil {
		t.Fatal("approval without a generation accepted")
	}
	ap := soleEntry(t, KindSoleApprove, h, entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		SoleApproveBody{Target: h, NewSheet: soleSheetSpec(2, 3)})
	if err := soleApply(t, st, ap); err != nil {
		t.Fatalf("approval refused: %v", err)
	}
	if st.Credentials["cred-peer-1"].Status != CredRevoked {
		t.Fatal("departing credential not revoked after approval")
	}
	if st.Sheet.Generation != 2 {
		t.Fatalf("sheet generation not advanced: %d", st.Sheet.Generation)
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}

func TestG3SoleAgain_AuthorMayWithdraw(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	e := soleEntry(t, KindPeerDepart, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-peer-2"}, PeerDepartBody{})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	h, _ := entry.Hash(e)
	w := soleEntry(t, KindPendingWithdraw, h, entry.Signer{Kind: entry.SignerCredential, ID: "cred-peer-2"}, TargetBody{Target: h})
	if err := soleApply(t, st, w); err != nil {
		t.Fatalf("withdrawal refused: %v", err)
	}
	if st.Pending[h].Status != PendingWithdrawn {
		t.Fatalf("pending change not withdrawn: %s", st.Pending[h].Status)
	}
}

func TestG3SoleAgain_ConcurrentRemovalsHigherHashVoid(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	soleAddPeer(t, st, "peer-3", RankCoOwner)
	// Each removal alone leaves two co-owners that are each other's independent peers; the two removals together
	// would leave peer-3 without a peer. The fold applies in hash order, so the higher hash is the one refused.
	e1 := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, PeerRemoveBody{Peer: "peer-1"})
	e2 := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, PeerRemoveBody{Peer: "peer-2"})
	h1, _ := entry.Hash(e1)
	h2, _ := entry.Hash(e2)
	first, second := e1, e2
	if h1 > h2 {
		first, second = e2, e1
	}
	if err := soleApply(t, st, first); err != nil {
		t.Fatalf("first removal refused: %v", err)
	}
	err := soleApply(t, st, second)
	if err == nil {
		t.Fatal("second concurrent removal accepted")
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}

func TestG3SoleAgain_SingleEffectVoidedWhole(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	e := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, PeerRemoveBody{Peer: "peer-1"})
	if err := soleApply(t, st, e); err == nil {
		t.Fatal("single-effect removal without generation accepted")
	}
	h, _ := entry.Hash(e)
	if _, ok := st.Rejected[h]; !ok {
		t.Fatal("voided entry not recorded as rejected")
	}
	if st.Credentials["cred-peer-1"].Status == CredRevoked {
		t.Fatal("voided entry changed the state")
	}
}

func TestG3SoleAgain_ApproverWordingTwoCoowners(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	e := soleEntry(t, KindPeerDepart, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-peer-2"}, PeerDepartBody{})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	h, _ := entry.Hash(e)
	p := st.Pending[h]
	if p == nil {
		t.Fatal("departure not pending")
	}
	if p.Subject != "peer-1" {
		t.Fatalf("wrong approver: %s", p.Subject)
	}
	// The other co-owner may not approve.
	bad := soleEntry(t, KindSoleApprove, h, entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		SoleApproveBody{Target: h, NewSheet: soleSheetSpec(2, 4)})
	if err := soleApply(t, st, bad); err == nil {
		t.Fatal("non-affected user approved")
	}
}

func TestG3SoleAgain_HolderAddsSecondCredentialAndIssuesGeneration(t *testing.T) {
	st, _ := soleHousehold(t)
	// The holder adds a second credential and issues the generation through a
	// sheet rotation carrying two credentials.
	st.Devices["dev-owner"] = &Device{ID: "dev-owner", Node: "node-a", Principal: "owner-1", Tier: devTierPersonal}
	st.Credentials["cred-owner-1"].Device = "dev-owner"
	st.Credentials["cred-owner-2"] = &Credential{ID: "cred-owner-2", Principal: "owner-1", Status: CredActive, AddedBy: "genesis", ActivatedBy: "genesis", Device: "dev-owner-2"}
	st.Devices["dev-owner-2"] = &Device{ID: "dev-owner-2", Node: "node-b", Principal: "owner-1", Tier: devTierPersonal}
	e := soleEntry(t, KindSheetRotate, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, *soleSheetSpec(2, 5))
	e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, Sig: []byte{1}})
	e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-2"}, Sig: []byte{2}})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("rotation refused: %v", err)
	}
	if st.Sheet.Generation != 2 {
		t.Fatalf("generation not issued: %d", st.Sheet.Generation)
	}
}

func TestG3SoleAgain_NobodyWithPeerOfferedSheet(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	// peer-1 and peer-2 are independent peers of each other, so neither is offered a sheet: NeitherSheetNorPeer is
	// empty and no sheet annotation exists.
	for _, a := range st.Annotations {
		if a.Kind == AnnotationSoleSheet {
			t.Fatalf("a sheet was offered to %s", a.Subject)
		}
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}

func TestG3SoleAgain_ThreeNode(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	e := soleEntry(t, KindPeerRemove, "genesis", entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
		PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 6)})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("removal refused: %v", err)
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}
