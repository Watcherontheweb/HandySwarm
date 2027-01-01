package fold

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
)

func soleOwnerSigner() entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}
}

func solePeerSigner(id string) entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: "cred-" + id}
}

// A holder's removal that would leave someone without a peer is refused whole when it carries no new_sheet, and the
// refused entry changes nothing.
func TestG3SoleAgainRemoval_HolderRemovalWithoutNewSheetRefused(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	// Removing peer-1 leaves peer-2 with no independent peer.
	e := soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1"})
	if err := soleApply(t, st, e); err == nil {
		t.Fatal("removal that leaves peer-2 without a peer was accepted without new_sheet")
	}
	h, _ := entry.Hash(e)
	if _, ok := st.Rejected[h]; !ok {
		t.Fatal("refused removal not recorded as rejected")
	}
	if st.Credentials["cred-peer-1"].Status == CredRevoked || st.Sheet.Generation != 1 {
		t.Fatal("refused removal changed the state")
	}
	// With a generation the same removal applies and peer-2 is recorded as holding the new sheet.
	e2 := soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1", NewSheet: soleSheetSpec(2, 7)})
	if err := soleApply(t, st, e2); err != nil {
		t.Fatalf("removal with new_sheet refused: %v", err)
	}
	if st.Credentials["cred-peer-1"].Status != CredRevoked || st.Sheet.Generation != 2 {
		t.Fatal("removal with new_sheet did not apply")
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}

// A removal that leaves every remaining co-owner with a peer needs no new generation.
func TestG3SoleAgainRemoval_NoGenerationWhenEveryoneKeepsAPeer(t *testing.T) {
	st, _ := soleHousehold(t)
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		soleAddPeer(t, st, id, RankCoOwner)
	}
	e := soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1"})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("removal refused although two co-owners stay as peers: %v", err)
	}
	if st.Sheet.Generation != 1 {
		t.Fatalf("a generation was issued without need: %d", st.Sheet.Generation)
	}
}

// A departure that would leave someone peerless leaves the action pending: nothing is revoked until the affected user's
// sole.approve carries new_sheet, and only that user may approve.
func TestG3SoleAgainRemoval_DeparturePendingUntilSoleApproveWithNewSheet(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	e := soleEntry(t, KindPeerDepart, "genesis", solePeerSigner("peer-2"), PeerDepartBody{})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	h, _ := entry.Hash(e)
	if p := st.Pending[h]; p == nil || p.Status != PendingOpen || p.Subject != "peer-1" {
		t.Fatalf("departure not pending on peer-1: %+v", st.Pending[h])
	}
	if st.Credentials["cred-peer-2"].Status == CredRevoked {
		t.Fatal("pending departure already revoked the credential")
	}
	noSheet := soleEntry(t, KindSoleApprove, h, solePeerSigner("peer-1"), SoleApproveBody{Target: h})
	if err := soleApply(t, st, noSheet); err == nil {
		t.Fatal("sole.approve without new_sheet accepted")
	}
	wrong := soleEntry(t, KindSoleApprove, h, soleOwnerSigner(), SoleApproveBody{Target: h, NewSheet: soleSheetSpec(2, 8)})
	if err := soleApply(t, st, wrong); err == nil {
		t.Fatal("sole.approve by a user who is not the affected one accepted")
	}
	if st.Credentials["cred-peer-2"].Status == CredRevoked || st.Pending[h].Status != PendingOpen {
		t.Fatal("refused approvals changed the state")
	}
	ok := soleEntry(t, KindSoleApprove, h, solePeerSigner("peer-1"), SoleApproveBody{Target: h, NewSheet: soleSheetSpec(2, 9)})
	if err := soleApply(t, st, ok); err != nil {
		t.Fatalf("sole.approve with new_sheet refused: %v", err)
	}
	if st.Credentials["cred-peer-2"].Status != CredRevoked || st.Pending[h].Status != PendingApproved {
		t.Fatal("approved departure did not complete")
	}
	if st.Sheet.Generation != 2 {
		t.Fatalf("generation not issued: %d", st.Sheet.Generation)
	}
}

// A user recorded as holding a sole_sheet needs no independent peer: a later departure that leaves it alone applies at
// once.
func TestG3SoleAgainRemoval_SoleSheetUserNeedsNoPeer(t *testing.T) {
	st, _ := soleHousehold(t)
	soleAddPeer(t, st, "peer-1", RankCoOwner)
	soleAddPeer(t, st, "peer-2", RankCoOwner)
	e := soleEntry(t, KindPeerDepart, "genesis", solePeerSigner("peer-2"), PeerDepartBody{})
	if err := soleApply(t, st, e); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	h, _ := entry.Hash(e)
	ap := soleEntry(t, KindSoleApprove, h, solePeerSigner("peer-1"), SoleApproveBody{Target: h, NewSheet: soleSheetSpec(2, 10)})
	if err := soleApply(t, st, ap); err != nil {
		t.Fatalf("approval refused: %v", err)
	}
	holds := false
	for _, a := range st.Annotations {
		if a.Kind == AnnotationSoleSheet && a.Subject == "peer-1" {
			holds = true
		}
	}
	if !holds {
		t.Fatal("peer-1 not recorded as holding the new sheet")
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("a sole_sheet user with no peer is reported: %v", got)
	}
	// A new co-owner arrives and leaves again: peer-1 is peerless but holds a sheet, so the departure applies at once.
	soleAddPeer(t, st, "peer-3", RankCoOwner)
	d := soleEntry(t, KindPeerDepart, "genesis", solePeerSigner("peer-3"), PeerDepartBody{})
	if err := soleApply(t, st, d); err != nil {
		t.Fatalf("departure refused: %v", err)
	}
	dh, _ := entry.Hash(d)
	if p := st.Pending[dh]; p != nil {
		t.Fatalf("departure pending although peer-1 holds a sheet: %+v", p)
	}
	if st.Credentials["cred-peer-3"].Status != CredRevoked {
		t.Fatal("departure did not apply at once")
	}
}

// Of two concurrent removals that together leave a co-owner with no peer, the one with the higher entry hash is
// refused and recorded; the lower one stays applied.
func TestG3SoleAgainRemoval_ConcurrentHigherHashRefused(t *testing.T) {
	st, _ := soleHousehold(t)
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		soleAddPeer(t, st, id, RankCoOwner)
	}
	e1 := soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-1"})
	e2 := soleEntry(t, KindPeerRemove, "genesis", soleOwnerSigner(), PeerRemoveBody{Peer: "peer-2"})
	h1, _ := entry.Hash(e1)
	h2, _ := entry.Hash(e2)
	low, high, lowTarget, highTarget := e1, e2, "peer-1", "peer-2"
	hl, hh := h1, h2
	if h1 > h2 {
		low, high, lowTarget, highTarget = e2, e1, "peer-2", "peer-1"
		hl, hh = h2, h1
	}
	if err := soleApply(t, st, low); err != nil {
		t.Fatalf("lower-hash removal refused: %v", err)
	}
	if err := soleApply(t, st, high); err == nil {
		t.Fatal("higher-hash removal accepted")
	}
	if _, ok := st.Rejected[hh]; !ok {
		t.Fatal("higher-hash removal not recorded as rejected")
	}
	if _, ok := st.Rejected[hl]; ok {
		t.Fatal("lower-hash removal recorded as rejected")
	}
	if st.Credentials["cred-"+lowTarget].Status != CredRevoked || st.Credentials["cred-"+highTarget].Status == CredRevoked {
		t.Fatal("wrong removal took effect")
	}
	if got := NeitherSheetNorPeer(st); len(got) != 0 {
		t.Fatalf("invariant broken: %v", got)
	}
}
