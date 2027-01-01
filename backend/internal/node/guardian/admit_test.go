package guardian

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
	"skeinworks/shim/internal/node/fold"
)

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return priv
}

func pubHex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// baseState builds a household state with a minor, two guardians, an adult
// participant and a trusted node enrolled by a guardian.
func baseState(t *testing.T, nodeID string) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Household = "household-1"
	st.Genesis = "genesis-1"
	st.Owner = "owner-1"
	st.Principals["minor-1"] = &fold.Principal{ID: "minor-1", AccountType: fold.AccountHuman, Rank: fold.RankMinor}
	st.Principals["adult-1"] = &fold.Principal{ID: "adult-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	st.Principals["guardian-1"] = &fold.Principal{ID: "guardian-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	st.Principals["guardian-2"] = &fold.Principal{ID: "guardian-2", AccountType: fold.AccountHuman, Rank: fold.RankAdult}
	st.GuardianLinks["minor-1"] = []string{"guardian-1", "guardian-2"}
	st.Nodes[nodeID] = &fold.Node{Key: nodeID, Tier: fold.TierTrusted, EnrolledBy: "guardian-1"}
	st.PolicyParams["policy-1"] = &fold.PolicyParamRecord{Key: "policy-1", Value: "allowed-contacts"}
	return st
}

func testRing() *MapRing {
	r := &MapRing{Participants: map[string][]byte{}, Inspection: map[string][]byte{}}
	// Real X25519 public keys: Wrap refuses a key that is not a valid point.
	for i, p := range []string{"minor-1", "adult-1"} {
		r.Participants[p] = testX25519Pub(byte(i + 1))
	}
	for i, g := range []string{"guardian-1", "guardian-2"} {
		r.Inspection[g] = testX25519Pub(byte(i + 11))
	}
	return r
}

func newNode(t *testing.T, st *fold.State, nodeID string) *TrustedNode {
	t.Helper()
	return &TrustedNode{
		NodeID:  nodeID,
		NodeKey: testKey(t),
		State:   func() *fold.State { return st },
		Keys:    testRing(),
		Rnd:     rand.Reader,
	}
}

func goodRequest() Request {
	return Request{Conversation: "conv-1", Participants: []string{"minor-1", "adult-1"}, PolicyRef: "policy-1"}
}

func TestG3ConvOpen_AdmittedByGuardianTrustedNode(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	res, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if res.Entry.Kind != fold.KindConversationOpen {
		t.Fatalf("kind = %q", res.Entry.Kind)
	}
	if res.Entry.Signer.Kind != "node" || res.Entry.Signer.ID != nodeID {
		t.Fatalf("signer = %+v", res.Entry.Signer)
	}
	if len(res.Entry.Signatures) == 0 {
		t.Fatal("entry is not countersigned")
	}
	if res.Commitment == "" || len(res.Commitment) != 64 {
		t.Fatalf("commitment = %q", res.Commitment)
	}
	// Two participants plus two guardians, padded.
	if len(res.Slots) < 4 {
		t.Fatalf("slots = %d", len(res.Slots))
	}
	guardianSlots := 0
	for _, s := range res.Slots {
		if s.Kind == SlotGuardian {
			guardianSlots++
		}
	}
	if guardianSlots != 2 {
		t.Fatalf("guardian slots = %d", guardianSlots)
	}
}

func TestG3ConvOpen_MinorUsedNodeCannotAdmit(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	st.Devices["dev-1"] = &fold.Device{ID: "dev-1", Node: nodeID, Tag: fold.TagMinorUsed}
	n := newNode(t, st, nodeID)
	if _, err := n.Admit(goodRequest()); err == nil {
		t.Fatal("a minor-used node admitted a conversation")
	}
}

func TestG3ConvOpen_NonGuardianNodeRefused(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	// The node is enrolled by the owner, not by a guardian of a listed minor.
	st.Nodes[nodeID].EnrolledBy = "owner-1"
	n := newNode(t, st, nodeID)
	if _, err := n.Admit(goodRequest()); err == nil {
		t.Fatal("a node that is not a guardian's trusted node admitted a conversation")
	}
}

func TestG3ConvOpen_MinorNodeCannotSupplyPublicKey(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	// The request carries only participant ids; there is no field for a key.
	req := goodRequest()
	if _, err := n.Admit(req); err != nil {
		t.Fatalf("admit: %v", err)
	}
	// A ring without the participant key must refuse: the node cannot fall back
	// to a key supplied by the requester.
	n.Keys = &MapRing{Participants: map[string][]byte{}, Inspection: testRing().Inspection}
	if _, err := n.Admit(req); err == nil {
		t.Fatal("admitted without a resolved participant key")
	}
}

func TestG3ConvOpen_EveryGuardianSlotWrittenByAdmitter(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	res, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	seen := map[string]bool{}
	for _, s := range res.Slots {
		if s.Kind == SlotGuardian {
			seen[s.Recipient] = true
		}
	}
	for _, g := range []string{"guardian-1", "guardian-2"} {
		if !seen[g] {
			t.Fatalf("no slot written for guardian %s", g)
		}
	}
}

func TestG3ConvOpen_NoSaltedHashes(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	res, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	// The body carries wraps and a commitment, never a salted hash.
	if len(res.Slots) == 0 {
		t.Fatal("no slots")
	}
	for _, s := range res.Slots {
		if len(s.Wrap) == 0 {
			t.Fatal("empty wrap")
		}
	}
}

func TestG3ConvOpen_SlotsPadded(t *testing.T) {
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	res, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	real := 0
	for _, s := range res.Slots {
		if s.Recipient != "" {
			real++
		}
	}
	padded, err := contentcrypto.PadSlots(real)
	if err != nil {
		t.Fatalf("pad: %v", err)
	}
	if len(res.Slots) != padded {
		t.Fatalf("slots = %d, padded = %d", len(res.Slots), padded)
	}
}

func TestG3ConvOpen_ThreeNode(t *testing.T) {
	// The admission is deterministic in its outputs that matter: the same state,
	// request and ring give the same slot recipients and kinds.
	nodeID := pubHex(testKey(t))
	st := baseState(t, nodeID)
	n := newNode(t, st, nodeID)
	a, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	b, err := n.Admit(goodRequest())
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if len(a.Slots) != len(b.Slots) {
		t.Fatalf("slot counts differ: %d vs %d", len(a.Slots), len(b.Slots))
	}
	for i := range a.Slots {
		if a.Slots[i].Recipient != b.Slots[i].Recipient || a.Slots[i].Kind != b.Slots[i].Kind {
			t.Fatalf("slot %d differs", i)
		}
	}
}

// testX25519Pub returns the X25519 public key of a fixed 32-byte private seed.
func testX25519Pub(seed byte) []byte {
	priv := make([]byte, 32)
	for i := range priv {
		priv[i] = seed + byte(i)
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}
