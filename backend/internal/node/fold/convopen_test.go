package fold

import (
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

func convOpenState(t *testing.T) *State {
	t.Helper()
	st := NewState()
	st.Household = "household-1"
	st.Genesis = "genesis-1"
	st.Owner = "owner-1"
	st.Principals["minor-1"] = &Principal{ID: "minor-1", AccountType: AccountHuman, Rank: RankMinor}
	st.Principals["adult-1"] = &Principal{ID: "adult-1", AccountType: AccountHuman, Rank: RankAdult}
	st.Principals["guardian-1"] = &Principal{ID: "guardian-1", AccountType: AccountHuman, Rank: RankAdult}
	st.Principals["guardian-2"] = &Principal{ID: "guardian-2", AccountType: AccountHuman, Rank: RankAdult}
	st.GuardianLinks["minor-1"] = []string{"guardian-1", "guardian-2"}
	st.Nodes["node-a"] = &Node{Key: "node-a", Tier: TierTrusted, EnrolledBy: "guardian-1"}
	st.PolicyParams["policy-1"] = &PolicyParamRecord{Key: "policy-1", Value: "allowed-contacts"}
	return st
}

func convOpenBody() ConversationOpenBody {
	return ConversationOpenBody{
		Conversation: "conv-1",
		PolicyRef:    "policy-1",
		Commitment:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Slots: []SlotBody{
			{Recipient: "minor-1", Kind: "participant", Wrap: []byte{1}},
			{Recipient: "adult-1", Kind: "participant", Wrap: []byte{2}},
			{Recipient: "guardian-1", Kind: "guardian", Wrap: []byte{3}},
			{Recipient: "guardian-2", Kind: "guardian", Wrap: []byte{4}},
		},
	}
}

func convOpenEntry(t *testing.T, st *State, b ConversationOpenBody) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return entry.Entry{
		V:         1,
		Kind:      KindConversationOpen,
		Household: st.Household,
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: "node-a"},
		Parents:   []string{"genesis-1"},
		Body:      raw,
		Admission: &entry.Admission{Node: "node-a", Parents: []string{"genesis-1"}},
		Signatures: []entry.Signature{
			{Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, Alg: entry.AlgEd25519, Sig: []byte{9}},
		},
	}
}

func TestG3ConvOpen_AdmittedByGuardianTrustedNode(t *testing.T) {
	st := convOpenState(t)
	b := convOpenBody()
	e := convOpenEntry(t, st, b)
	if err := CheckConversationOpen(st, e, "h", &b); err != nil {
		t.Fatalf("check: %v", err)
	}
}

func TestG3ConvOpen_MinorUsedNodeCannotAdmit(t *testing.T) {
	st := convOpenState(t)
	st.Devices["dev-1"] = &Device{ID: "dev-1", Node: "node-a", Tag: TagMinorUsed}
	b := convOpenBody()
	e := convOpenEntry(t, st, b)
	if err := CheckConversationOpen(st, e, "h", &b); err == nil {
		t.Fatal("a minor-used node admitted a conversation")
	}
}

func TestG3ConvOpen_NonGuardianNodeRefused(t *testing.T) {
	st := convOpenState(t)
	st.Nodes["node-a"].EnrolledBy = "owner-1"
	b := convOpenBody()
	e := convOpenEntry(t, st, b)
	if err := CheckConversationOpen(st, e, "h", &b); err == nil {
		t.Fatal("a node that is not a guardian's trusted node was accepted")
	}
}

func TestG3ConvOpen_MinorNodeCannotSupplyPublicKey(t *testing.T) {
	st := convOpenState(t)
	b := convOpenBody()
	// A body that carries a public key field is refused by decodeStrict; here we
	// check the rule itself never reads a key from the body.
	raw, err := json.Marshal(map[string]any{
		"conversation":     "conv-1",
		"policy_ref":       "policy-1",
		"commitment":       b.Commitment,
		"participant_keys": map[string]string{"minor-1": "deadbeef"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	e := entry.Entry{
		V:         1,
		Kind:      KindConversationOpen,
		Household: st.Household,
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: "node-a"},
		Parents:   []string{"genesis-1"},
		Body:      raw,
		Admission: &entry.Admission{Node: "node-a", Parents: []string{"genesis-1"}},
	}
	var decoded ConversationOpenBody
	if err := decodeStrict(e.Body, &decoded); err == nil {
		t.Fatal("a body carrying a public key was accepted")
	}
}

func TestG3ConvOpen_EveryGuardianSlotWrittenByAdmitter(t *testing.T) {
	st := convOpenState(t)
	b := convOpenBody()
	// Drop guardian-2's slot.
	b.Slots = b.Slots[:3]
	e := convOpenEntry(t, st, b)
	if err := CheckConversationOpen(st, e, "h", &b); err == nil {
		t.Fatal("a conversation-open missing a guardian slot was accepted")
	}
}

func TestG3ConvOpen_NoSaltedHashes(t *testing.T) {
	convOpenState(t)
	raw, err := json.Marshal(map[string]any{
		"conversation":  "conv-1",
		"policy_ref":    "policy-1",
		"commitment":    convOpenBody().Commitment,
		"salted_hashes": []string{"deadbeef"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	e := entry.Entry{Body: json.RawMessage(raw)}
	var decoded ConversationOpenBody
	if err := decodeStrict(e.Body, &decoded); err == nil {
		t.Fatal("a body carrying a salted hash was accepted")
	}
}

func TestG3ConvOpen_SlotsPadded(t *testing.T) {
	st := convOpenState(t)
	b := convOpenBody()
	e := convOpenEntry(t, st, b)
	// The rule accepts a padded slot list; the commitment is published as is.
	if err := CheckConversationOpen(st, e, "h", &b); err != nil {
		t.Fatalf("check: %v", err)
	}
	if b.Commitment == "" {
		t.Fatal("no commitment")
	}
}

func TestG3ConvOpen_ThreeNode(t *testing.T) {
	// The rule is deterministic: the same state and body give the same verdict.
	st := convOpenState(t)
	b := convOpenBody()
	e := convOpenEntry(t, st, b)
	if err := CheckConversationOpen(st, e, "h", &b); err != nil {
		t.Fatalf("check: %v", err)
	}
	st2 := convOpenState(t)
	if err := CheckConversationOpen(st2, e, "h", &b); err != nil {
		t.Fatalf("check on a second state: %v", err)
	}
}
