package fold

import (
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// The conversation-open entry (G3-50, plan 4.8): a conversation that includes a
// minor starts with a conversation-open entry in the authority log. It is
// admitted by a trusted node of one of the listed minors' guardians, which
// holds a node-held inspection key per guardian. The admitting node resolves
// every public key from the authority log's current generations, generates the
// conversation's initial epoch key and list key, writes every slot (a wrap for
// every participant and a wrap for every guardian, to that guardian's
// inspection public key), pads the slots, publishes a key commitment and
// countersigns. The minor's node supplies only participant ids, so it can
// neither omit a guardian's wrap nor spoil one.
//
// This file registers the kind and checks the admission rule. The kind constant
// KindConversationOpen is declared with the other G3 kinds in kinds_g3.go. It
// carries no salted hashes and no requester-supplied public keys.

// EventConversationOpen is raised when a conversation open is folded.
const EventConversationOpen = "conversation.open"

// Slot kinds: a wrap written for a participant, and a wrap written for a
// guardian of a listed minor.
const (
	SlotKindParticipant = "participant"
	SlotKindGuardian    = "guardian"
)

// Refusals of the conversation-open rule. The first three are ErrNotAuthorized
// as well.
var (
	ErrConvOpenNotGuardianNode = fmt.Errorf("%w: a conversation-open is admitted by a trusted node of a listed minor's guardian", ErrNotAuthorized)
	ErrConvOpenMinorUsedNode   = fmt.Errorf("%w: a minor-used node cannot admit a conversation", ErrNotAuthorized)
	ErrConvOpenNoCountersign   = fmt.Errorf("%w: a conversation-open needs the admitting node's countersignature", ErrNotAuthorized)
	ErrConvOpenNoMinor         = fmt.Errorf("%w: a conversation with no minor needs no guardian admission", ErrInvalidBody)
	ErrConvOpenBadSlot         = fmt.Errorf("%w: every participant and every guardian needs a slot", ErrInvalidBody)
	ErrConvOpenPolicyUnknown   = fmt.Errorf("%w: the policy reference does not exist", ErrConflict)
	ErrConvOpenAlreadyOpen     = fmt.Errorf("%w: the conversation is already open", ErrConflict)
)

// SlotBody is one written wrap in a conversation-open body: the recipient it is
// encrypted to, its kind and the padded wrap bytes. It carries no public key.
type SlotBody struct {
	Recipient string `json:"recipient"`
	Kind      string `json:"kind"`
	Wrap      []byte `json:"wrap"`
}

// ConversationOpenBody is the body of conversation.open. It carries the
// participant list encrypted to the content keys of the minor's guardians and
// of the participants, plus the policy reference and the key commitment. It
// carries no public key and no salted hash: decodeStrict refuses any unknown
// field, so a body that tries to smuggle one in is refused.
type ConversationOpenBody struct {
	Conversation string     `json:"conversation"`
	PolicyRef    string     `json:"policy_ref"`
	Commitment   string     `json:"commitment"`
	Slots        []SlotBody `json:"slots"`
}

func init() {
	registerKind(KindConversationOpen, applyConversationOpen)
}

func applyConversationOpen(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ConversationOpenBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := CheckConversationOpen(st, e, hash, &b); err != nil {
		return nil, err
	}
	if _, exists := st.ConversationOpens[b.Conversation]; exists {
		return nil, ErrConvOpenAlreadyOpen
	}
	st.ConversationOpens[b.Conversation] = &ConversationOpenRecord{Open: hash, Commitment: b.Commitment}
	return []Event{{Kind: EventConversationOpen, Subject: b.Conversation}}, nil
}

// CheckConversationOpen validates a conversation-open body against st without
// folding it. The fold rule calls it; tests call it directly against a
// hand-built state.
func CheckConversationOpen(st *State, e entry.Entry, hash string, b *ConversationOpenBody) error {
	if b.Conversation == "" {
		return fmt.Errorf("%w: conversation is required", ErrInvalidBody)
	}
	if b.PolicyRef == "" {
		return fmt.Errorf("%w: policy reference is required", ErrInvalidBody)
	}
	if st.PolicyParams[b.PolicyRef] == nil {
		return ErrConvOpenPolicyUnknown
	}
	if !isLowerHex(b.Commitment, 64) {
		return fmt.Errorf("%w: commitment must be 64 lower case hex", ErrInvalidBody)
	}
	// The participant list is the set of slot recipients of kind participant.
	participants := map[string]bool{}
	for _, s := range b.Slots {
		if s.Kind == SlotKindParticipant && s.Recipient != "" {
			participants[s.Recipient] = true
		}
	}
	if len(participants) == 0 {
		return fmt.Errorf("%w: no participants", ErrInvalidBody)
	}
	minors := 0
	for p := range participants {
		pr := st.Principals[p]
		if pr == nil {
			return fmt.Errorf("%w: unknown participant %s", ErrNotAuthorized, p)
		}
		if pr.Rank == RankMinor {
			minors++
		}
	}
	if minors == 0 {
		return ErrConvOpenNoMinor
	}
	// Guardians of the listed minors.
	guardians := map[string]bool{}
	for p := range participants {
		if st.Principals[p] == nil || st.Principals[p].Rank != RankMinor {
			continue
		}
		gs := st.GuardianLinks[p]
		if len(gs) == 0 {
			return fmt.Errorf("%w: minor %s has no guardian", ErrNotAuthorized, p)
		}
		for _, g := range gs {
			if st.Principals[g] == nil {
				return fmt.Errorf("%w: unknown guardian %s", ErrNotAuthorized, g)
			}
			guardians[g] = true
		}
	}
	// Every slot must be written: one for each participant, one for each
	// guardian, no extras, no duplicates, no empty wrap.
	slotSeen := map[string]bool{}
	participantSlots := 0
	guardianSlots := 0
	for _, s := range b.Slots {
		if s.Recipient == "" || len(s.Wrap) == 0 {
			return ErrConvOpenBadSlot
		}
		key := s.Kind + ":" + s.Recipient
		if slotSeen[key] {
			return fmt.Errorf("%w: duplicate slot %s", ErrConvOpenBadSlot, key)
		}
		slotSeen[key] = true
		switch s.Kind {
		case SlotKindParticipant:
			participantSlots++
			if !participants[s.Recipient] {
				return fmt.Errorf("%w: slot for unknown participant %s", ErrConvOpenBadSlot, s.Recipient)
			}
		case SlotKindGuardian:
			guardianSlots++
			if !guardians[s.Recipient] {
				return fmt.Errorf("%w: slot for a non-guardian %s", ErrConvOpenBadSlot, s.Recipient)
			}
		default:
			return fmt.Errorf("%w: unknown slot kind %q", ErrConvOpenBadSlot, s.Kind)
		}
	}
	if participantSlots != len(participants) {
		return ErrConvOpenBadSlot
	}
	if guardianSlots != len(guardians) {
		return ErrConvOpenBadSlot
	}
	// The admitting node: a trusted, active node of a listed minor's guardian,
	// and not a minor-used node.
	if e.Admission == nil {
		return ErrConvOpenNotGuardianNode
	}
	node := st.Nodes[e.Admission.Node]
	if node == nil {
		return ErrConvOpenNotGuardianNode
	}
	if node.Status != "" {
		return fmt.Errorf("%w: the admitting node is retired or quarantined", ErrConvOpenNotGuardianNode)
	}
	if node.Tier != TierTrusted {
		return ErrConvOpenNotGuardianNode
	}
	if minorUsedNode(st, e.Admission.Node) {
		return ErrConvOpenMinorUsedNode
	}
	linked := false
	for g := range guardians {
		if node.EnrolledBy == g {
			linked = true
			break
		}
	}
	if !linked {
		return ErrConvOpenNotGuardianNode
	}
	// The countersignature: the entry must carry a signature by the admitting
	// node. The bytes are checked by the Verifier.
	countersigned := false
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerNode && s.Signer.ID == e.Admission.Node && len(s.Sig) > 0 {
			countersigned = true
			break
		}
	}
	if !countersigned {
		return ErrConvOpenNoCountersign
	}
	return nil
}

// minorUsedNode reports whether node carries a minor-used device.
func minorUsedNode(st *State, node string) bool {
	for _, d := range st.Devices {
		if d != nil && d.Node == node && d.Tag == TagMinorUsed {
			return true
		}
	}
	return false
}
