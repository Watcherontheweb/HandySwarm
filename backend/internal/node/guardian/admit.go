// Package guardian holds the trusted-node side of the guardian path (G3-50).
//
// A conversation that includes a minor starts with a conversation-open entry in
// the authority log. Only a trusted node of one of the listed minors'
// guardians may admit it: the admitting node resolves every public key itself,
// generates the conversation's initial epoch key and list key, writes every
// slot (a wrap for every participant and a wrap for every guardian, to that
// guardian's node-held inspection public key), pads the slot list, publishes a
// key commitment and countersigns. The minor's node supplies only participant
// ids, so the minor's side can neither omit a guardian's wrap nor spoil one.
//
// This package reads no clock, starts no goroutine and touches no storage.
package guardian

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"skeinworks/shim/internal/node/contentcrypto"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// KeySize is the size of the epoch key and the list key this node generates.
const KeySize = 32

// Slot kinds: a wrap written for a participant, and a wrap written for a
// guardian of a listed minor.
const (
	SlotParticipant = fold.SlotKindParticipant
	SlotGuardian    = fold.SlotKindGuardian
)

// Refusals of the admission rule. Compare with errors.Is.
var (
	ErrNoState          = errors.New("guardian: the node holds no authority state")
	ErrBadRequest       = errors.New("guardian: invalid admission request")
	ErrUnknownNode      = errors.New("guardian: the admitting node is not enrolled")
	ErrNotTrusted       = errors.New("guardian: the admitting node is not a trusted node")
	ErrNodeRetired      = errors.New("guardian: the admitting node is retired or quarantined")
	ErrMinorUsedNode    = errors.New("guardian: a minor-used node cannot admit a conversation")
	ErrNotGuardianNode  = errors.New("guardian: the admitting node is not a trusted node of a listed minor's guardian")
	ErrNoMinor          = errors.New("guardian: a conversation with no minor needs no guardian admission")
	ErrNoGuardians      = errors.New("guardian: a listed minor has no guardian")
	ErrUnknownPrincipal = errors.New("guardian: a participant is not a principal of this household")
	ErrNoKey            = errors.New("guardian: no public key for a recipient")
	ErrNoNodeKey        = errors.New("guardian: the node holds no signing key")
)

// Slot is one written wrap: the recipient it is encrypted to, its kind and the
// padded wrap bytes. The wrap is opaque to every caller but the recipient.
type Slot struct {
	Recipient string `json:"recipient"`
	Kind      string `json:"kind"`
	Wrap      []byte `json:"wrap"`
}

// Request is what a minor's node hands the admitting node: participant ids and
// the allowed-contact policy reference. It carries no public key, so the
// minor's side cannot supply or spoil a wrap.
type Request struct {
	Conversation string   `json:"conversation"`
	Participants []string `json:"participants"`
	PolicyRef    string   `json:"policy_ref"`
}

// Result is what the admitting node produced: the signed entry, every slot it
// wrote (padded) and the published key commitment.
type Result struct {
	Entry      entry.Entry
	Slots      []Slot
	Commitment string
}

// KeyRing resolves the public keys the admitting node wraps to. Production
// wiring resolves participant keys from the authority log's current content key
// generations and inspection keys from guardian.inspection_key entries; tests
// inject a deterministic ring.
type KeyRing interface {
	ParticipantKey(principal string) ([]byte, bool)
	InspectionKey(guardian string) ([]byte, bool)
}

// MapRing is a fixed KeyRing over two maps.
type MapRing struct {
	Participants map[string][]byte
	Inspection   map[string][]byte
}

// ParticipantKey resolves a participant's content public key.
func (r *MapRing) ParticipantKey(principal string) ([]byte, bool) {
	k, ok := r.Participants[principal]
	return k, ok && len(k) > 0
}

// InspectionKey resolves a guardian's node-held inspection public key.
func (r *MapRing) InspectionKey(guardian string) ([]byte, bool) {
	k, ok := r.Inspection[guardian]
	return k, ok && len(k) > 0
}

// TrustedNode is one guardian's trusted node. It holds the node signing key,
// the household state it admits against, the key ring and a random source.
type TrustedNode struct {
	NodeID  string
	NodeKey ed25519.PrivateKey
	State   func() *fold.State
	Keys    KeyRing
	Rnd     io.Reader
}

// Admit resolves every public key from the authority state, generates the
// conversation's initial epoch key and list key, writes every slot, computes
// the key commitment, builds the conversation-open entry and countersigns it.
// On any refusal the state is untouched and no entry is returned.
func (n *TrustedNode) Admit(req Request) (Result, error) {
	var res Result
	if n == nil || n.State == nil {
		return res, ErrNoState
	}
	st := n.State()
	if st == nil {
		return res, ErrNoState
	}
	if len(n.NodeKey) != ed25519.PrivateKeySize {
		return res, ErrNoNodeKey
	}
	if n.Keys == nil {
		return res, ErrNoKey
	}
	if req.Conversation == "" || req.PolicyRef == "" || len(req.Participants) == 0 {
		return res, fmt.Errorf("%w: conversation, policy reference and participants are required", ErrBadRequest)
	}
	seen := map[string]bool{}
	for _, p := range req.Participants {
		if p == "" || seen[p] {
			return res, fmt.Errorf("%w: participants must be distinct and non-empty", ErrBadRequest)
		}
		seen[p] = true
	}
	// Every participant must be a principal of this household, and at least one
	// must be a minor: a conversation with no minor needs no guardian admission.
	minors := 0
	for _, p := range req.Participants {
		pr := st.Principals[p]
		if pr == nil {
			return res, fmt.Errorf("%w: %s", ErrUnknownPrincipal, p)
		}
		if pr.Rank == fold.RankMinor {
			minors++
		}
	}
	if minors == 0 {
		return res, ErrNoMinor
	}
	// The admitting node must be a trusted, active node enrolled by a guardian
	// of one of the listed minors.
	guardians, err := n.guardiansOf(st, req.Participants)
	if err != nil {
		return res, err
	}
	if err := n.checkNode(st, guardians); err != nil {
		return res, err
	}
	// Generate the initial epoch key and list key.
	epochKey, err := n.randomKey()
	if err != nil {
		return res, err
	}
	listKey, err := n.randomKey()
	if err != nil {
		return res, err
	}
	// Resolve every public key and write every slot: one for each participant,
	// one for each guardian of a listed minor.
	slots := make([]Slot, 0, len(req.Participants)+len(guardians))
	for _, p := range req.Participants {
		pub, ok := n.Keys.ParticipantKey(p)
		if !ok {
			return res, fmt.Errorf("%w: participant %s", ErrNoKey, p)
		}
		wrap, err := contentcrypto.Wrap(pub, listKey, wrapInfo(req.Conversation, p))
		if err != nil {
			return res, err
		}
		slots = append(slots, Slot{Recipient: p, Kind: SlotParticipant, Wrap: wrap})
	}
	for _, g := range guardians {
		pub, ok := n.Keys.InspectionKey(g)
		if !ok {
			return res, fmt.Errorf("%w: guardian %s", ErrNoKey, g)
		}
		wrap, err := contentcrypto.Wrap(pub, listKey, wrapInfo(req.Conversation, g))
		if err != nil {
			return res, err
		}
		slots = append(slots, Slot{Recipient: g, Kind: SlotGuardian, Wrap: wrap})
	}
	padded, err := contentcrypto.PadSlots(len(slots))
	if err != nil {
		return res, err
	}
	if padded > len(slots) {
		// Pad the slot list so an observer cannot count the real recipients.
		dummy, err := contentcrypto.DummyWrap()
		if err != nil {
			return res, err
		}
		for i := len(slots); i < padded; i++ {
			slots = append(slots, Slot{Kind: SlotParticipant, Wrap: dummy})
		}
	}
	commitment := contentcrypto.Commitment(epochKey)
	body := fold.ConversationOpenBody{
		Conversation: req.Conversation,
		PolicyRef:    req.PolicyRef,
		Commitment:   hex.EncodeToString(commitment[:]),
		Slots:        bodySlots(slots),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return res, err
	}
	e := entry.Entry{
		V:         1,
		Kind:      fold.KindConversationOpen,
		Household: st.Household,
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: n.NodeID},
		Parents:   []string{},
		Body:      raw,
		Admission: &entry.Admission{Node: n.NodeID, Parents: []string{}},
	}
	// Countersign: the node signs the entry it just wrote.
	if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: n.NodeID}, n.NodeKey); err != nil {
		return res, err
	}
	return Result{Entry: e, Slots: slots, Commitment: hex.EncodeToString(commitment[:])}, nil
}

// bodySlots maps the written slots to their wire form.
func bodySlots(slots []Slot) []fold.SlotBody {
	out := make([]fold.SlotBody, 0, len(slots))
	for _, s := range slots {
		out = append(out, fold.SlotBody{Recipient: s.Recipient, Kind: s.Kind, Wrap: s.Wrap})
	}
	return out
}

// guardiansOf returns the sorted, deduplicated guardians of every listed minor.
func (n *TrustedNode) guardiansOf(st *fold.State, participants []string) ([]string, error) {
	set := map[string]bool{}
	for _, p := range participants {
		pr := st.Principals[p]
		if pr == nil || pr.Rank != fold.RankMinor {
			continue
		}
		gs := st.GuardianLinks[p]
		if len(gs) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNoGuardians, p)
		}
		for _, g := range gs {
			if st.Principals[g] == nil {
				return nil, fmt.Errorf("%w: guardian %s", ErrUnknownPrincipal, g)
			}
			set[g] = true
		}
	}
	out := make([]string, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	sort.Strings(out)
	return out, nil
}

// checkNode refuses an admitting node that is not a trusted, active node of a
// listed minor's guardian, or that is a minor-used node.
func (n *TrustedNode) checkNode(st *fold.State, guardians []string) error {
	node := st.Nodes[n.NodeID]
	if node == nil {
		return ErrUnknownNode
	}
	if node.Status != "" {
		return ErrNodeRetired
	}
	if node.Tier != fold.TierTrusted {
		return ErrNotTrusted
	}
	if n.minorUsed(st) {
		return ErrMinorUsedNode
	}
	linked := false
	for _, g := range guardians {
		if node.EnrolledBy == g {
			linked = true
			break
		}
	}
	if !linked {
		return ErrNotGuardianNode
	}
	return nil
}

// minorUsed reports whether the admitting node carries a minor-used device.
func (n *TrustedNode) minorUsed(st *fold.State) bool {
	for _, d := range st.Devices {
		if d != nil && d.Node == n.NodeID && d.Tag == fold.TagMinorUsed {
			return true
		}
	}
	return false
}

func (n *TrustedNode) randomKey() ([KeySize]byte, error) {
	var k [KeySize]byte
	if n.Rnd == nil {
		return k, errors.New("guardian: no random source")
	}
	if _, err := io.ReadFull(n.Rnd, k[:]); err != nil {
		return k, err
	}
	return k, nil
}

// wrapInfo binds a wrap to its conversation and recipient.
func wrapInfo(conversation, recipient string) []byte {
	return []byte("skein-conv-open-v1:" + conversation + ":" + recipient)
}
