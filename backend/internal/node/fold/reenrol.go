package fold

import (
	"encoding/hex"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// KindNodeReenrol replaces a node key after the node was restored from an
// older backup (plan 4.3, G2-29). The node never continues its old checkpoint
// chain: the old key is retired and the new key starts a chain at 1.
const KindNodeReenrol = "node.reenrol"

// EventNodeReenrolled reports a re-enrolment. Subject is the new node key.
const EventNodeReenrolled = "node.reenrolled"

// ErrNeedsSheet refuses a node.reenrol that is not signed by the current
// recovery sheet: in solo mode the sheet is the only signer that can vouch
// for a node whose own history cannot be trusted.
var ErrNeedsSheet = errors.New("fold: node re-enrolment needs the recovery sheet's signature")

// NodeReenrolBody is the body of node.reenrol: the retired and the new node
// keys (64 lower case hex) and the tier, which must stay the old node's tier.
type NodeReenrolBody struct {
	OldNode string `json:"old_node"`
	NewNode string `json:"new_node"`
	Tier    string `json:"tier"`
}

func init() {
	registerKind(KindNodeReenrol, applyNodeReenrol)
}

// sheetSigned reports whether the entry is signed, as its signer, by the
// household's current sheet. The signature bytes are checked by the Verifier.
func (st *State) sheetSigned(e entry.Entry) bool {
	if len(st.Sheet.SignPub) == 0 {
		return false
	}
	sheet := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(st.Sheet.SignPub)}
	if e.Signer != sheet {
		return false
	}
	for _, s := range e.Signatures {
		if s.Signer == sheet && len(s.Sig) > 0 {
			return true
		}
	}
	return false
}

func applyNodeReenrol(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b NodeReenrolBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !st.sheetSigned(e) {
		return nil, ErrNeedsSheet
	}
	if !isLowerHex(b.OldNode, 64) || !isLowerHex(b.NewNode, 64) || b.OldNode == b.NewNode {
		return nil, fmt.Errorf("%w: node keys must be two different 64 lower case hex keys", ErrInvalidBody)
	}
	if e.Admission == nil || e.Admission.Node != b.NewNode {
		return nil, fmt.Errorf("%w: node.reenrol is self-admitted by the new node", ErrInvalidBody)
	}
	old := st.Nodes[b.OldNode]
	if old == nil || (old.EnrolledIn != st.Genesis && !st.isAncestor(old.EnrolledIn, depsOf(e))) {
		return nil, fmt.Errorf("%w: old node is not enrolled in the entry's causal past", ErrConflict)
	}
	// A quarantined node may be re-enrolled (signed by the current sheet, as
	// above): its key retires and the new key starts clean. A retired node
	// cannot be re-enrolled again.
	if old.Status != "" && old.Status != NodeQuarantined {
		return nil, fmt.Errorf("%w: old node is %s", ErrConflict, old.Status)
	}
	if b.Tier != old.Tier {
		return nil, fmt.Errorf("%w: re-enrolment keeps the node's tier", ErrInvalidBody)
	}
	if _, exists := st.Nodes[b.NewNode]; exists {
		return nil, fmt.Errorf("%w: new node key already enrolled", ErrConflict)
	}
	old.Status = NodeRetired
	old.RetiredIn = hash
	old.ReplacedBy = b.NewNode
	st.Nodes[b.NewNode] = &Node{Key: b.NewNode, Tier: b.Tier, EnrolledIn: hash}
	reenrolQuorum(st, b.OldNode, b.NewNode)
	return []Event{{Kind: EventNodeReenrolled, Subject: b.NewNode}}, nil
}

// reenrolQuorum moves a re-enrolled node's quorum membership to its new key
// the way node.replace records a set change (G3-FX8): the active set, a
// quorum history entry at this position (so QuorumEpochs and
// JointSetsBetween see the new set), and a pending change's old and new sets
// and the ack the node already gave.
func reenrolQuorum(st *State, oldKey, newKey string) {
	rekey := func(set []string) bool {
		found := false
		for i, q := range set {
			if q == oldKey {
				set[i], found = newKey, true
			}
		}
		return found
	}
	// Fresh slices: views and history recorded earlier may share the old ones.
	before := st.Quorum
	st.Quorum = append([]string{}, st.Quorum...)
	if rekey(st.Quorum) {
		if len(st.QuorumHistory) == 0 {
			st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: 0, Set: append([]string{}, before...)})
		}
		st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: st.Applied + 1, Set: append([]string{}, st.Quorum...)})
	}
	if qc := st.QuorumChange; qc != nil {
		qc.Old, qc.New = append([]string{}, qc.Old...), append([]string{}, qc.New...)
		rekey(qc.Old)
		rekey(qc.New)
		if a, ok := qc.Acks[oldKey]; ok {
			delete(qc.Acks, oldKey)
			if _, has := qc.Acks[newKey]; !has {
				qc.Acks[newKey] = a
			}
		}
	}
}
