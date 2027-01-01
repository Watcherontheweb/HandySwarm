package fold

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-09: the joint-consensus quorum change (plan 3.9, S5).
//
// quorum.change {old, new} is a pending change by the owner; a solo owner
// approves it at once (R2). Each member node of the old or the new set
// acknowledges it with quorum.ack {change}. The active set switches at the
// first ack (in fold order) whose causal past, the ack itself included,
// holds acks from a majority of the FULL old set and of the FULL new set
// (S5). The owner may withdraw the change with quorum.change_withdraw
// {change} until it switches. Acks are revocation-class (G3-14): nothing
// here waits for clock confirmation (S3, R1).
//
// node.replace and quorum.total_loss are reserved kinds refused with
// ErrNotYet.

// ErrNotYet refuses a reserved kind whose behaviour lands in a later gate.
var ErrNotYet = errors.New("fold: kind is reserved and not available yet")

// Event kinds of the quorum change.
const (
	EventQuorumChangeProposed  = "quorum.change_proposed"
	EventQuorumAcked           = "quorum.acked"
	EventQuorumSwitched        = "quorum.switched"
	EventQuorumChangeWithdrawn = "quorum.change_withdrawn"
)

// QuorumChangeBody is the body of quorum.change: the active set it replaces
// and the new set, each a list of 64 lower case hex node keys.
type QuorumChangeBody struct {
	Old []string `json:"old"`
	New []string `json:"new"`
}

// QuorumAckBody is the body of quorum.ack: the change entry's hash.
type QuorumAckBody struct {
	Change string `json:"change"`
}

// QuorumWithdrawBody is the body of quorum.change_withdraw.
type QuorumWithdrawBody struct {
	Change string `json:"change"`
}

func init() {
	registerKind(KindQuorumChange, applyQuorumChange)
	registerKind(KindQuorumAck, applyQuorumAck)
	registerKind(KindQuorumChangeWithdraw, applyQuorumChangeWithdraw)
	reserved := func(*State, entry.Entry, string) ([]Event, error) { return nil, ErrNotYet }
	registerKind(KindNodeReplace, reserved)
	registerKind(KindQuorumTotalLoss, reserved)
}

// majority is the number of members that is a majority of the full set.
func majority(set []string) int { return len(set)/2 + 1 }

// EvenSizeWarning reports whether setup should warn about the set's size: an
// even-sized quorum tolerates no more failures than the next smaller odd one.
func EvenSizeWarning(set []string) bool { return len(set) > 0 && len(set)%2 == 0 }

// ActiveSetAt returns the active quorum set as it held at the view (sorted).
func ActiveSetAt(v *View) []string {
	q := append([]string{}, v.Quorum()...)
	sort.Strings(q)
	return q
}

// JointSetsBetween returns every quorum set in force at some fold position in
// [a, b], oldest first: the set active at a, each set switched to after a and
// up to b, and the new set of a change still pending at b (joint consensus:
// both sets must agree while it is pending). b is read against the current
// state, so a pending change is included only when b reaches the present.
func JointSetsBetween(st *State, a, b uint64) [][]string {
	var out [][]string
	add := func(set []string) {
		c := append([]string{}, set...)
		sort.Strings(c)
		if len(out) > 0 && equalSets(out[len(out)-1], c) {
			return
		}
		out = append(out, c)
	}
	if len(st.QuorumHistory) == 0 {
		add(st.Quorum)
	} else {
		start := 0
		for i, hst := range st.QuorumHistory {
			if hst.Pos <= a {
				start = i
			}
		}
		add(st.QuorumHistory[start].Set)
		for _, hst := range st.QuorumHistory[start+1:] {
			if hst.Pos > a && hst.Pos <= b {
				add(hst.Set)
			}
		}
	}
	if qc := st.QuorumChange; qc != nil && !qc.Withdrawn && b >= st.Applied {
		if pos, ok := st.PosOf(qc.ChangeHash); ok && pos <= b {
			add(qc.New)
		}
	}
	return out
}

func equalSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string{}, a...)
	bc := append([]string{}, b...)
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}

func applyQuorumChange(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b QuorumChangeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the owner may change the quorum", ErrNotAuthorized)
	}
	if !st.soloTop(author) {
		// Multi-user mode: a pending change approved by a peer (G3-31b).
		return passMulti(st, MultiPeerApproval, e, hash, "a quorum change needs peer approval")
	}
	events, err := st.proposeQuorumChange(author.ID, b, hash, CurrentView(st))
	if err != nil {
		return nil, err
	}
	return append(events, Event{Kind: EventSoloApplied, Principal: author.ID, Subject: hash}), nil
}

// checkQuorumChange validates a quorum change at the view and returns the
// active set it replaces.
func (st *State) checkQuorumChange(b QuorumChangeBody, v *View) ([]string, error) {
	if len(b.New) == 0 {
		return nil, fmt.Errorf("%w: the new quorum set is empty", ErrInvalidBody)
	}
	seen := map[string]bool{}
	for _, k := range b.New {
		if !isLowerHex(k, 64) {
			return nil, fmt.Errorf("%w: node key must be 64 lower case hex characters", ErrInvalidBody)
		}
		if seen[k] {
			return nil, fmt.Errorf("%w: duplicate member in the new set", ErrInvalidBody)
		}
		seen[k] = true
		n, ok := v.Node(k)
		if !ok || n.Status != "" || n.Tier != TierTrusted {
			return nil, fmt.Errorf("%w: new member is not an active trusted node in the entry's causal past", ErrConflict)
		}
	}
	active := ActiveSetAt(v)
	if !equalSets(b.Old, active) {
		return nil, fmt.Errorf("%w: old set is not the active quorum", ErrConflict)
	}
	if equalSets(b.New, active) {
		return nil, fmt.Errorf("%w: the new set equals the active quorum", ErrInvalidBody)
	}
	if qc := st.QuorumChange; qc != nil && !qc.Withdrawn {
		return nil, fmt.Errorf("%w: a quorum change is already pending", ErrConflict)
	}
	return active, nil
}

// proposeQuorumChange puts a checked quorum change in force for the acks.
func (st *State) proposeQuorumChange(author string, b QuorumChangeBody, hash string, v *View) ([]Event, error) {
	active, err := st.checkQuorumChange(b, v)
	if err != nil {
		return nil, err
	}
	nw := append([]string{}, b.New...)
	sort.Strings(nw)
	st.QuorumChange = &QuorumChangeRecord{Old: active, New: nw, ChangeHash: hash, Acks: map[string]string{}}
	return []Event{{Kind: EventQuorumChangeProposed, Principal: author, Subject: hash}}, nil
}

func applyQuorumAck(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b QuorumAckBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if e.Signer.Kind != entry.SignerNode {
		return nil, fmt.Errorf("%w: quorum.ack is signed by a member node key", ErrNotAuthorized)
	}
	qc := st.QuorumChange
	if qc == nil || qc.ChangeHash != b.Change || qc.Withdrawn {
		return nil, fmt.Errorf("%w: not a pending quorum change", ErrConflict)
	}
	member := e.Signer.ID
	if !contains(qc.Old, member) && !contains(qc.New, member) {
		return nil, fmt.Errorf("%w: signer is not a member of the old or the new set", ErrNotAuthorized)
	}
	deps := depsOf(e)
	if !st.isAncestor(b.Change, deps) {
		return nil, fmt.Errorf("%w: the change is not in the ack's causal past", ErrConflict)
	}
	// A member revoked in the ack's causal past cannot ack; a revocation
	// concurrent with the ack is the general rule of G3-22.
	if status, ok := CurrentView(st).NodeStatus(member); !ok || status != "" {
		return nil, fmt.Errorf("%w: signer is not an active node in the ack's causal past", ErrNotAuthorized)
	}
	if _, again := qc.Acks[member]; !again {
		qc.Acks[member] = hash
	}
	events := []Event{{Kind: EventQuorumAcked, Device: member, Subject: b.Change}}

	// Count the members whose ack is this entry or in its causal past. A
	// member's later re-ack adds no vote but re-evaluates the switch, so
	// concurrent acks can be joined by any member.
	inPast := func(set []string) int {
		n := 0
		for _, m := range set {
			if m == member {
				n++
				continue
			}
			if a, ok := qc.Acks[m]; ok && st.isAncestor(a, deps) {
				n++
			}
		}
		return n
	}
	if inPast(qc.Old) >= majority(qc.Old) && inPast(qc.New) >= majority(qc.New) {
		if len(st.QuorumHistory) == 0 {
			st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: 0, Set: append([]string{}, qc.Old...)})
		}
		st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: st.Applied + 1, Set: append([]string{}, qc.New...)})
		st.Quorum = append([]string{}, qc.New...)
		st.QuorumChange = nil
		events = append(events, Event{Kind: EventQuorumSwitched, Subject: b.Change})
	}
	return events, nil
}

func applyQuorumChangeWithdraw(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b QuorumWithdrawBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the owner may withdraw a quorum change", ErrNotAuthorized)
	}
	qc := st.QuorumChange
	if qc == nil || qc.ChangeHash != b.Change || qc.Withdrawn {
		return nil, fmt.Errorf("%w: not a pending quorum change (switched, withdrawn or unknown)", ErrConflict)
	}
	if !st.isAncestor(b.Change, depsOf(e)) {
		return nil, fmt.Errorf("%w: the change is not in the withdraw's causal past", ErrConflict)
	}
	qc.Withdrawn = true
	return []Event{{Kind: EventQuorumChangeWithdrawn, Principal: author.ID, Subject: b.Change}}, nil
}

func contains(set []string, k string) bool {
	for _, s := range set {
		if s == k {
			return true
		}
	}
	return false
}
