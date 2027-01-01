package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-24: node.replace (plan 4.6 node replacement). The sheet enrols a new
// machine as a trusted node and adds it to the quorum in the same entry; the
// same entry may remove quorum members. Each removal is evaluated at the
// first covering checkpoint of an independent quorum member: a member that is
// live there (G3-10's rule) stays and its removal is void (an annotation);
// the rest stand. Every node computes this from the same checkpoint data; no
// node reports a decision in the log, and nothing reads a clock.

// AnnotationRemovalVoid marks a node.replace removal of a member that was live
// at the covering checkpoint. Subject is the member, Entry the replacement.
const AnnotationRemovalVoid = "removal_void"

// Events raised by node.replace. None carries key material.
const (
	EventNodeReplaced        = "node.replaced"
	EventQuorumMemberRemoved = "quorum.member_removed"
	EventRemovalVoid         = "quorum.removal_void"
)

// ErrNoIndependentCover refuses (and, in a Folder, holds) a node.replace with
// removals while no independent quorum member has a checkpoint covering it.
var ErrNoIndependentCover = fmt.Errorf("%w: no independent quorum member covers the replacement yet", ErrNotCovered)

// NodeReplaceBody is the body of node.replace. NewNodePub is the new node key
// (64 lower case hex characters), Remove the quorum members it removes.
// TotalLoss is G3-25's path. SelfAdmission is the authlog marker.
type NodeReplaceBody struct {
	NewNode       string   `json:"new_node"`
	NewNodePub    string   `json:"new_node_pub"`
	Tier          string   `json:"tier"`
	Remove        []string `json:"remove,omitempty"`
	TotalLoss     bool     `json:"total_loss,omitempty"`
	SelfAdmission bool     `json:"self_admission,omitempty"`
}

// ReplaceSource is the checkpoint data the removal rule reads: every stored
// checkpoint of a node (G3-10) and the first checkpoint of a node that covers
// an entry. authlog implements it; the fold never imports authlog.
type ReplaceSource interface {
	LivenessSource
	FirstCovering(node, entryHash string) (LivenessCheckpoint, bool)
}

// The per-state binding of a Folder's ReplaceSource (the covers pattern):
// kind functions reach it through the state they fold into (a State field,
// G3-FX12). The G3-22 refold carries it (revocation.go).

func bindReplace(st *State, src ReplaceSource) {
	if st == nil {
		return
	}
	st.side.replace = src
}

func replaceSourceOf(st *State) ReplaceSource {
	if st == nil {
		return nil
	}
	return st.side.replace
}

func init() {
	// quorum.go reserved the kind until this slice; replace.go's init runs
	// after quorum.go's (file order).
	kinds[KindNodeReplace] = applyNodeReplace
}

func validReplaceBody(st *State, b NodeReplaceBody) error {
	if b.NewNode == "" || !isLowerHex(b.NewNodePub, 64) {
		return fmt.Errorf("%w: new node", ErrInvalidBody)
	}
	if b.Tier != TierTrusted {
		return fmt.Errorf("%w: a replacement node is trusted", ErrInvalidBody)
	}
	seen := map[string]bool{}
	for _, r := range b.Remove {
		if seen[r] || r == b.NewNodePub || st.Nodes[r] == nil {
			return fmt.Errorf("%w: removal list", ErrInvalidBody)
		}
		seen[r] = true
	}
	return nil
}

// replaceCover returns the covering checkpoint the removals are evaluated at:
// among the quorum members at the entry's parents that are independent of
// it, the one with the smallest key whose chain covers the entry, at its first
// covering checkpoint.
func replaceCover(st *State, src ReplaceSource, v *View, e entry.Entry, hash string) (LivenessCheckpoint, bool) {
	if src == nil || v == nil {
		return LivenessCheckpoint{}, false
	}
	for _, m := range ActiveSetAt(v) {
		if !independentCoverer(st, v, m, hash) {
			continue
		}
		if c, ok := src.FirstCovering(m, hash); ok {
			return c, true
		}
	}
	return LivenessCheckpoint{}, false
}

// independentCoverer reports whether quorum member m may cover the entry
// hash: neither this entry nor any self-admitted sheet entry is in the causal
// ancestry of m's enrolment or of the entry that added it to the quorum.
func independentCoverer(st *State, v *View, m, hash string) bool {
	n, ok := v.Node(m)
	if !ok || n.Status != "" || n.Tier != TierTrusted {
		return false
	}
	var starts []string
	if n.EnrolledIn != "" {
		starts = append(starts, n.EnrolledIn)
	}
	if a := quorumAddedIn(v, m); a != "" {
		starts = append(starts, a)
	}
	tr := track(st)
	for x := range pastOf(st, starts) {
		if x == hash {
			return false
		}
		if rec := st.UnverifiedSheet[x]; rec != nil && rec.SelfAdmitted {
			return false
		}
		if e, ok := tr.byHash[x]; ok && selfAdmitted(e) {
			return false
		}
	}
	return true
}

// quorumAddedIn returns the entry in the view's past that last added m to the
// quorum set (genesis for a genesis member), or empty.
func quorumAddedIn(v *View, m string) string {
	hist := append([]factVal(nil), v.st.side.facts[factKey{"quorum", ""}]...)
	sort.Slice(hist, func(i, j int) bool { return hist[i].Pos < hist[j].Pos })
	in := func(val any) bool {
		set, _ := val.([]string)
		for _, k := range set {
			if k == m {
				return true
			}
		}
		return false
	}
	added, was := "", false
	for _, f := range hist {
		if !v.InPast(f.Entry) {
			continue
		}
		now := in(f.Val)
		if now && !was {
			added = f.Entry
		}
		was = now
	}
	return added
}

// removalLive is G3-10's liveness rule evaluated as the replacing entry is
// applied (it is not placed yet): the covering node is live; another member
// is live if a checkpoint of its chain, up to the one the covering checkpoint
// cites, carries the challenge nonce for this entry or covers a head outside
// the entry's causal past. For this kind only, the challenge may also come
// from (be countersigned by) the new node key this entry enrols: an answer to
// ChallengeNonce(new node, entry) counts too. Live (G3-10) does not accept it. Every ancestor of the entry is placed before it,
// so a head this node has not placed is outside that past.
func removalLive(st *State, src ReplaceSource, m, newNode string, e entry.Entry, hash string, cov LivenessCheckpoint) bool {
	if m == cov.Node {
		return true
	}
	cited := cov.Cites[m]
	if cited == "" {
		return false
	}
	stored := src.Checkpoints(m)
	var bound uint64
	found := false
	for _, c := range stored {
		if c.Node == m && c.Hash == cited {
			bound, found = c.Seq, true
			break
		}
	}
	if !found {
		return false
	}
	past := pastOf(st, depsOf(e))
	nonce, newNonce := ChallengeNonce(cov.Node, hash), ChallengeNonce(newNode, hash)
	for _, c := range stored {
		if c.Node != m || c.Seq > bound {
			continue
		}
		if c.Nonce == nonce || c.Nonce == newNonce {
			return true
		}
		for _, h := range c.Heads {
			if h == hash || !past[h] {
				return true
			}
		}
	}
	return false
}

// replaceHeld reports whether a Folder must hold e: a node.replace with
// removals and no independent covering checkpoint yet. An entry whose parents
// are not placed is left to the parent wait.
func replaceHeld(st *State, src ReplaceSource, e entry.Entry) bool {
	if e.Kind != KindNodeReplace {
		return false
	}
	var b NodeReplaceBody
	if decodeStrict(e.Body, &b) != nil || len(b.Remove) == 0 || b.TotalLoss {
		return false
	}
	for _, d := range depsOf(e) {
		if _, placed := st.idx[d]; !placed {
			return false
		}
	}
	v := AtParents(st, e)
	if v == nil {
		return false
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return false
	}
	_, ok := replaceCover(st, src, v, e, hash)
	return !ok
}

func applyNodeReplace(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b NodeReplaceBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	g := st.sheetSignerGeneration(e.Signer)
	if g == nil || !st.signedBySigner(e) {
		return nil, fmt.Errorf("%w: node.replace is signed by the sheet", ErrNotAuthorized)
	}
	if g.Status != SheetActive || g.Generation != st.Sheet.Generation {
		return nil, ErrGenerationRevoked
	}
	if err := validReplaceBody(st, b); err != nil {
		return nil, err
	}
	if b.TotalLoss {
		return nil, fmt.Errorf("%w: total loss (G3-25)", ErrNotYet)
	}
	if _, exists := st.Nodes[b.NewNodePub]; exists {
		return nil, fmt.Errorf("%w: node already enrolled", ErrConflict)
	}
	if st.QuorumChange != nil {
		return nil, fmt.Errorf("%w: a quorum change is pending", ErrConflict)
	}
	var cov LivenessCheckpoint
	src := replaceSourceOf(st)
	if len(b.Remove) > 0 {
		v := CurrentView(st)
		if v == nil {
			v = AtParents(st, e)
		}
		c, ok := replaceCover(st, src, v, e, hash)
		if !ok {
			return nil, ErrNoIndependentCover
		}
		cov = c
	}
	selfAdm := st.sheetSelfAdmitted(e)

	// Removals first, evaluated against the state before this entry.
	members := map[string]bool{}
	for _, q := range st.Quorum {
		members[q] = true
	}
	var events []Event
	remove := append([]string{}, b.Remove...)
	sort.Strings(remove)
	for _, m := range remove {
		if !members[m] {
			continue // not a member any more: nothing to remove
		}
		if removalLive(st, src, m, b.NewNodePub, e, hash, cov) {
			st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationRemovalVoid, Subject: m, Entry: hash, Reason: "member live at the covering checkpoint"})
			events = append(events, Event{Kind: EventRemovalVoid, Subject: m})
			continue
		}
		delete(members, m)
		events = append(events, Event{Kind: EventQuorumMemberRemoved, Subject: m})
	}
	st.Nodes[b.NewNodePub] = &Node{Key: b.NewNodePub, Tier: TierTrusted, EnrolledBy: st.Owner, EnrolledIn: hash}
	members[b.NewNodePub] = true
	set := make([]string, 0, len(members))
	for k := range members {
		set = append(set, k)
	}
	sort.Strings(set)
	if len(st.QuorumHistory) == 0 {
		st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: 0, Set: append([]string{}, st.Quorum...)})
	}
	st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: st.Applied + 1, Set: append([]string{}, set...)})
	st.Quorum = set
	if selfAdm {
		st.recordUnverified(e, hash)
	}
	return append([]Event{{Kind: EventNodeReplaced, Principal: st.Owner, Subject: b.NewNodePub}}, events...), nil
}
