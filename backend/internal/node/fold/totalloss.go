package fold

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// G3-25: total quorum loss (plan 4.6). When no old quorum member is
// reachable, the owner gives the typed total-loss confirmation and the sheet
// signs node.replace with total_loss=true: the entry stands, the new node
// alone forms the new quorum set and every old member, unseen in the restored
// copy, is removed. If an old member later syncs and its own checkpoints show
// it was live at that point (a checkpoint covering a head concurrent with the
// reset, made before it saw the reset), the reset is void as a whole: a node
// appends annotation.total_loss_void citing that evidence, the reset quorum
// epoch is struck from the history, the old set stands again, the new node's
// quorum addition becomes a pending quorum.change needing joint consensus,
// an owner card is raised, and anchoring decided by the reset set is
// recomputed against the old set through the G3-20 annotation path
// (TotalLossReanchors). The sheet-signed recovery credential, the new node's
// enrolment and every other effect stay. Nothing here reads a clock.
//
// Doc note for G3-60: a solo total-loss restore needs the Gate 6 backup. In
// Gate 3, with the off-host witness and backup sources stubbed, a solo install
// that lost its only node and has no reachable peer has no history source; it
// can only start a fresh log from the sheet's genesis with the typed
// confirmation, which loses history and revocations not in any copy.

// TotalLossPhrase is the phrase the owner types to confirm a total loss (at
// the terminal through G3-57's command, or on the recovery page). The body
// carries TotalLossConfirmation(TotalLossPhrase), never the phrase itself.
const TotalLossPhrase = "every node of this household is lost"

// TotalLossDomain separates the confirmation hash from every other hash.
const TotalLossDomain = "skein-total-loss-v1"

// KindTotalLossVoid records that an old member was live at a total-loss reset.
const KindTotalLossVoid = "annotation.total_loss_void"

// Annotation and owner-card kinds. AnnotationTotalLoss: Subject the new node,
// Entry the reset, Reason the old set. AnnotationTotalLossVoid: Subject the
// reset, Entry the void, Reason the member shown live.
const (
	AnnotationTotalLoss     = "total_loss"
	AnnotationTotalLossVoid = "total_loss_void"
)

// Events. None carries key material beyond public node keys.
const (
	EventTotalLoss       = "quorum.total_loss"
	EventTotalLossVoided = "quorum.total_loss_void"
)

// TotalLossConfirmation is the typed-confirmation marker: lower case hex
// SHA-256 over the domain and the typed phrase, each followed by a zero byte.
func TotalLossConfirmation(phrase string) string {
	hs := sha256.New()
	for _, part := range []string{TotalLossDomain, phrase} {
		hs.Write([]byte(part))
		hs.Write([]byte{0})
	}
	return hex.EncodeToString(hs.Sum(nil))
}

// TotalLossBody is node.replace with the typed-confirmation marker. The
// marker is accepted on the total-loss path only.
type TotalLossBody struct {
	NodeReplaceBody
	Confirmation string `json:"confirmation,omitempty"`
}

// TotalLossVoidBody names a total-loss reset and the old member whose stored
// checkpoints show it live at the reset.
type TotalLossVoidBody struct {
	Reset  string `json:"reset"`
	Member string `json:"member"`
}

func init() {
	// Hand-over from G3-24: node.replace keeps its rules; total_loss=true
	// takes this path (this file initialises after replace.go).
	kinds[KindNodeReplace] = applyNodeReplaceTotal
	registerKind(KindTotalLossVoid, applyTotalLossVoid)
}

func applyNodeReplaceTotal(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b TotalLossBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !b.TotalLoss {
		return applyNodeReplace(st, e, hash)
	}
	g := st.sheetSignerGeneration(e.Signer)
	if g == nil || !st.signedBySigner(e) {
		return nil, fmt.Errorf("%w: node.replace is signed by the sheet", ErrNotAuthorized)
	}
	if g.Status != SheetActive || g.Generation != st.Sheet.Generation {
		return nil, ErrGenerationRevoked
	}
	if b.Confirmation != TotalLossConfirmation(TotalLossPhrase) {
		return nil, fmt.Errorf("%w: total loss needs the typed confirmation", ErrInvalidBody)
	}
	if err := validReplaceBody(st, b.NodeReplaceBody); err != nil {
		return nil, err
	}
	if len(b.Remove) > 0 {
		return nil, fmt.Errorf("%w: a total loss removes every old member itself", ErrInvalidBody)
	}
	if _, exists := st.Nodes[b.NewNodePub]; exists {
		return nil, fmt.Errorf("%w: node already enrolled", ErrConflict)
	}
	old := sortedCopy(st.Quorum)
	// A pending change cannot complete without the old members: the reset
	// supersedes it.
	st.QuorumChange = nil
	st.Nodes[b.NewNodePub] = &Node{Key: b.NewNodePub, Tier: TierTrusted, EnrolledBy: st.Owner, EnrolledIn: hash}
	if len(st.QuorumHistory) == 0 {
		st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: 0, Set: append([]string{}, st.Quorum...)})
	}
	st.QuorumHistory = append(st.QuorumHistory, QuorumHistoryEntry{Pos: st.Applied + 1, Set: []string{b.NewNodePub}})
	st.Quorum = []string{b.NewNodePub}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationTotalLoss, Subject: b.NewNodePub, Entry: hash, Reason: "old:" + strings.Join(old, ",")})
	if st.sheetSelfAdmitted(e) {
		st.recordUnverified(e, hash)
	}
	events := []Event{{Kind: EventNodeReplaced, Principal: st.Owner, Subject: b.NewNodePub}, {Kind: EventTotalLoss, Principal: st.Owner, Subject: hash}}
	for _, m := range old {
		events = append(events, Event{Kind: EventQuorumMemberRemoved, Subject: m})
	}
	return events, nil
}

// totalLossOf returns the new node of an applied total-loss reset and the
// quorum set it replaced.
func totalLossOf(st *State, reset string) (newNode string, old []string, ok bool) {
	for _, a := range st.Annotations {
		if a.Kind == AnnotationTotalLoss && a.Entry == reset {
			s := strings.TrimPrefix(a.Reason, "old:")
			if s != "" {
				old = strings.Split(s, ",")
			}
			return a.Subject, old, true
		}
	}
	return "", nil, false
}

func totalLossVoided(st *State, reset string) bool {
	for _, a := range st.Annotations {
		if a.Kind == AnnotationTotalLossVoid && a.Subject == reset {
			return true
		}
	}
	return false
}

// liveAtReset reports whether one of member's stored checkpoints shows it
// live at the reset: it covers a head in the view that is concurrent with the
// reset (neither the reset nor in its causal past), and none of its heads is
// the reset or descends from it (it had not seen the reset).
func liveAtReset(st *State, src LivenessSource, v *View, member, reset string) bool {
	if src == nil || v == nil {
		return false
	}
	for _, c := range src.Checkpoints(member) {
		if c.Node != member {
			continue
		}
		saw, concurrent := false, false
		for _, h := range c.Heads {
			if h == reset || IsAncestor(st, reset, h) {
				saw = true
				break
			}
			if v.InPast(h) && !IsAncestor(st, h, reset) {
				concurrent = true
			}
		}
		if concurrent && !saw {
			return true
		}
	}
	return false
}

// resetEpochIndex returns the index of the reset's epoch in QuorumHistory.
func resetEpochIndex(st *State, reset, newNode string) int {
	pos, ok := st.PosOf(reset)
	if !ok {
		return -1
	}
	for i, h := range st.QuorumHistory {
		if h.Pos == pos && len(h.Set) == 1 && h.Set[0] == newNode {
			return i
		}
	}
	return -1
}

func applyTotalLossVoid(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b TotalLossVoidBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if e.Signer.Kind != entry.SignerNode {
		return nil, fmt.Errorf("%w: annotation.total_loss_void is signed by a node key", ErrNotAuthorized)
	}
	if status, ok := CurrentView(st).NodeStatus(e.Signer.ID); !ok || status != "" {
		return nil, fmt.Errorf("%w: signer is not an active node in the entry's causal past", ErrNotAuthorized)
	}
	newNode, old, ok := totalLossOf(st, b.Reset)
	if !ok {
		return nil, fmt.Errorf("%w: not a total-loss reset", ErrInvalidBody)
	}
	if !contains(old, b.Member) {
		return nil, fmt.Errorf("%w: not a member of the replaced quorum", ErrInvalidBody)
	}
	if totalLossVoided(st, b.Reset) {
		return nil, fmt.Errorf("%w: reset already void", ErrConflict)
	}
	deps := depsOf(e)
	if !st.isAncestor(b.Reset, deps) {
		return nil, fmt.Errorf("%w: the reset is not in the entry's causal past", ErrConflict)
	}
	if !liveAtReset(st, replaceSourceOf(st), AtParents(st, e), b.Member, b.Reset) {
		return nil, fmt.Errorf("%w: the member's stored checkpoints do not show it live at the reset", ErrConflict)
	}
	i := resetEpochIndex(st, b.Reset, newNode)
	if i < 1 || i != len(st.QuorumHistory)-1 || st.QuorumChange != nil {
		return nil, fmt.Errorf("%w: the quorum changed after the reset", ErrConflict)
	}
	st.QuorumHistory = append(st.QuorumHistory[:i:i], st.QuorumHistory[i+1:]...)
	st.Quorum = append([]string{}, old...)
	nw := append(append([]string{}, old...), newNode)
	sort.Strings(nw)
	st.QuorumChange = &QuorumChangeRecord{Old: append([]string{}, old...), New: nw, ChangeHash: b.Reset, Acks: map[string]string{}}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationTotalLossVoid, Subject: b.Reset, Entry: hash, Reason: b.Member})
	st.OwnerCards = append(st.OwnerCards, OwnerCardRecord{Kind: AnnotationTotalLossVoid, Subject: b.Reset, Entry: hash})
	return []Event{{Kind: EventTotalLossVoided, Device: e.Signer.ID, Subject: b.Reset}}, nil
}

// NeededTotalLossVoids returns the annotation.total_loss_void bodies a node
// holding src should append: one per applied, not yet voided reset, naming
// the smallest-key old member whose stored checkpoints show it live at the
// reset, with the evidence in the state's current view (the void entry then
// cites the current heads). Sorted by reset.
func NeededTotalLossVoids(st *State, src LivenessSource) []TotalLossVoidBody {
	if st == nil || src == nil {
		return nil
	}
	v := &View{st: st, past: map[string]bool{}, pos: st.Applied}
	for h := range st.pos {
		v.past[h] = true
	}
	var out []TotalLossVoidBody
	for _, a := range st.Annotations {
		if a.Kind != AnnotationTotalLoss || totalLossVoided(st, a.Entry) {
			continue
		}
		_, old, _ := totalLossOf(st, a.Entry)
		for _, m := range sortedCopy(old) {
			if liveAtReset(st, src, v, m, a.Entry) {
				out = append(out, TotalLossVoidBody{Reset: a.Entry, Member: m})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Reset < out[j].Reset })
	return out
}

// ResetEpochs returns the quorum epochs as they stood with every voided
// reset in force: each reset's single-node epoch back at its position, and
// without the joint epoch the void turned its quorum addition into.
func ResetEpochs(st *State) []QuorumEpoch {
	cur := QuorumEpochs(st)
	var resets []string
	for _, a := range st.Annotations {
		if a.Kind == AnnotationTotalLossVoid {
			resets = append(resets, a.Subject)
		}
	}
	if len(resets) == 0 {
		return cur
	}
	posOf := func(sw string) uint64 {
		if sw == "" {
			return 0
		}
		p, _ := st.PosOf(sw)
		return p
	}
	type pe struct {
		pos uint64
		ep  QuorumEpoch
	}
	var list []pe
	var joint []QuorumEpoch
	isReset := map[string]bool{}
	for _, r := range resets {
		isReset[r] = true
	}
	for _, ep := range cur {
		if ep.Joint {
			if !isReset[ep.Switch] {
				joint = append(joint, ep)
			}
			continue
		}
		list = append(list, pe{posOf(ep.Switch), ep})
	}
	for _, r := range resets {
		n, _, ok := totalLossOf(st, r)
		if !ok {
			continue
		}
		list = append(list, pe{posOf(r), QuorumEpoch{Switch: r, Set: []string{n}}})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].pos < list[j].pos })
	out := make([]QuorumEpoch, 0, len(list)+len(joint))
	for _, x := range list {
		out = append(out, x.ep)
	}
	return append(out, joint...)
}

// TotalLossReanchors returns the annotation.reanchor bodies to append after a
// false reset is voided: anchoring computed with the reset set in force
// against anchoring with the old set restored (G3-20's NeededReanchors).
func TotalLossReanchors(entries []entry.Entry, chains map[string][]AnchorCheckpoint, faults map[string]uint64, st *State) ([]ReanchorBody, error) {
	before, err := ResolveMulti(entries, chains, ResetEpochs(st), faults)
	if err != nil {
		return nil, err
	}
	after, err := ResolveMulti(entries, chains, QuorumEpochs(st), faults)
	if err != nil {
		return nil, err
	}
	return NeededReanchors(entries, before, after), nil
}
