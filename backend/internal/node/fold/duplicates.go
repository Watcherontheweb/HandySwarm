package fold

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"skeinworks/shim/internal/node/entry"
)

// Duplicate and fault kinds (plan 3.5, single node).
const (
	KindFaultDuplicate   = "fault.duplicate"
	KindFaultCheckpoint  = "fault.checkpoint"
	KindSignerUnfreeze   = "signer.unfreeze"
	KindNodeUnquarantine = "node.unquarantine"
	// KindAnnotationReanchor records that a late fault changed the anchored
	// copy of a duplicate group (G3-20): an appended annotation, never an edit.
	KindAnnotationReanchor = "annotation.reanchor"
)

// Events raised by this file.
const (
	EventDuplicateRecorded = "fault.duplicate_recorded"
	EventCheckpointFault   = "fault.checkpoint_recorded"
	EventSignerUnfrozen    = "signer.unfrozen"
	EventNodeQuarantined   = "node.quarantined"
	EventNodeUnquarantined = "node.unquarantined"
	EventReanchored        = "annotation.reanchored"
)

// Checkpoint fault reasons (authlog.NodeKeyFault).
var checkpointFaultReasons = map[string]bool{"gap": true, "repeat": true, "fork": true}

// Refusals of the duplicate guard.
var (
	// ErrDuplicateIgnored refuses a copy of a duplicate pair that is not the
	// anchored copy (or any copy when neither is anchored).
	ErrDuplicateIgnored = errors.New("fold: duplicate copy is not the anchored one")
	// ErrSignerFrozen refuses an entry with a higher signer_seq than a
	// duplicate of the same signer, until the signer is unfrozen.
	ErrSignerFrozen = errors.New("fold: signer is frozen after a duplicate")
)

// DuplicateGroup is a set of different entries that are copies of one slot:
// one signer and one signer_seq, or one sheet recovery point
// (generation/previous_recovery_hash). Hashes are sorted. Anchored is the copy
// the node's checkpoints anchor first, or empty when none is.
type DuplicateGroup struct {
	Key       string
	Signer    entry.Signer
	SignerSeq uint64
	Recovery  bool // a sheet recovery point, not a signer slot
	Hashes    []string
	Anchored  string
}

// Resolution is the duplicate analysis of a stored log against the node's
// checkpoints. It depends only on the entries and the checkpoint heads, never
// on arrival order.
type Resolution struct {
	Groups      []DuplicateGroup
	Ignored     map[string]bool   // copies that must not apply
	Kept        map[string]bool   // copies storage keeps (anchored, one rival, any checkpointed)
	freezeAfter map[string]uint64 // signer key -> lowest duplicated seq
}

// FaultDuplicateBody is the body of fault.duplicate, appended once per pair.
type FaultDuplicateBody struct {
	Signer    entry.Signer `json:"signer"`
	SignerSeq uint64       `json:"signer_seq"`
	Hashes    []string     `json:"hashes"`
	Anchored  string       `json:"anchored"`
	Recovery  bool         `json:"recovery,omitempty"`
}

// CheckpointFaultBody is the body of fault.checkpoint.
type CheckpointFaultBody struct {
	Node   string `json:"node"`
	Reason string `json:"reason"`
	Seq    uint64 `json:"seq"`
}

// UnfreezeBody is the body of signer.unfreeze.
type UnfreezeBody struct {
	Signer entry.Signer `json:"signer"`
}

// NodeUnquarantineBody is the body of node.unquarantine.
type NodeUnquarantineBody struct {
	Node string `json:"node"`
}

func init() {
	registerKind(KindFaultDuplicate, applyFaultDuplicate)
	registerKind(KindFaultCheckpoint, applyFaultCheckpoint)
	registerKind(KindSignerUnfreeze, applySignerUnfreeze)
	registerKind(KindNodeUnquarantine, applyNodeUnquarantine)
	registerKind(KindAnnotationReanchor, applyReanchor)
}

func signerKey(s entry.Signer) string { return s.Kind + ":" + s.ID }

func slotKey(s entry.Signer, seq uint64) string {
	return signerKey(s) + ":" + strconv.FormatUint(seq, 10)
}

func groupKey(b FaultDuplicateBody) string {
	if b.Recovery {
		return "recover:" + b.Signer.ID + ":" + strconv.FormatUint(b.SignerSeq, 10) + ":" + b.Hashes[0]
	}
	return slotKey(b.Signer, b.SignerSeq)
}

// Resolve finds every duplicate group in entries (entry.FindDuplicates for
// signer slots, and sheet.recover entries citing one recovery point) and
// anchors each against checkpointHeads, the heads of the node's checkpoints
// in sequence order. A copy is anchored by the earliest checkpoint whose
// heads cover it (the heads and everything they cite); the copy anchored
// earliest wins, and a checkpoint that first covers two copies anchors
// neither. This is the single-node (Gate 2) rule; ResolveMulti is the quorum
// rule.
func Resolve(entries []entry.Entry, checkpointHeads [][]string) (*Resolution, error) {
	byHash, groups, err := findGroups(entries)
	if err != nil {
		return nil, err
	}
	firstCover := coverIndex(byHash, checkpointHeads)
	return finishResolution(groups, firstCover, func(g *DuplicateGroup) string {
		return anchoredCopy(g.Hashes, firstCover)
	}), nil
}

// ResolveMulti is Resolve for a household whose quorum may have more than one
// member (G3-20, plan 3.5): chains are the stored checkpoint chains per node,
// epochs the quorum sets (QuorumEpochs) and faults the earliest faulty
// checkpoint seq per node. When every epoch's set has a single member the
// Gate 2 rule is kept over that member's chain (the same answer); otherwise
// each group is anchored with Anchor.
func ResolveMulti(entries []entry.Entry, chains map[string][]AnchorCheckpoint, epochs []QuorumEpoch, faults map[string]uint64) (*Resolution, error) {
	ix, err := NewAnchorIndex(entries)
	if err != nil {
		return nil, err
	}
	_, groups, err := findGroups(entries)
	if err != nil {
		return nil, err
	}
	var allHeads [][]string
	nodes := make([]string, 0, len(chains))
	for n := range chains {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		for _, c := range sortedChain(chains[n]) {
			allHeads = append(allHeads, c.Heads)
		}
	}
	firstCover := coverIndex(ix.byHash, allHeads)
	multi := false
	for _, ep := range epochs {
		if len(ep.Set) > 1 {
			multi = true
		}
	}
	if !multi {
		var heads [][]string
		if len(epochs) > 0 && len(epochs[len(epochs)-1].Set) == 1 {
			for _, c := range sortedChain(chains[epochs[len(epochs)-1].Set[0]]) {
				heads = append(heads, c.Heads)
			}
		}
		single := coverIndex(ix.byHash, heads)
		return finishResolution(groups, firstCover, func(g *DuplicateGroup) string {
			return anchoredCopy(g.Hashes, single)
		}), nil
	}
	return finishResolution(groups, firstCover, func(g *DuplicateGroup) string {
		return Anchor(ix, *g, chains, epochs, faults)
	}), nil
}

// findGroups indexes entries by hash and returns their duplicate groups,
// sorted by key, with sorted hashes and no anchoring yet.
func findGroups(entries []entry.Entry) (map[string]entry.Entry, []DuplicateGroup, error) {
	byHash := map[string]entry.Entry{}
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			return nil, nil, err
		}
		byHash[h] = e
	}
	slots := map[string]*DuplicateGroup{}
	for _, p := range entry.FindDuplicates(entries) {
		k := slotKey(p.Signer, p.SignerSeq)
		g := slots[k]
		if g == nil {
			g = &DuplicateGroup{Key: k, Signer: p.Signer, SignerSeq: p.SignerSeq}
			slots[k] = g
		}
		g.Hashes = appendUnique(g.Hashes, p.First, p.Second)
	}
	recov := map[string]*DuplicateGroup{}
	for h, e := range byHash {
		if e.Kind != KindSheetRecover {
			continue
		}
		var b SheetRecoverBody
		if json.Unmarshal(e.Body, &b) != nil {
			continue
		}
		k := "recover:" + recoveryKey(b.Generation, b.PreviousRecoveryHash)
		g := recov[k]
		if g == nil {
			g = &DuplicateGroup{Key: k, Signer: e.Signer, SignerSeq: uint64(b.Generation), Recovery: true}
			recov[k] = g
		}
		g.Hashes = appendUnique(g.Hashes, h)
	}
	var groups []DuplicateGroup
	for _, g := range slots {
		groups = append(groups, *g)
	}
	for _, g := range recov {
		if len(g.Hashes) > 1 {
			groups = append(groups, *g)
		}
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Key < groups[j].Key })
	for i := range groups {
		sort.Strings(groups[i].Hashes)
	}
	return byHash, groups, nil
}

// finishResolution anchors every group with anchor and fills the ignored,
// kept and freeze sets.
func finishResolution(groups []DuplicateGroup, firstCover map[string]int, anchor func(*DuplicateGroup) string) *Resolution {
	res := &Resolution{Ignored: map[string]bool{}, Kept: map[string]bool{}, freezeAfter: map[string]uint64{}}
	res.Groups = groups
	for i := range res.Groups {
		g := &res.Groups[i]
		g.Anchored = anchor(g)
		for _, h := range g.Hashes {
			if h != g.Anchored {
				res.Ignored[h] = true
			}
		}
		res.keep(g, firstCover)
		if !g.Recovery && g.Signer.Kind != entry.SignerSheet {
			k := signerKey(g.Signer)
			if cur, ok := res.freezeAfter[k]; !ok || g.SignerSeq < cur {
				res.freezeAfter[k] = g.SignerSeq
			}
		}
	}
	return res
}

func appendUnique(list []string, hs ...string) []string {
	for _, h := range hs {
		found := false
		for _, x := range list {
			if x == h {
				found = true
			}
		}
		if !found {
			list = append(list, h)
		}
	}
	return list
}

// coverIndex returns, for every entry, the index of the first checkpoint
// whose heads cover it.
func coverIndex(byHash map[string]entry.Entry, heads [][]string) map[string]int {
	first := map[string]int{}
	for i, hs := range heads {
		stack := append([]string{}, hs...)
		for len(stack) > 0 {
			h := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if _, done := first[h]; done {
				continue
			}
			first[h] = i
			if e, ok := byHash[h]; ok {
				stack = append(stack, depsOf(e)...)
			}
		}
	}
	return first
}

func anchoredCopy(hashes []string, firstCover map[string]int) string {
	best, bestIdx, tie := "", -1, false
	for _, h := range hashes {
		i, ok := firstCover[h]
		if !ok {
			continue
		}
		switch {
		case bestIdx < 0 || i < bestIdx:
			best, bestIdx, tie = h, i, false
		case i == bestIdx:
			tie = true
		}
	}
	if tie {
		return ""
	}
	return best
}

// keep marks what storage keeps of a group: the anchored copy, every copy a
// checkpoint covers, and one rival (the earliest covered, else the smallest
// hash).
func (r *Resolution) keep(g *DuplicateGroup, firstCover map[string]int) {
	rival := ""
	for _, h := range g.Hashes {
		if h == g.Anchored {
			r.Kept[h] = true
			continue
		}
		if _, covered := firstCover[h]; covered {
			r.Kept[h] = true
			if rival == "" {
				rival = h
			}
		}
	}
	if rival == "" {
		for _, h := range g.Hashes {
			if h != g.Anchored {
				r.Kept[h] = true
				break
			}
		}
	}
}

// KeepStored returns the entries storage keeps and the number of unsolicited
// copies it drops: copies of a duplicate group beyond the anchored copy and
// one rival, unless a checkpoint covers them.
func KeepStored(entries []entry.Entry, r *Resolution) ([]entry.Entry, int) {
	inGroup := map[string]bool{}
	for _, g := range r.Groups {
		for _, h := range g.Hashes {
			inGroup[h] = true
		}
	}
	var kept []entry.Entry
	dropped := 0
	seen := map[string]bool{}
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil || seen[h] {
			continue
		}
		seen[h] = true
		if inGroup[h] && !r.Kept[h] {
			dropped++
			continue
		}
		kept = append(kept, e)
	}
	return kept, dropped
}

// NeededFaultRecords returns the fault.duplicate bodies the node still has to
// append: one per group that no fault.duplicate entry in entries records yet.
func NeededFaultRecords(entries []entry.Entry, r *Resolution) []FaultDuplicateBody {
	have := map[string]bool{}
	for _, e := range entries {
		if e.Kind != KindFaultDuplicate {
			continue
		}
		var b FaultDuplicateBody
		if json.Unmarshal(e.Body, &b) == nil && len(b.Hashes) > 0 {
			have[groupKey(b)] = true
		}
	}
	var out []FaultDuplicateBody
	for _, g := range r.Groups {
		b := FaultDuplicateBody{Signer: g.Signer, SignerSeq: g.SignerSeq, Hashes: append([]string{}, g.Hashes...), Anchored: g.Anchored, Recovery: g.Recovery}
		if !have[groupKey(b)] {
			out = append(out, b)
		}
	}
	return out
}

// Guard is the Verifier the node folds with: it refuses copies the
// Resolution ignores and entries of frozen signers, then asks Inner.
// Sheet-signed entries are never frozen, and fault records are not, so a
// frozen node can still report.
type Guard struct {
	Inner Verifier
	Res   *Resolution
}

// Authorize implements Verifier.
func (g *Guard) Authorize(st *State, e entry.Entry) error {
	if g.Res != nil {
		h, err := entry.Hash(e)
		if err != nil {
			return err
		}
		if g.Res.Ignored[h] {
			return ErrDuplicateIgnored
		}
		if e.Signer.Kind != entry.SignerSheet && e.Kind != KindFaultDuplicate && e.Kind != KindFaultCheckpoint {
			k := signerKey(e.Signer)
			if after, ok := g.Res.freezeAfter[k]; ok && e.SignerSeq > after {
				f := st.Frozen[k]
				if f == nil || f.UnfrozenIn == "" || e.Signer.Kind != entry.SignerCredential {
					return fmt.Errorf("%w: %s after seq %d", ErrSignerFrozen, k, after)
				}
			}
		}
	}
	if g.Inner == nil {
		return errNoVerifier
	}
	return g.Inner.Authorize(st, e)
}

func applyFaultDuplicate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b FaultDuplicateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if _, err := st.hostNode(e); err != nil {
		return nil, err
	}
	if len(b.Hashes) < 2 || !sort.StringsAreSorted(b.Hashes) {
		return nil, fmt.Errorf("%w: a pair names at least two sorted hashes", ErrInvalidBody)
	}
	anchoredOK := b.Anchored == ""
	deps := depsOf(e)
	for i, h := range b.Hashes {
		if i > 0 && b.Hashes[i-1] == h {
			return nil, fmt.Errorf("%w: repeated hash", ErrInvalidBody)
		}
		if !st.isAncestor(h, deps) {
			return nil, fmt.Errorf("%w: the fault record cites every copy", ErrConflict)
		}
		if h == b.Anchored {
			anchoredOK = true
		}
	}
	if !anchoredOK {
		return nil, fmt.Errorf("%w: anchored copy is not in the pair", ErrInvalidBody)
	}
	key := groupKey(b)
	if _, done := st.DuplicatePairs[key]; done {
		return nil, fmt.Errorf("%w: pair already recorded", ErrConflict)
	}
	st.DuplicatePairs[key] = &DuplicatePair{
		SignerKind: b.Signer.Kind, SignerID: b.Signer.ID, SignerSeq: b.SignerSeq,
		Hashes: append([]string{}, b.Hashes...), Anchored: b.Anchored, RecordedIn: hash,
	}
	if !b.Recovery && b.Signer.Kind != entry.SignerSheet {
		k := signerKey(b.Signer)
		if f := st.Frozen[k]; f == nil || f.UnfrozenIn != "" || b.SignerSeq < f.AfterSeq {
			st.Frozen[k] = &Freeze{SignerKind: b.Signer.Kind, SignerID: b.Signer.ID, AfterSeq: b.SignerSeq, Pair: key}
		}
		if b.Signer.Kind == entry.SignerSession {
			if _, ended := st.RevokedSessions[b.Signer.ID]; !ended {
				st.RevokedSessions[b.Signer.ID] = hash
			}
		}
	}
	return []Event{{Kind: EventDuplicateRecorded, Subject: key}}, nil
}

func applyFaultCheckpoint(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CheckpointFaultBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if _, err := st.hostNode(e); err != nil {
		return nil, err
	}
	if !isLowerHex(b.Node, 64) || !checkpointFaultReasons[b.Reason] {
		return nil, fmt.Errorf("%w: checkpoint fault", ErrInvalidBody)
	}
	key := b.Node + "/" + b.Reason + "/" + strconv.FormatUint(b.Seq, 10)
	if _, done := st.CheckpointFaults[key]; done {
		return nil, fmt.Errorf("%w: fault already recorded", ErrConflict)
	}
	st.CheckpointFaults[key] = &CheckpointFault{Node: b.Node, Reason: b.Reason, Seq: b.Seq, RecordedIn: hash}
	events := []Event{{Kind: EventCheckpointFault, Subject: key}}
	// The faulty node is quarantined: fold.go refuses what it admits from
	// here on (canonical order) until the sheet lifts it.
	if n := st.Nodes[b.Node]; n != nil && n.Status == "" {
		n.Status = NodeQuarantined
		events = append(events, Event{Kind: EventNodeQuarantined, Subject: b.Node})
	}
	return events, nil
}

// activeSheetSigned reports whether the entry is signed by the active sheet
// generation.
func (st *State) activeSheetSigned(e entry.Entry) bool {
	g := st.sheetSignerGeneration(e.Signer)
	return g != nil && g.Status == SheetActive && g.Generation == st.Sheet.Generation && st.signedBySigner(e)
}

func applySignerUnfreeze(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b UnfreezeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	k := signerKey(b.Signer)
	f := st.Frozen[k]
	if f == nil || f.UnfrozenIn != "" {
		return nil, fmt.Errorf("%w: signer is not frozen", ErrConflict)
	}
	if b.Signer.Kind != entry.SignerCredential {
		return nil, fmt.Errorf("%w: only a passkey can be unfrozen; a node key stays frozen and a session stays ended", ErrNotAuthorized)
	}
	by := ""
	if e.Signer.Kind == entry.SignerSheet {
		if !st.activeSheetSigned(e) {
			return nil, ErrGenerationRevoked
		}
	} else {
		author, cred, err := st.author(e)
		if err != nil {
			return nil, err
		}
		frozen := st.Credentials[b.Signer.ID]
		if frozen == nil || author.ID != frozen.Principal || cred.ID == frozen.ID {
			return nil, fmt.Errorf("%w: an uninvolved passkey of the same person unfreezes", ErrNotAuthorized)
		}
		if other := st.Frozen[signerKey(e.Signer)]; other != nil && other.UnfrozenIn == "" {
			return nil, fmt.Errorf("%w: the unfreezing passkey is frozen itself", ErrNotAuthorized)
		}
		by = author.ID
	}
	f.UnfrozenIn = hash
	return []Event{{Kind: EventSignerUnfrozen, Principal: by, Subject: k}}, nil
}

func applyNodeUnquarantine(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b NodeUnquarantineBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !st.activeSheetSigned(e) {
		return nil, fmt.Errorf("%w: only the active sheet lifts a quarantine", ErrNotAuthorized)
	}
	n := st.Nodes[b.Node]
	if n == nil || n.Status != NodeQuarantined {
		return nil, fmt.Errorf("%w: node is not quarantined", ErrConflict)
	}
	n.Status = ""
	return []Event{{Kind: EventNodeUnquarantined, Subject: b.Node}}, nil
}

// ReanchorBody is the body of annotation.reanchor: the duplicate group key,
// the copy that counted as anchored and the copy anchored now (empty when
// neither is).
type ReanchorBody struct {
	Pair string `json:"pair"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// annotationReanchor is the AnnotationRecord and OwnerCardRecord kind.
const annotationReanchor = "reanchor"

func reanchorReason(b ReanchorBody) string { return "old:" + b.Old + " new:" + b.New }

// NeededReanchors returns the annotation.reanchor bodies to append when a
// newly discovered fault turns resolution before into after: one per group
// whose anchored copy was set before and differs after, unless entries
// already record it. Every node with the same log, chains and faults computes
// the same list, sorted by group key.
func NeededReanchors(entries []entry.Entry, before, after *Resolution) []ReanchorBody {
	if before == nil || after == nil {
		return nil
	}
	have := map[ReanchorBody]bool{}
	for _, e := range entries {
		if e.Kind != KindAnnotationReanchor {
			continue
		}
		var b ReanchorBody
		if json.Unmarshal(e.Body, &b) == nil {
			have[b] = true
		}
	}
	now := map[string]string{}
	for _, g := range after.Groups {
		now[g.Key] = g.Anchored
	}
	var out []ReanchorBody
	for _, g := range before.Groups {
		if g.Anchored == "" {
			continue
		}
		cur, ok := now[g.Key]
		if !ok || cur == g.Anchored {
			continue
		}
		b := ReanchorBody{Pair: g.Key, Old: g.Anchored, New: cur}
		if !have[b] {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pair < out[j].Pair })
	return out
}

func applyReanchor(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ReanchorBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if e.Signer.Kind != entry.SignerNode {
		return nil, fmt.Errorf("%w: annotation.reanchor is signed by a node key", ErrNotAuthorized)
	}
	if status, ok := CurrentView(st).NodeStatus(e.Signer.ID); !ok || status != "" {
		return nil, fmt.Errorf("%w: signer is not an active node in the entry's causal past", ErrNotAuthorized)
	}
	if b.Pair == "" || !isLowerHex(b.Old, 64) || (b.New != "" && !isLowerHex(b.New, 64)) || b.Old == b.New {
		return nil, fmt.Errorf("%w: a reanchor names a group and two different copies", ErrInvalidBody)
	}
	reason := reanchorReason(b)
	for _, a := range st.Annotations {
		if a.Kind == annotationReanchor && a.Subject == b.Pair && a.Reason == reason {
			return nil, fmt.Errorf("%w: reanchor already recorded", ErrConflict)
		}
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: annotationReanchor, Subject: b.Pair, Entry: hash, Reason: reason})
	st.OwnerCards = append(st.OwnerCards, OwnerCardRecord{Kind: annotationReanchor, Subject: b.Pair, Entry: hash})
	return []Event{{Kind: EventReanchored, Device: e.Signer.ID, Subject: b.Pair}}, nil
}
