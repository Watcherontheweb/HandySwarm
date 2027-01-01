package fold

// G3-20: quorum-majority anchoring of duplicate copies (plan 3.5).
//
// A copy of a duplicate group is anchored when, for the quorum set active at
// the copy's admitted parents and for every later or pending (joint
// consensus) set, a majority of the FULL set has voted for it. A member votes
// with its earliest checkpoint that covers any copy of the group: if that
// checkpoint covers exactly one copy, the member votes for it; if it covers
// two or more, the member votes for none. A node with a fault counts only for
// checkpoints before its earliest faulty seq, and stays in the denominator.
// With honest majority overlap at most one copy is anchored; if two would be,
// neither is. Neither anchored means neither applies. Nothing here reads a
// clock; the answer depends only on the entries, the chains, the sets and the
// faults.

import (
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// AnchorCheckpoint is one stored checkpoint of a node: its sequence number
// and the heads it covers (the heads and everything they cite).
type AnchorCheckpoint struct {
	Seq   uint64
	Heads []string
}

// QuorumEpoch is one quorum set: the entry whose application switched to it
// (empty for the set in force from the start) and the full member set. Joint
// marks the new set of a change still pending: it never becomes active for a
// copy, but its majority is required too.
type QuorumEpoch struct {
	Switch string
	Set    []string
	Joint  bool
}

// QuorumEpochs returns the quorum epochs of st in order: the starting set,
// each switched set from QuorumHistory (with the hash of the entry at its
// position) and the new set of a pending, not withdrawn change as a joint
// epoch.
func QuorumEpochs(st *State) []QuorumEpoch {
	var out []QuorumEpoch
	if len(st.QuorumHistory) == 0 {
		out = append(out, QuorumEpoch{Set: sortedCopy(st.Quorum)})
	} else {
		byPos := map[uint64]string{}
		for h := range st.idx {
			if p, ok := st.PosOf(h); ok {
				byPos[p] = h
			}
		}
		for i, hst := range st.QuorumHistory {
			sw := ""
			if i > 0 || hst.Pos > 0 {
				sw = byPos[hst.Pos]
			}
			out = append(out, QuorumEpoch{Switch: sw, Set: sortedCopy(hst.Set)})
		}
	}
	if qc := st.QuorumChange; qc != nil && !qc.Withdrawn {
		out = append(out, QuorumEpoch{Switch: qc.ChangeHash, Set: sortedCopy(qc.New), Joint: true})
	}
	return out
}

func sortedCopy(s []string) []string {
	c := append([]string{}, s...)
	sort.Strings(c)
	return c
}

// AnchorIndex holds the entries anchoring walks, with memoised cover sets.
type AnchorIndex struct {
	byHash map[string]entry.Entry
	past   map[string]map[string]bool
}

// NewAnchorIndex indexes entries by hash.
func NewAnchorIndex(entries []entry.Entry) (*AnchorIndex, error) {
	ix := &AnchorIndex{byHash: map[string]entry.Entry{}, past: map[string]map[string]bool{}}
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			return nil, err
		}
		ix.byHash[h] = e
	}
	return ix, nil
}

// closure returns the hashes heads cover: the heads and everything they cite.
func (ix *AnchorIndex) closure(heads []string) map[string]bool {
	set := map[string]bool{}
	stack := append([]string{}, heads...)
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if h == "" || set[h] {
			continue
		}
		set[h] = true
		if e, ok := ix.byHash[h]; ok {
			stack = append(stack, depsOf(e)...)
		}
	}
	return set
}

// admittedPast returns the causal past of h's admitted parents.
func (ix *AnchorIndex) admittedPast(h string) map[string]bool {
	if p, ok := ix.past[h]; ok {
		return p
	}
	var p map[string]bool
	if e, ok := ix.byHash[h]; ok {
		p = ix.closure(depsOf(e))
	} else {
		p = map[string]bool{}
	}
	ix.past[h] = p
	return p
}

func sortedChain(c []AnchorCheckpoint) []AnchorCheckpoint {
	out := append([]AnchorCheckpoint{}, c...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// requiredSets returns the sets a copy needs a majority of: the set active at
// its admitted parents and every later set, joint sets included.
func requiredSets(ix *AnchorIndex, copyHash string, epochs []QuorumEpoch) [][]string {
	past := ix.admittedPast(copyHash)
	active := -1
	for i, ep := range epochs {
		if ep.Joint {
			continue
		}
		if ep.Switch == "" || past[ep.Switch] {
			active = i
		}
	}
	if active < 0 {
		active = 0
	}
	var out [][]string
	for _, ep := range epochs[active:] {
		out = append(out, ep.Set)
	}
	return out
}

// Anchor returns the anchored copy of group, or empty when none is: see the
// file comment for the rule. chains are the stored checkpoints per node,
// epochs the quorum sets in order (QuorumEpochs) and faults the earliest
// faulty checkpoint seq per node.
func Anchor(ix *AnchorIndex, group DuplicateGroup, chains map[string][]AnchorCheckpoint, epochs []QuorumEpoch, faults map[string]uint64) string {
	if ix == nil || len(group.Hashes) == 0 || len(epochs) == 0 {
		return ""
	}
	vote := map[string]string{}
	voteOf := func(node string) string {
		if v, ok := vote[node]; ok {
			return v
		}
		v := ""
		limit, faulty := faults[node]
		for _, c := range sortedChain(chains[node]) {
			if faulty && c.Seq >= limit {
				break
			}
			covered := ix.closure(c.Heads)
			var hit []string
			for _, h := range group.Hashes {
				if covered[h] {
					hit = append(hit, h)
				}
			}
			if len(hit) == 0 {
				continue
			}
			if len(hit) == 1 {
				v = hit[0]
			}
			break
		}
		vote[node] = v
		return v
	}
	anchored := ""
	for _, h := range sortedCopy(group.Hashes) {
		ok := true
		for _, set := range requiredSets(ix, h, epochs) {
			if len(set) == 0 {
				ok = false
				break
			}
			n := 0
			for _, m := range set {
				if voteOf(m) == h {
					n++
				}
			}
			if n < len(set)/2+1 {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if anchored != "" {
			return "" // two copies anchored: only possible with faulty overlap
		}
		anchored = h
	}
	return anchored
}
