package fold

// Multi-node admission (G3-08, plan 4.3): an entry may be admitted by ANY
// trusted node, and every node verifies that admission against its own stored
// copy of the admitting node's checkpoint chain. This file holds the fold side
// of that rule.
//
// The fold never imports authlog (authlog imports fold, CONTRACTS 13), so the
// checkpoint data reaches the fold through the interface below, which authlog
// implements for its Admitter and Log. The Folder receives one through
// Folder.SetCheckpointSource.
//
// Rules enforced here, each with its own negative test:
//
//   - the admitting node must be an enrolled, active, trusted node at the
//     entry's admitted parents (ErrAdmitterNotTrusted);
//   - the admitting node must not be minor-used (ErrAdmitterMinorUsed);
//   - an entry may not carry a revocation, a tier change or a quorum removal
//     of its own admitting node unless the sheet signed it and it carries the
//     self_admission marker (ErrSelfAdmittedChange): a node cannot admit its
//     own revocation;
//   - the admission checkpoint must not be beyond the ticket's checkpoint
//     sequence plus K (ErrAdmissionWindow): the ticket is valid for K
//     checkpoints and not for a time;
//   - the admission checkpoint must not precede the ticket's checkpoint
//     sequence (ErrBackdatedAdmission): backdating is refused.
//
// A missing admission checkpoint is NOT a refusal: the checkpoint may still
// arrive, so the entry stays waiting (Folder.held through the covering
// checkpoint hook, built here with CoverFrom).
//
// Nothing in this file reads a clock: every bound is a checkpoint sequence
// number.

import (
	"encoding/json"
	"fmt"

	"skeinworks/shim/internal/node/clockconf"
	"skeinworks/shim/internal/node/entry"
)

// CheckpointSource is the read-only view of the checkpoint chains the fold
// needs. authlog implements it (*Admitter, and *Log through Admitter); tests
// inject a fake. Chain returns the stored checkpoints of one node in sequence
// order; FirstContaining returns the sequence number of that node's first
// checkpoint whose heads cover entryHash.
type CheckpointSource interface {
	Chain(node string) []clockconf.Point
	FirstContaining(node, entryHash string) (seq uint64, ok bool)
}

// DefaultAdmissionK is the admission window used when no other K is in force:
// an entry is admissible while the admitting node's admission checkpoint
// sequence number is at most the ticket's checkpoint sequence plus K. It
// matches authlog.DefaultPolicyK; the fold cannot import authlog, so the
// number is repeated here and the two are kept in step by the tests.
const DefaultAdmissionK uint64 = 16

// AdmissionWindowK returns the admission window K in force for st. Gate 3 has
// no policy field for it yet, so the default is returned; a later slice that
// adds one only changes this function and nothing else.
func AdmissionWindowK(st *State) uint64 { return DefaultAdmissionK }

// Refusals of the multi-node admission rules.
var (
	// ErrAdmitterNotTrusted refuses an entry whose admitting node is not an
	// enrolled, active, trusted node at the entry's admitted parents.
	ErrAdmitterNotTrusted = fmt.Errorf("%w: the admitting node is not an enrolled trusted node", ErrNotAuthorized)
	// ErrAdmitterMinorUsed refuses an entry admitted by a node that is
	// minor-used.
	ErrAdmitterMinorUsed = fmt.Errorf("%w: the admitting node is minor-used", ErrNotAuthorized)
	// ErrSelfAdmittedChange refuses an entry that revokes, re-tiers or removes
	// its own admitting node from the quorum set without the sheet's signature
	// and the self_admission marker.
	ErrSelfAdmittedChange = fmt.Errorf("%w: an entry may not change or remove its own admitting node", ErrNotAuthorized)
	// ErrAdmissionWindow refuses an entry whose admission checkpoint is beyond
	// the ticket's checkpoint sequence plus K.
	ErrAdmissionWindow = fmt.Errorf("%w: the admission checkpoint is beyond the ticket's checkpoint sequence plus K", ErrConflict)
	// ErrBackdatedAdmission refuses an entry whose admission checkpoint
	// precedes the ticket's checkpoint sequence.
	ErrBackdatedAdmission = fmt.Errorf("%w: the admission checkpoint precedes the ticket's checkpoint sequence", ErrConflict)
)

// selfChangeKinds are the entry kinds that may not be admitted by a node they
// revoke, re-tier or remove from the quorum set.
var selfChangeKinds = map[string]bool{
	"node.revoke":   true,
	"node.tier_set": true,
	"quorum.change": true,
}

// AdmissionGuard is a fold.CausalVerifier that checks the multi-node admission
// rules against a CheckpointSource. A nil source means "no checkpoint data
// yet": every entry with an admission block then stays waiting, which the
// Folder arranges through its covering-checkpoint hook, and nothing is
// refused.
type AdmissionGuard struct {
	src CheckpointSource
	// K overrides AdmissionWindowK when non-zero.
	K uint64
}

// NewAdmissionGuard returns a guard reading checkpoint data from src.
func NewAdmissionGuard(src CheckpointSource) *AdmissionGuard {
	return &AdmissionGuard{src: src}
}

// compile-time check that the guard is a causal verifier.
var _ interface {
	AuthorizeAt(view *View, st *State, e entry.Entry) error
} = (*AdmissionGuard)(nil)

// AuthorizeAt applies the admission rules at the entry's admitted parents.
func (g *AdmissionGuard) AuthorizeAt(view *View, st *State, e entry.Entry) error {
	if g.src != nil {
		bindCheckpointSource(st, g.src) // G3-FX9: kind rules read checkpoint contents
	}
	if e.Kind == kindGenesis {
		return nil
	}
	if e.Admission == nil {
		// Nothing to check: the entry carries no admission block. Whether an
		// authority entry needs one is the kind's own rule.
		return nil
	}
	node := e.Admission.Node
	if node == "" {
		return fmt.Errorf("%w: the admission block names no node", ErrAdmitterNotTrusted)
	}
	if view == nil {
		view = CurrentView(st)
	}
	if view == nil {
		// Called outside a fold: read the facts at the entry's own parents.
		view = AtParents(st, e)
	}
	n, ok := view.Node(node)
	if !ok || n == nil {
		return fmt.Errorf("%w: %s", ErrAdmitterNotTrusted, node)
	}
	if status, ok := view.NodeStatus(node); ok && status != "" {
		return fmt.Errorf("%w: %s is %s", ErrAdmitterNotTrusted, node, status)
	}
	if n.Tier != TierTrusted {
		return fmt.Errorf("%w: %s is tier %q", ErrAdmitterNotTrusted, node, n.Tier)
	}
	if g.minorUsed(view, node) {
		return fmt.Errorf("%w: %s", ErrAdmitterMinorUsed, node)
	}
	if err := g.notSelfChange(view, e); err != nil {
		return err
	}
	return g.window(view, st, e)
}

// minorUsed reports whether the admitting node runs on a device tagged
// minor_used.
func (g *AdmissionGuard) minorUsed(view *View, node string) bool {
	if st := view.State(); st != nil {
		for _, d := range st.Devices {
			if d == nil || d.Node != node {
				continue
			}
			if d.Tag == TagMinorUsed {
				return true
			}
		}
	}
	return false
}

// notSelfChange refuses an entry that carries a revocation, a tier change or a
// quorum removal of its own admitting node, unless the sheet signed it and it
// carries the self_admission marker.
func (g *AdmissionGuard) notSelfChange(view *View, e entry.Entry) error {
	if !selfChangeKinds[e.Kind] {
		return nil
	}
	node := e.Admission.Node
	if !carriesSelfChange(e, node) {
		return nil
	}
	if sheetSignedEntry(e) && selfAdmissionMarkerEntry(e) {
		return nil
	}
	return fmt.Errorf("%w: kind %s targets node %s", ErrSelfAdmittedChange, e.Kind, node)
}

// window checks the admission checkpoint of the entry against the ticket: the
// checkpoint must not be beyond s+K and must not precede s. A missing
// checkpoint is not a refusal.
func (g *AdmissionGuard) window(view *View, st *State, e entry.Entry) error {
	if g.src == nil {
		return nil
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return err
	}
	seq, ok := g.src.FirstContaining(e.Admission.Node, hash)
	if !ok {
		// The checkpoint may still arrive: the Folder holds the entry.
		return nil
	}
	s := e.Admission.CheckpointSeq
	k := g.K
	if k == 0 {
		k = AdmissionWindowK(st)
	}
	if seq > s+k {
		return fmt.Errorf("%w: admission checkpoint %d, ticket %d, window %d", ErrAdmissionWindow, seq, s, k)
	}
	if seq < s {
		return fmt.Errorf("%w: admission checkpoint %d, ticket %d", ErrBackdatedAdmission, seq, s)
	}
	return nil
}

// carriesSelfChange reports whether the entry body names the admitting node,
// either through a "node" field or through a "removed" list.
func carriesSelfChange(e entry.Entry, node string) bool {
	if len(e.Body) == 0 {
		return false
	}
	var body struct {
		Node    string   `json:"node"`
		Removed []string `json:"removed"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return false
	}
	if body.Node == node {
		return true
	}
	for _, n := range body.Removed {
		if n == node {
			return true
		}
	}
	return false
}

// sheetSignedEntry reports whether any signature is by the sheet.
func sheetSignedEntry(e entry.Entry) bool {
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerSheet {
			return true
		}
	}
	return false
}

// selfAdmissionMarkerEntry reports whether the body carries
// "self_admission": true.
func selfAdmissionMarkerEntry(e entry.Entry) bool {
	if len(e.Body) == 0 {
		return false
	}
	var body struct {
		SelfAdmission bool `json:"self_admission"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return false
	}
	return body.SelfAdmission
}

// CoverFrom returns a covering-checkpoint hook for a CheckpointSource: an
// entry is covered once the admitting node's chain holds a checkpoint that
// contains it. The Folder holds an entry whose hook reports false, so a
// self-admitted sheet entry is admitted at the first quorum checkpoint that
// includes it and never before a revocation it races.
func CoverFrom(src CheckpointSource) func(e entry.Entry) (heads []string, ok bool) {
	return func(e entry.Entry) ([]string, bool) {
		if src == nil || e.Admission == nil {
			return nil, false
		}
		hash, err := entry.Hash(e)
		if err != nil {
			return nil, false
		}
		if _, ok := src.FirstContaining(e.Admission.Node, hash); !ok {
			return nil, false
		}
		return []string{hash}, true
	}
}

// The Folder option: the source is a Folder field (G3-FX11, D31).

// SetCheckpointSource gives the Folder the checkpoint chains its admission
// rules read. It also installs CoverFrom as the covering-checkpoint hook when
// the Folder has no hook yet, so an entry with no admission checkpoint waits
// instead of being refused.
func (f *Folder) SetCheckpointSource(src CheckpointSource) {
	f.src = src
	bindCheckpointSource(f.st, src)
	if f.cover == nil {
		f.SetCoverHook(CoverFrom(src))
	}
}

// CheckpointSource returns the source given to the Folder, or nil.
func (f *Folder) CheckpointSource() CheckpointSource { return f.src }

// Per-state checkpoint source (G3-FX9). Kind rules that depend on checkpoint
// contents (an approval admitted at a checkpoint already containing its
// cleanup) read it through checkpointSourceOf. It is bound by
// Folder.SetCheckpointSource and by the admission guard on every state it
// verifies into, and the revocation refold carries it to the refolded state.
// It is a State field (G3-FX11, D31): it goes away with the state and travels
// with a copy of it.
func bindCheckpointSource(st *State, src CheckpointSource) {
	if st == nil || src == nil {
		return
	}
	st.ckptSrc = src
}

// checkpointSourceOf returns the checkpoint source bound to st, or nil.
func checkpointSourceOf(st *State) CheckpointSource {
	if st == nil {
		return nil
	}
	return st.ckptSrc
}
