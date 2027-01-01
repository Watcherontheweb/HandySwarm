package fold

// The causal view (G3-02, plan 4.4 and 4.5 rules 1 and 2). Gate 2 judged every
// entry against the state reached in canonical fold order, which is the causal
// state only while the log is linear. With several admitting nodes concurrent
// entries interleave, so this file adds:
//
//   - an ancestry index over the deps of every placed entry (IsAncestor,
//     Concurrent, CausalPast);
//   - a read-only View of the facts that held at an entry's admitted parents,
//     built from a per-fact change history (the entry and fold position at
//     which each fact last changed) and never a full state copy;
//   - the admission-check registry later slices register their causal rules
//     through, so they never edit fold.go;
//   - the per-Folder covering-checkpoint hook, the only way checkpoint data reaches the fold
//     (gate3-shared CONTRACTS 13: fold never imports authlog).
//
// The package reads no clock, starts no goroutine and touches no storage.

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/entry"
)

// ErrNotCovered holds a self-admitted entry whose first covering quorum
// checkpoint is not known yet. The entry waits; it is never applied early.
var ErrNotCovered = errors.New("fold: entry is not covered by a quorum checkpoint yet")

// ErrConcurrentRefusal refuses an entry that is concurrent with a change it
// depends on: neither is in the other's causal past.
var ErrConcurrentRefusal = errors.New("fold: entry is concurrent with a change it depends on")

// coverFunc returns the heads of the first quorum checkpoint that covers e.
// It is the hook through which checkpoint data reaches the fold: G3-08 defines
// fold.CheckpointSource (authlog implements it; fold never imports authlog,
// gate3-shared CONTRACTS 13) and installs it on a Folder through an option
// that calls Folder.setCover. With no hook installed the answer is "not yet
// covered", so a self-admitted entry waits. The hook is per Folder, never
// process-wide, so several in-process nodes (netsim) each keep their own.
type coverFunc func(e entry.Entry) (heads []string, ok bool)

// bindCover attaches a Folder's hook to a state it folds into (nil detaches).
func bindCover(st *State, fn coverFunc) {
	if st == nil {
		return
	}
	st.side.cover = fn
}

func coveringHeads(st *State, e entry.Entry) ([]string, bool) {
	fn := st.side.cover
	if fn == nil {
		return nil, false
	}
	return fn(e)
}

// CausalVerifier is the optional interface the fold prefers when a Verifier
// implements it: AuthorizeAt judges the entry against the facts that held at
// its admitted parents. Verifier.Authorize keeps its signature, so a Gate 2
// verifier works unchanged.
type CausalVerifier interface {
	AuthorizeAt(v *View, st *State, e entry.Entry) error
}

// selfAdmitted reports whether e is a self-admitted sheet entry: signed by
// the sheet and carrying the authlog self_admission marker in its body (the
// same test authlog's self-admission rule applies). Such an entry is admitted
// at its first covering quorum checkpoint, so it is evaluated at that
// checkpoint's heads (plan 4.4).
func selfAdmitted(e entry.Entry) bool {
	sheet := e.Signer.Kind == entry.SignerSheet
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerSheet {
			sheet = true
		}
	}
	if !sheet || len(e.Body) == 0 {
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

// pastOf returns the causal past of deps: every entry reachable through the
// deps graph, the deps themselves included.
func pastOf(st *State, deps []string) map[string]bool {
	set := map[string]bool{}
	if st == nil {
		return set
	}
	stack := append([]string(nil), deps...)
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if x == "" || set[x] {
			continue
		}
		set[x] = true
		stack = append(stack, st.deps[x]...)
	}
	return set
}

// IsAncestor reports whether a is in the causal past of b.
func IsAncestor(st *State, a, b string) bool {
	if st == nil || a == "" || b == "" || a == b {
		return false
	}
	if set, ok := st.ancIdx[b]; ok {
		return set[a]
	}
	if _, ok := st.idx[b]; !ok {
		return false
	}
	return pastOf(st, st.deps[b])[a]
}

// Concurrent reports whether two placed entries are neither equal nor in each
// other's causal past: they were made by different admitting nodes without
// seeing each other.
func Concurrent(st *State, a, b string) bool {
	if st == nil || a == "" || b == "" || a == b {
		return false
	}
	if _, ok := st.idx[a]; !ok {
		return false
	}
	if _, ok := st.idx[b]; !ok {
		return false
	}
	return !IsAncestor(st, a, b) && !IsAncestor(st, b, a)
}

// CausalPastIter walks the causal past of one entry, sorted by hash.
type CausalPastIter struct {
	items []string
	i     int
}

// Next returns the next entry hash and whether one is left.
func (it *CausalPastIter) Next() (string, bool) {
	if it == nil || it.i >= len(it.items) {
		return "", false
	}
	x := it.items[it.i]
	it.i++
	return x, true
}

// Done reports whether the walk is exhausted.
func (it *CausalPastIter) Done() bool {
	return it == nil || it.i >= len(it.items)
}

// CausalPast returns an iterator over the causal past of h, sorted.
func CausalPast(st *State, h string) *CausalPastIter {
	var items []string
	if st != nil {
		for x := range st.ancIdx[h] {
			items = append(items, x)
		}
	}
	sort.Strings(items)
	return &CausalPastIter{items: items}
}

// Ancestors returns the sorted causal past of an entry.
func Ancestors(st *State, h string) []string {
	it := CausalPast(st, h)
	var out []string
	for {
		x, ok := it.Next()
		if !ok {
			break
		}
		out = append(out, x)
	}
	return out
}

// factKey names one tracked fact. kind is principal, credential, node, quorum,
// rank, guardians, sheet or frozen; id is the fact's key, empty for the whole
// state facts (quorum, sheet).
type factKey struct {
	kind string
	id   string
}

// factVal is one change of a fact: the entry that changed it, the fold position
// after that entry and the value it took.
type factVal struct {
	Entry string
	Pos   uint64
	Val   any
}

type factHistory map[factKey][]factVal

func copyStrings(in []string) []string {
	if in == nil {
		return nil
	}
	return append([]string(nil), in...)
}

// snapshotFacts reads every fact the View can answer from st.
func snapshotFacts(st *State) map[factKey]any {
	m := map[factKey]any{}
	if st == nil {
		return m
	}
	for id, p := range st.Principals {
		if p != nil {
			c := *p
			m[factKey{"principal", id}] = &c
		}
	}
	for id, c := range st.Credentials {
		if c != nil {
			cc := *c
			m[factKey{"credential", id}] = &cc
		}
	}
	for id, n := range st.Nodes {
		if n != nil {
			nc := *n
			m[factKey{"node", id}] = &nc
		}
	}
	m[factKey{"quorum", ""}] = copyStrings(st.Quorum)
	m[factKey{"sheet", ""}] = st.Sheet.Generation
	for id, r := range st.Ranks {
		m[factKey{"rank", id}] = r
	}
	for id, g := range st.GuardianLinks {
		m[factKey{"guardians", id}] = copyStrings(g)
	}
	for id, f := range st.Frozen {
		if f != nil {
			ff := *f
			m[factKey{"frozen", id}] = &ff
		}
	}
	return m
}

// recordFacts diffs two snapshots and appends one change per fact that differs,
// attributed to the entry that was applied between them.
func recordFacts(st *State, before, after map[factKey]any, hash string, pos uint64) {
	if st == nil || len(before) == 0 && len(after) == 0 {
		return
	}
	h := st.side.facts
	if h == nil {
		h = factHistory{}
		st.side.facts = h
	}
	for k, av := range after {
		bv, ok := before[k]
		if ok && reflect.DeepEqual(bv, av) {
			continue
		}
		h[k] = append(h[k], factVal{Entry: hash, Pos: pos, Val: av})
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			h[k] = append(h[k], factVal{Entry: hash, Pos: pos, Val: nil})
		}
	}
}

// factAt returns the value of a fact as it held in the causal past, and the
// entry that last changed it there.
func (v *View) factAt(k factKey) (any, string, bool) {
	if v == nil || v.st == nil {
		return nil, "", false
	}
	h := v.st.side.facts
	if h == nil {
		// A state that never went through Apply is read as it stands.
		return snapshotFacts(v.st)[k], "", true
	}
	var best *factVal
	for i := range h[k] {
		f := h[k][i]
		if !v.InPast(f.Entry) {
			continue
		}
		if best == nil || f.Pos > best.Pos {
			g := f
			best = &g
		}
	}
	if best == nil {
		return nil, "", false
	}
	return best.Val, best.Entry, true
}

func (v *View) fact(k factKey) (any, bool) {
	val, _, ok := v.factAt(k)
	return val, ok
}

// View is a read-only view of the facts that held at an entry's admitted
// parents. It never copies the state: every answer is the value a fact took at
// the last change that is in the entry's causal past.
type View struct {
	st   *State
	past map[string]bool
	pos  uint64
}

// AtParents returns the view of the facts that held at e's admitted parents:
// its Parents and admission parents, or, for a self-admitted entry, the heads
// of its first covering quorum checkpoint. It returns nil while those parents
// are not known, which holds the entry (never applied early).
func AtParents(st *State, e entry.Entry) *View {
	if st == nil {
		return nil
	}
	deps := depsOf(e)
	if selfAdmitted(e) {
		heads, ok := coveringHeads(st, e)
		if !ok || len(heads) == 0 {
			return nil
		}
		for _, h := range heads {
			if _, known := st.idx[h]; !known {
				return nil
			}
		}
		deps = heads
	}
	past := pastOf(st, deps)
	pos := uint64(0)
	for d := range past {
		if p, ok := st.pos[d]; ok && p > pos {
			pos = p
		}
	}
	return &View{st: st, past: past, pos: pos}
}

// State returns the state the view reads. Callers must not modify it.
func (v *View) State() *State {
	if v == nil {
		return nil
	}
	return v.st
}

// Position returns the fold position of the view: the position after the latest
// entry in the causal past.
func (v *View) Position() uint64 {
	if v == nil {
		return 0
	}
	return v.pos
}

// InPast reports whether an entry is in the view's causal past.
func (v *View) InPast(h string) bool {
	if v == nil || h == "" {
		return false
	}
	return v.past[h]
}

// Principal returns the principal as it held at the view, if it existed there.
func (v *View) Principal(id string) (*Principal, bool) {
	val, ok := v.fact(factKey{"principal", id})
	if !ok {
		return nil, false
	}
	p, _ := val.(*Principal)
	return p, p != nil
}

// Credential returns the credential as it held at the view, if it existed there.
func (v *View) Credential(id string) (*Credential, bool) {
	val, ok := v.fact(factKey{"credential", id})
	if !ok {
		return nil, false
	}
	c, _ := val.(*Credential)
	return c, c != nil
}

// CredentialStatus returns the credential's status at the view, or "" when the
// credential did not exist there.
func (v *View) CredentialStatus(id string) string {
	c, ok := v.Credential(id)
	if !ok {
		return ""
	}
	return c.Status
}

// Node returns the node record as it held at the view.
func (v *View) Node(key string) (*Node, bool) {
	val, ok := v.fact(factKey{"node", key})
	if !ok {
		return nil, false
	}
	n, _ := val.(*Node)
	return n, n != nil
}

// NodeStatus returns the node's status at the view: empty for an active node,
// and ok false when the node did not exist there.
func (v *View) NodeStatus(key string) (string, bool) {
	n, ok := v.Node(key)
	if !ok {
		return "", false
	}
	return n.Status, true
}

// Rank returns the principal's rank at the view.
func (v *View) Rank(principal string) (string, bool) {
	val, ok := v.fact(factKey{"rank", principal})
	if !ok {
		return "", false
	}
	r, _ := val.(string)
	return r, true
}

// Quorum returns the quorum set as it held at the view.
func (v *View) Quorum() []string {
	val, ok := v.fact(factKey{"quorum", ""})
	if !ok {
		return nil
	}
	q, _ := val.([]string)
	return q
}

// SheetGeneration returns the active sheet generation at the view.
func (v *View) SheetGeneration() (uint32, bool) {
	val, ok := v.fact(factKey{"sheet", ""})
	if !ok {
		return 0, false
	}
	g, _ := val.(uint32)
	return g, true
}

// Guardians returns the guardian links of a principal at the view.
func (v *View) Guardians(principal string) []string {
	val, ok := v.fact(factKey{"guardians", principal})
	if !ok {
		return nil
	}
	g, _ := val.([]string)
	return g
}

// Frozen returns the freeze on a signer as it held at the view.
func (v *View) Frozen(kind, id string) (*Freeze, bool) {
	val, ok := v.fact(factKey{"frozen", kind + "/" + id})
	if !ok {
		return nil, false
	}
	f, _ := val.(*Freeze)
	return f, f != nil
}

// admissionCheck is one rule run against the causal view before the verifier.
type admissionCheck func(v *View, st *State, e entry.Entry) error

var (
	acMu   sync.Mutex
	checks []admissionCheck
)

// RegisterAdmissionCheck adds a causal admission rule. Checks run in
// registration order, after the node-status checks and before
// Verifier.Authorize, so a later slice never edits fold.go (G3-22 registers the
// causal retirement rule through it).
//
// A check can only refuse an entry, never admit one, so registering more checks
// only removes power. Register at init time.
func RegisterAdmissionCheck(fn func(v *View, st *State, e entry.Entry) error) {
	if fn == nil {
		return
	}
	acMu.Lock()
	checks = append(checks, fn)
	acMu.Unlock()
}

// AdmissionCheckCount returns how many admission checks are registered.
func AdmissionCheckCount() int {
	acMu.Lock()
	defer acMu.Unlock()
	return len(checks)
}

func runAdmissionChecks(v *View, st *State, e entry.Entry) error {
	acMu.Lock()
	list := append([]admissionCheck(nil), checks...)
	acMu.Unlock()
	for _, fn := range list {
		if err := fn(v, st, e); err != nil {
			return err
		}
	}
	return nil
}

// The apply context carries the view to the kind functions. It is a State
// field (G3-FX12): the fold is single threaded per Folder and reads no clock.

func setApplyView(st *State, v *View) {
	if st == nil {
		return
	}
	st.side.ctxView = v
}

func clearApplyView(st *State) {
	if st == nil {
		return
	}
	st.side.ctxView = nil
}

// CurrentView returns the view of the entry being applied into st, or nil
// outside an apply. Kind functions use it for the causal check.
func CurrentView(st *State) *View {
	if st == nil {
		return nil
	}
	return st.side.ctxView
}

// held reports whether an entry must wait: a self-admitted entry with no
// known covering quorum checkpoint is never applied early (plan 4.4).
func (f *Folder) held(e entry.Entry) bool {
	if replaceHeld(f.st, f.replace, e) {
		return true // G3-24: removals wait for an independent covering checkpoint
	}
	if !selfAdmitted(e) {
		return false
	}
	if f.cover == nil {
		return true
	}
	heads, ok := f.cover(e)
	return !ok || len(heads) == 0
}

// SetCoverHook installs the covering-checkpoint hook: fn returns the heads of
// the first quorum checkpoint covering an entry. G3-08's CheckpointSource
// option calls it; nil restores "not yet covered". Call it before adding
// entries: a hook installed later takes effect on the next Add.
func (f *Folder) SetCoverHook(fn func(e entry.Entry) (heads []string, ok bool)) {
	f.cover = fn
	bindCover(f.st, fn)
}

// SetReplaceSource gives the Folder the checkpoint data node.replace
// evaluates its removals on (G3-24). Call it before adding entries, like
// SetCoverHook.
func (f *Folder) SetReplaceSource(src ReplaceSource) {
	f.replace = src
	bindReplace(f.st, src)
}

// requireCovered refuses a self-admitted entry that has no view yet.
func requireCovered(e entry.Entry, v *View) error {
	if !selfAdmitted(e) {
		return nil
	}
	if v == nil {
		return fmt.Errorf("%w: the entry waits for its first covering quorum checkpoint", ErrNotCovered)
	}
	return nil
}
