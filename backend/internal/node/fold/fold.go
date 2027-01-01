// Package fold is the pure fold of the authority log (plan 4.4). Entries are
// applied in topological order over their parents, ties broken by entry hash,
// and each entry is authorized against the facts that held at its admitted
// parents (the causal view, G3-02). The package reads no clock, starts no
// goroutine and touches no storage. Signatures are checked by an injected
// Verifier; checkpoint data reaches the fold only through the per-Folder
// covering-checkpoint hook (fold.CheckpointSource, G3-08).
package fold

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// Errors of Apply, Fold and Folder. Compare with errors.Is.
var (
	ErrSecondRoot     = errors.New("fold: only the genesis entry may be a root, and only once")
	ErrNoGenesis      = errors.New("fold: no genesis applied yet")
	ErrUnknownKind    = errors.New("fold: unknown entry kind")
	ErrUnknownParent  = errors.New("fold: entry cites an unknown parent")
	ErrWrongHousehold = errors.New("fold: entry belongs to another household")
	ErrNotAuthorized  = errors.New("fold: author is not allowed to make this change")
	ErrNotInGate2     = errors.New("fold: multi-user change not available in Gate 2")
	ErrInvalidBody    = errors.New("fold: invalid entry body")
	ErrConflict       = errors.New("fold: conflicts with the current state")
	ErrAlreadyApplied = errors.New("fold: entry already folded")
	ErrMissingParents = errors.New("fold: some entries wait for parents that never arrived")
	// ErrAdmittedByRetiredNode refuses an entry whose admission block names a
	// node key that a node.reenrol has retired (G2-29): a restored or stolen
	// old key can no longer admit anything.
	ErrAdmittedByRetiredNode = errors.New("fold: entry admitted by a retired node")
	// ErrAdmittedByQuarantinedNode refuses an entry whose admission block
	// names a quarantined node (G2-25). Quarantine is a status in fold order:
	// an entry admitted while it held stays refused for good, also after
	// node.unquarantine and after a rebuild. Nothing applies it retroactively.
	ErrAdmittedByQuarantinedNode = errors.New("fold: entry admitted by a quarantined node")
	errNoVerifier                = errors.New("fold: no verifier")
)

// Verifier checks the signatures of an entry against the state (for example a
// passkey assertion by the signer's credential). Tests inject fakes; the
// production verifier is wired by a later slice.
type Verifier interface {
	Authorize(st *State, e entry.Entry) error
}

// Event kinds raised by the core kinds.
const (
	EventGenesis          = "genesis.applied"
	EventPrincipalCreated = "principal.created"
	EventNodeEnrolled     = "node.enrolled"
	// EventSoloApplied is the notice that a change which would be pending for
	// approval took effect at once because no eligible approver exists (solo).
	EventSoloApplied = "notice.solo_applied"
)

// Event is something a fold step reports, for notices and for callers that
// need the fold position of an entry. It never carries a secret.
type Event struct {
	Kind      string `json:"kind"`
	Entry     string `json:"entry"`     // entry hash
	Principal string `json:"principal"` // author principal, if any
	Subject   string `json:"subject"`   // what the change is about
	Device    string `json:"device"`
	Pos       uint64 `json:"pos"` // fold position after this entry
}

// kindFunc applies one entry kind. It must check everything before changing
// anything: on error the state is unchanged. A kind that needs the causal view
// reads it with CurrentView(st).
type kindFunc func(st *State, e entry.Entry, hash string) ([]Event, error)

var kinds = map[string]kindFunc{}

// registerKind adds an entry kind. Each kind file calls it from init.
func registerKind(kind string, f kindFunc) {
	if _, dup := kinds[kind]; dup {
		panic("fold: kind registered twice: " + kind)
	}
	kinds[kind] = f
}

// depsOf returns the entry's parents: its Parents and its admission parents,
// sorted and without repeats.
func depsOf(e entry.Entry) []string {
	set := map[string]bool{}
	for _, p := range e.Parents {
		set[p] = true
	}
	if e.Admission != nil {
		for _, p := range e.Admission.Parents {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Apply folds one entry into st. Its parents must already be folded. On
// success it returns the entry's events, each carrying the position after the
// entry (st.Applied). On refusal it returns the error, leaves the state proper
// unchanged and records the entry as rejected, so that its children can still
// be placed.
func Apply(st *State, e entry.Entry, v Verifier) ([]Event, error) {
	hash, err := entry.Hash(e)
	if err != nil {
		return nil, err
	}
	if _, done := st.idx[hash]; done {
		return nil, ErrAlreadyApplied
	}
	if e.Kind != kindGenesis && st.Genesis == "" {
		return nil, ErrNoGenesis
	}
	deps := depsOf(e)
	for _, p := range deps {
		if _, ok := st.idx[p]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownParent, p)
		}
	}
	// The causal view: the facts that held at the entry's admitted parents.
	before := snapshotFacts(st)
	view := AtParents(st, e)
	setApplyView(st, view)
	events, err := applyChecked(st, e, hash, deps, v, view)
	clearApplyView(st)
	if err == nil {
		recordFacts(st, before, snapshotFacts(st), hash, st.Applied+1)
	}
	st.deps[hash] = deps
	st.idx[hash] = len(st.idx)
	if st.ancIdx == nil {
		st.ancIdx = map[string]map[string]bool{}
	}
	st.ancIdx[hash] = pastOf(st, deps)
	if err != nil {
		st.Rejected[hash] = err.Error()
		return nil, err
	}
	st.Applied++
	st.pos[hash] = st.Applied
	for i := range events {
		events[i].Entry = hash
		events[i].Pos = st.Applied
	}
	return events, nil
}

func applyChecked(st *State, e entry.Entry, hash string, deps []string, v Verifier, view *View) ([]Event, error) {
	if v == nil {
		return nil, errNoVerifier
	}
	f, ok := kinds[e.Kind]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, e.Kind)
	}
	if e.Kind == kindGenesis {
		if st.Genesis != "" || len(deps) != 0 {
			return nil, ErrSecondRoot
		}
	} else {
		if len(deps) == 0 {
			return nil, ErrSecondRoot
		}
		if st.Genesis == "" {
			return nil, ErrNoGenesis
		}
		if e.Household != st.Household {
			return nil, ErrWrongHousehold
		}
	}
	// causal retirement: see G3-22 (ruled)
	if e.Admission != nil {
		if n := st.Nodes[e.Admission.Node]; n != nil {
			switch n.Status {
			case NodeRetired:
				return nil, fmt.Errorf("%w: %s", ErrAdmittedByRetiredNode, e.Admission.Node)
			case NodeQuarantined:
				return nil, fmt.Errorf("%w: %s", ErrAdmittedByQuarantinedNode, e.Admission.Node)
			}
		}
	}
	if err := requireCovered(e, view); err != nil {
		return nil, err
	}
	if err := runAdmissionChecks(view, st, e); err != nil {
		return nil, err
	}
	// A Gate 2 verifier keeps its sequential check and must additionally pass
	// the causal check: both must allow, which can only refuse more.
	if err := v.Authorize(st, e); err != nil {
		return nil, err
	}
	if cv, ok := v.(CausalVerifier); ok {
		if err := cv.AuthorizeAt(view, st, e); err != nil {
			return nil, err
		}
	}
	events, err := f(st, e, hash)
	if err != nil {
		return nil, err
	}
	for _, after := range afterKinds[e.Kind] { // G3-41b post-apply hooks
		events = append(events, after(st, e, hash)...)
	}
	return events, nil
}

// afterKinds are post-apply hooks: they run, in registration order, after a
// kind function applied an entry, on the same state, and add events. They
// cannot refuse the entry. Registration order does not depend on file order
// the way wrapKind does (G3-41b).
var afterKinds = map[string][]func(st *State, e entry.Entry, hash string) []Event{}

func registerAfterKind(kind string, f func(st *State, e entry.Entry, hash string) []Event) {
	afterKinds[kind] = append(afterKinds[kind], f)
}

// Folder folds entries as they arrive. An entry whose parents are not all
// known waits and is never applied early; so does a self-admitted entry with no
// covering quorum checkpoint yet. The result never depends on the arrival
// order: entries are folded in topological order with ties broken by entry
// hash, and when a late entry belongs before entries already folded the state
// is rebuilt from genesis.
type Folder struct {
	v       Verifier
	known   map[string]entry.Entry // every entry received
	order   []string               // fold order of the entries placed in st
	st      *State
	waiting int
	cover   coverFunc        // covering-checkpoint hook (nil: not yet covered); see causal.go
	replace ReplaceSource    // node.replace checkpoint data (G3-24); see replace.go
	src     CheckpointSource // checkpoint chains (G3-08, G3-FX11); see admission_view.go
}

// NewFolder returns an empty Folder using v to check signatures.
func NewFolder(v Verifier) *Folder {
	return &Folder{v: v, known: map[string]entry.Entry{}, st: NewState()}
}

// State returns the current state. Callers must not modify it.
func (f *Folder) State() *State { return f.st }

// Pos returns the number of entries applied.
func (f *Folder) Pos() uint64 { return f.st.Applied }

// PosOf returns the fold position after an applied entry.
func (f *Folder) PosOf(hash string) (uint64, bool) { return f.st.PosOf(hash) }

// Waiting returns how many received entries wait for a parent or for a cover.
func (f *Folder) Waiting() int { return f.waiting }

// foldable returns the entries that may be placed: everything except the
// self-admitted entries still waiting for their covering checkpoint, the
// node.replace entries still waiting for an independent cover (G3-24) and the
// entries in hold.
func (f *Folder) foldable(hold map[string]bool) map[string]entry.Entry {
	out := make(map[string]entry.Entry, len(f.known))
	for h, e := range f.known {
		if hold[h] || f.held(e) {
			continue
		}
		out[h] = e
	}
	return out
}

// Add receives one entry and folds every entry that has become ready. It
// returns the events of the entries applied by this call. A refused entry is
// recorded in State().Rejected and is not an error of Add; Add fails only for
// an entry that cannot be hashed. Adding a known entry again does nothing.
func (f *Folder) Add(e entry.Entry) ([]Event, error) {
	hash, err := entry.Hash(e)
	if err != nil {
		return nil, err
	}
	if _, dup := f.known[hash]; dup {
		return nil, nil
	}
	f.known[hash] = e
	// hold collects node.replace entries found waiting for an independent
	// cover once their parents are placed (G3-24); the fold then restarts
	// without them, which keeps everything placed so far a prefix.
	hold := map[string]bool{}
	var events []Event
	for {
		order, _ := canonicalOrder(f.foldable(hold))
		f.waiting = len(f.known) - len(order)
		start := len(f.order)
		var old map[string]bool
		if !isPrefix(f.order, order) {
			// A late entry sorts before folded ones: refold from genesis. The
			// events returned are those of the entries new to the fold.
			old = make(map[string]bool, len(f.order))
			for _, x := range f.order {
				old[x] = true
			}
			bindCover(f.st, nil)
			bindReplace(f.st, nil)
			f.st = NewState()
			bindCover(f.st, f.cover)
			bindReplace(f.st, f.replace)
			bindCheckpointSource(f.st, f.CheckpointSource()) // G3-FX9
			f.order = nil
			start = 0
		}
		restart := false
		for _, x := range order[start:] {
			if replaceHeld(f.st, f.replace, f.known[x]) {
				hold[x] = true
				restart = true
				break
			}
			ev, _ := Apply(f.st, f.known[x], f.v)
			f.order = append(f.order, x)
			if old == nil || !old[x] {
				events = append(events, ev...)
			}
		}
		if !restart {
			return events, nil
		}
	}
}

// Rebuild folds every received entry again from an empty state and returns
// the result, leaving the Folder unchanged.
func (f *Folder) Rebuild() *State {
	order, _ := canonicalOrder(f.foldable(nil))
	st := NewState()
	bindCover(st, f.cover)
	defer bindCover(st, nil)
	bindReplace(st, f.replace)
	defer bindReplace(st, nil)
	bindCheckpointSource(st, f.CheckpointSource()) // G3-FX9
	for _, x := range order {
		_, _ = Apply(st, f.known[x], f.v)
	}
	return st
}

func isPrefix(a, b []string) bool {
	if len(a) > len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// canonicalOrder returns the fold order of every entry whose ancestors are all
// known (Kahn's algorithm, smallest hash first among the ready entries) and the
// number of entries left waiting.
func canonicalOrder(known map[string]entry.Entry) ([]string, int) {
	missing := map[string]int{}
	children := map[string][]string{}
	var ready []string
	for h, e := range known {
		n := 0
		for _, p := range depsOf(e) {
			n++
			children[p] = append(children[p], h)
		}
		missing[h] = n
		if n == 0 {
			ready = append(ready, h)
		}
	}
	var order []string
	for len(ready) > 0 {
		sort.Strings(ready)
		x := ready[0]
		ready = ready[1:]
		order = append(order, x)
		for _, c := range children[x] {
			missing[c]--
			if missing[c] == 0 {
				ready = append(ready, c)
			}
		}
	}
	return order, len(known) - len(order)
}

// Fold folds entries from an empty state, in any input order. Entries whose
// parents are missing are not applied; Fold then returns the state with
// ErrMissingParents.
func Fold(entries []entry.Entry, v Verifier) (*State, error) {
	f := NewFolder(v)
	for _, e := range entries {
		if _, err := f.Add(e); err != nil {
			return nil, err
		}
	}
	if f.Waiting() > 0 {
		return f.st, fmt.Errorf("%w: %d entries", ErrMissingParents, f.Waiting())
	}
	return f.st, nil
}
