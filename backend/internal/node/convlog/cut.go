// Package convlog cut rules (G3-44): revoked sessions are cut per conversation,
// never by cross-log ancestry. A revocation for cause rotates every active
// epoch in every conversation the person is entitled to; each entitled node
// appends its rotation atomically with applying the revocation and refuses that
// session's entries from then on. A rotation carries a cut vector (the last
// signer_seq it has seen for that session); only that session's entries within
// the union of the cut vectors are valid; a node appends a rotation for a
// revocation only if it has not seen one for that conversation; the lowest
// entry_hash still picks the active epoch; entries that cite an authority head
// containing the revocation are also void; earlier messages stay.
package convlog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// KindRotate is the kind a cut rotation is recorded under.
const KindRotate = "epoch.rotate"

// Cut errors. Every refusal rule has its own sentinel so tests can name it.
var (
	// ErrCut reports an entry from a session the node has cut.
	ErrCut = errors.New("convlog: entry is cut by a revocation")
	// ErrVoidHead reports an entry that cites an authority head containing a
	// revocation.
	ErrVoidHead = errors.New("convlog: entry cites an authority head that contains a revocation")
	// ErrBadRevocation reports a revocation with no entry hash.
	ErrBadRevocation = errors.New("convlog: revocation has no entry hash")
)

// CutVector is the last signer_seq one node has seen for each session.
type CutVector map[string]uint64

// Clone returns a copy of the vector.
func (c CutVector) Clone() CutVector {
	out := make(CutVector, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

// Rotation is one node's cut for one revocation in one conversation. It is
// appended atomically with the revocation being recorded as applied for that
// node.
type Rotation struct {
	Kind         string    `json:"kind"`
	Conversation string    `json:"conversation"`
	Revocation   string    `json:"revocation"`
	Node         string    `json:"node"`
	Cut          CutVector `json:"cut"`
	EntryHash    string    `json:"entry_hash"`
}

// Hash returns the lower case hex hash of the rotation record. The EntryHash
// field is empty while the hash is computed and is not part of it.
func (r Rotation) Hash() (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("convlog: rotation hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Revocation is a revocation entry a node must cut for. All marks a revoke of
// every session of Principal. Head is the authority head the entry cites.
type Revocation struct {
	Hash      string
	Session   string
	Principal string
	All       bool
	Head      string
}

// SeenEntry records that a node has seen an entry from a session.
type SeenEntry struct {
	Conversation string
	Principal    string
	Session      string
	SignerSeq    uint64
}

// CutEntry is the part of a conversation entry the cut rules read.
type CutEntry struct {
	Conversation string
	Session      string
	SignerSeq    uint64
	Head         string
}

// CutSet is one node's cut state. It records, per entitled conversation, the
// rotations it has appended for each revocation, the sessions it refuses, and
// the authority heads it knows to contain a revocation.
type CutSet struct {
	mu       sync.Mutex
	node     string
	entitled map[string]bool
	seen     map[string]map[string]uint64
	who      map[string]string
	conv     map[string][]Rotation
	applied  map[string]map[string]bool
	refused  map[string]string
	heads    map[string]string
	fault    func(stage string) error
}

// NewCutSet returns an empty cut set for node.
func NewCutSet(node string) *CutSet {
	return &CutSet{
		node:     node,
		entitled: map[string]bool{},
		seen:     map[string]map[string]uint64{},
		who:      map[string]string{},
		conv:     map[string][]Rotation{},
		applied:  map[string]map[string]bool{},
		refused:  map[string]string{},
		heads:    map[string]string{},
	}
}

// Node returns the node this cut set belongs to.
func (c *CutSet) Node() string { return c.node }

// SetEntitled marks the conversations this node is entitled to.
func (c *CutSet) SetEntitled(conversations []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conv := range conversations {
		c.entitled[conv] = true
	}
}

// Note records that the node has seen an entry. It updates the last signer_seq
// for the session and the session's principal.
func (c *CutSet) Note(e SeenEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[e.Conversation] == nil {
		c.seen[e.Conversation] = map[string]uint64{}
	}
	if e.SignerSeq > c.seen[e.Conversation][e.Session] {
		c.seen[e.Conversation][e.Session] = e.SignerSeq
	}
	if e.Session != "" && e.Principal != "" {
		c.who[e.Session] = e.Principal
	}
}

// NoteHead records that authority head contains the revocation. Entries citing
// that head are void.
func (c *CutSet) NoteHead(head, revocation string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if head != "" {
		c.heads[head] = revocation
	}
}

// SetFault installs a fault hook for tests. It is called with a stage name
// before the rotation write and after it, inside OnRevocation. Returning an
// error aborts the whole transaction: nothing is visible.
func (c *CutSet) SetFault(fn func(stage string) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fault = fn
}

// OnRevocation appends, in the same transaction that records the revocation as
// applied for this node, an epoch.rotate for each entitled conversation without
// a rotation for this revocation, and refuses the revoked session(s) from then
// on. A session that only read still triggers rotation of every entitled
// epoch. Two calls for one revocation coalesce: a node appends at most one
// rotation per conversation.
func (c *CutSet) OnRevocation(rev Revocation, conversations []string) error {
	if rev.Hash == "" {
		return ErrBadRevocation
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	convs := append([]string(nil), conversations...)
	sort.Strings(convs)

	var (
		rots    []Rotation
		app     = map[string]bool{}
		refused = map[string]string{}
	)
	for _, conv := range convs {
		if !c.entitled[conv] {
			continue
		}
		if c.applied[rev.Hash][conv] {
			continue // coalesce: one rotation per node per conversation
		}
		if c.fault != nil {
			if err := c.fault("before-rotation"); err != nil {
				return err
			}
		}
		cut := CutVector{}
		for sess, seq := range c.seen[conv] {
			cut[sess] = seq
		}
		rot := Rotation{Kind: KindRotate, Conversation: conv, Revocation: rev.Hash, Node: c.node, Cut: cut}
		h, err := rot.Hash()
		if err != nil {
			return err
		}
		rot.EntryHash = h
		if c.fault != nil {
			if err := c.fault("after-rotation"); err != nil {
				return err
			}
		}
		rots = append(rots, rot)
		app[conv] = true
	}

	// Refusals: the revoked session, or every session of the principal when the
	// revocation is a revoke-all.
	for sess, prin := range c.who {
		if (rev.All && prin == rev.Principal) || sess == rev.Session {
			refused[sess] = rev.Hash
		}
	}
	if rev.Session != "" {
		refused[rev.Session] = rev.Hash
	}

	// Commit: the rotation appends and the applied markers land together, so a
	// crash between the two writes is impossible.
	for _, rot := range rots {
		c.conv[rot.Conversation] = append(c.conv[rot.Conversation], rot)
	}
	for conv := range app {
		if c.applied[rev.Hash] == nil {
			c.applied[rev.Hash] = map[string]bool{}
		}
		c.applied[rev.Hash][conv] = true
	}
	for sess, h := range refused {
		c.refused[sess] = h
	}
	if rev.Head != "" {
		c.heads[rev.Head] = rev.Hash
	}
	return nil
}

// Refuse marks a session as cut from now on. It records the revocation that cut
// the session when the cut set already knows one; otherwise the refusal carries
// no revocation and every entry from that session is refused. OnRevocation
// calls the same rule for every session a revocation covers, and a node
// rebuilding its refusal set from the authority state calls this too.
func (c *CutSet) Refuse(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refuseLocked(session, c.refused[session])
}

// refuseLocked records a refusal. The caller holds c.mu.
func (c *CutSet) refuseLocked(session, revocation string) {
	if session == "" {
		return
	}
	c.refused[session] = revocation
}

// OnSignOut records that a session signed out. Signing out is not a revocation:
// it never rotates an epoch and never refuses a session.
func (c *CutSet) OnSignOut(_ string) {}

// OnExpiry records that a session expired. Expiry is not a revocation: it never
// rotates an epoch and never refuses a session.
func (c *CutSet) OnExpiry(_ string) {}

// Rotations returns the rotations this node has appended for a conversation.
func (c *CutSet) Rotations(conversation string) []Rotation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Rotation(nil), c.conv[conversation]...)
}

// RotationFor returns this node's rotation for one revocation in a conversation.
func (c *CutSet) RotationFor(revocation, conversation string) (Rotation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.conv[conversation] {
		if r.Revocation == revocation {
			return r, true
		}
	}
	return Rotation{}, false
}

// Applied reports whether this node has recorded the revocation as applied for
// a conversation.
func (c *CutSet) Applied(revocation, conversation string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applied[revocation][conversation]
}

// Refused reports whether the session is cut, and by which revocation.
func (c *CutSet) Refused(session string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.refused[session]
	return h, ok
}

// CitesVoidHead reports whether an authority head contains a revocation.
func (c *CutSet) CitesVoidHead(head string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.heads[head]
	return h, ok
}

// Accept refuses an entry from a cut session whose signer_seq is beyond the
// cut vector, and any entry citing a void head. Entries within the cut vector
// are the ones already seen before the cut and stay valid.
func (c *CutSet) Accept(e CutEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.heads[e.Head]; ok && h != "" {
		return fmt.Errorf("%w: head cites %s", ErrVoidHead, h)
	}
	if rev, ok := c.refused[e.Session]; ok {
		lim, ok := c.cutLimit(rev, e.Conversation, e.Session)
		if !ok || e.SignerSeq > lim {
			return fmt.Errorf("%w: session %s", ErrCut, e.Session)
		}
	}
	return nil
}

// cutLimit returns the last signer_seq this node saw for a session in a
// conversation under a revocation. The caller holds c.mu.
func (c *CutSet) cutLimit(revocation, conversation, session string) (uint64, bool) {
	for _, r := range c.conv[conversation] {
		if r.Revocation == revocation {
			lim, ok := r.Cut[session]
			return lim, ok
		}
	}
	return 0, false
}

// Valid reports whether e is valid against a cut vector union. A session that
// is not cut is valid; a cut session is valid only while its signer_seq is
// within the union of the cut vectors.
func Valid(union CutVector, cut bool, e CutEntry) bool {
	if !cut {
		return true
	}
	lim, ok := union[e.Session]
	return ok && e.SignerSeq <= lim
}

// CutRegistry holds the rotations every node has made for the revocations it
// has seen, so the union of cut vectors and the active epoch can be computed
// across nodes. Two nodes' rotations for one revocation both count; the lowest
// entry_hash is the active epoch.
type CutRegistry struct {
	mu   sync.Mutex
	sets map[string]*CutSet
}

// NewCutRegistry returns an empty registry.
func NewCutRegistry() *CutRegistry {
	return &CutRegistry{sets: map[string]*CutSet{}}
}

// Set returns the cut set for node, creating it if needed.
func (r *CutRegistry) Set(node string) *CutSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sets[node] == nil {
		r.sets[node] = NewCutSet(node)
	}
	return r.sets[node]
}

// Nodes lists the nodes with a cut set, sorted.
func (r *CutRegistry) Nodes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nodesLocked()
}

// nodesLocked lists the nodes with a cut set, sorted. The caller holds r.mu.
func (r *CutRegistry) nodesLocked() []string {
	out := make([]string, 0, len(r.sets))
	for n := range r.sets {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Rotations returns every node's rotation for one revocation in a conversation,
// ordered by entry hash.
func (r *CutRegistry) Rotations(revocation, conversation string) []Rotation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotationsLocked(revocation, conversation)
}

// rotationsLocked is Rotations without taking r.mu. The caller holds r.mu.
func (r *CutRegistry) rotationsLocked(revocation, conversation string) []Rotation {
	var out []Rotation
	for _, n := range r.nodesLocked() {
		if rec, ok := r.sets[n].RotationFor(revocation, conversation); ok {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntryHash < out[j].EntryHash })
	return out
}

// Union returns the union of the cut vectors of all rotations for one
// revocation in a conversation: the highest last signer_seq seen per session.
func (r *CutRegistry) Union(revocation, conversation string) CutVector {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := CutVector{}
	for _, rec := range r.rotationsLocked(revocation, conversation) {
		for sess, seq := range rec.Cut {
			if seq > out[sess] {
				out[sess] = seq
			}
		}
	}
	return out
}

// ActiveRotation returns the rotation with the lowest entry_hash for one
// revocation in a conversation: the active epoch.
func (r *CutRegistry) ActiveRotation(revocation, conversation string) (Rotation, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rots := r.rotationsLocked(revocation, conversation)
	if len(rots) == 0 {
		return Rotation{}, false
	}
	return rots[0], true
}

// StateHash returns a lower case hex hash over every rotation in the registry,
// sorted, so two registries with the same rotations hash the same.
func (r *CutRegistry) StateHash() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []Rotation
	for _, n := range r.nodesLocked() {
		for _, conv := range r.sets[n].conversations() {
			all = append(all, r.sets[n].Rotations(conv)...)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].EntryHash < all[j].EntryHash })
	raw, err := json.Marshal(all)
	if err != nil {
		return "", fmt.Errorf("convlog: registry hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// conversations lists the conversations a cut set has seen, sorted.
func (c *CutSet) conversations() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.conv))
	for conv := range c.conv {
		out = append(out, conv)
	}
	sort.Strings(out)
	return out
}
