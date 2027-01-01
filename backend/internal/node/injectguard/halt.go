// Package injectguard: detection halt, quarantine and admin release.
//
// A detection halts the run for good: no further model call and no further
// tool call of that run. The content is quarantined encrypted locally and
// referenced by hash, and an incident goes to the audit journal without any
// plaintext. The only way back is a signed release from an admin of equal or
// higher rank for that exact incident. Nothing resumes on a timer, on elapsed
// time, on an agent decision or on a server decision, and a detection is never
// downgraded to a warning.
package injectguard

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/contentcrypto"
)

// Errors. Every refusal has its own error so a caller can tell them apart.
var (
	ErrNoRun        = errors.New("injectguard: the run is not known to the guard")
	ErrRunHalted    = errors.New("injectguard: the run is halted by a detection")
	ErrNoIncident   = errors.New("injectguard: no incident with that id")
	ErrNotAdmin     = errors.New("injectguard: the signer is not an admin of this household")
	ErrUnsigned     = errors.New("injectguard: the release is not signed")
	ErrBadSignature = errors.New("injectguard: the release signature does not verify")
	ErrRankTooLow   = errors.New("injectguard: the signer is not an admin of equal or higher rank")
	ErrWrongRun     = errors.New("injectguard: the release names a different run")
	ErrAlreadyUsed  = errors.New("injectguard: the release was already used")
	ErrReleased     = errors.New("injectguard: the incident is already released")
	ErrNoDetector   = errors.New("injectguard: no screening detector is wired; the guard denies by default")
	ErrGuardFault   = errors.New("injectguard: the injection guard failed and the run is halted")
	ErrBadConfig    = errors.New("injectguard: the guard configuration is not usable")
	ErrBadContent   = errors.New("injectguard: the content hash is not usable")
)

// Rank orders the people who may sign a release. A release needs a signer of
// equal or higher rank than the rank the incident asks for.
type Rank int

const (
	RankNone Rank = iota
	RankMember
	RankAdmin
	RankOwner
)

// ReleaseAction says what happens to the quarantined content when a release is
// accepted. There is no action that merely warns.
type ReleaseAction int

const (
	// ReleaseDiscard destroys the quarantined content and resumes the run
	// without it.
	ReleaseDiscard ReleaseAction = iota
	// ReleaseAllowOnce lets the run use that content exactly once.
	ReleaseAllowOnce
)

func (a ReleaseAction) String() string {
	switch a {
	case ReleaseDiscard:
		return "discard"
	case ReleaseAllowOnce:
		return "allow_once"
	default:
		return "unknown"
	}
}

// Admin is a person who may sign a release. An agent, a server or any other
// non-person principal is not an admin and can never sign one.
type Admin struct {
	Principal string
	Rank      Rank
	Pub       ed25519.PublicKey
}

// LayerList names the screening layers that ran. It is a plain list so the
// guard never has to reach into another package's screening types.
type LayerList []string

// LayerNames returns the layer names in a stable order.
func LayerNames(l LayerList) []string {
	names := make([]string, 0, len(l))
	for _, n := range l {
		names = append(names, string(n))
	}
	sort.Strings(names)
	return names
}

// Detection is what a screening pass reports. It carries no content and has no
// "warn only" outcome: a detection halts.
type Detection struct {
	Flagged bool
	RuleIDs []string
}

// Detector screens one piece of content. The node wires this to its screening
// pass; when no detector is wired the guard denies by default and halts.
type Detector func(content string, origin Origin, point Point, layers LayerList) (Detection, error)

// Clock stamps incidents. It is injected and is never used to decide anything:
// elapsed time never resumes a halted run.
type Clock func() int64

// Incident is the audit record of one detection. It never holds content.
type Incident struct {
	ID              string
	Seq             uint64
	RunID           string
	Point           Point
	Origin          Origin
	ContentHash     string
	RulePackVersion string
	Layers          LayerList
	RuleIDs         []string
	MinRank         Rank
	GuardFault      bool
	AtMs            int64
}

// Line renders the incident for the audit journal. It carries the screening
// point, the origin kind, the content hash, the rule pack version, the layer
// names and the rule ids, and never any plaintext.
func (i Incident) Line() string {
	ids := append([]string(nil), i.RuleIDs...)
	sort.Strings(ids)
	return fmt.Sprintf("injectguard incident=%s seq=%d run=%s point=%s origin=%s hash=%s pack=%s layers=%s rules=%s fault=%t at=%d",
		i.ID, i.Seq, i.RunID, string(i.Point), i.OriginKind(), i.ContentHash,
		i.RulePackVersion, strings.Join(LayerNames(i.Layers), ","), strings.Join(ids, ","), i.GuardFault, i.AtMs)
}

// OriginKind names where the content came from, without naming the content.
func (i Incident) OriginKind() string {
	if i.Origin.MarkedAsData() {
		return "data"
	}
	return "household"
}

// Quarantined is content held encrypted locally and referenced by hash.
type Quarantined struct {
	Hash   string
	Sealed []byte
	Nonce  [contentcrypto.NonceSize]byte
	AtMs   int64
}

// Store keeps quarantined content. Implementations hold ciphertext only.
type Store interface {
	Put(q Quarantined) error
	Get(hash string) (Quarantined, bool)
	Discard(hash string) bool
	Hashes() []string
}

// Journal receives incidents. Implementations must not write plaintext.
type Journal interface {
	Record(i Incident) error
	Incidents() []Incident
}

// MemoryStore is an in-process quarantine store used by tests and by the node
// until a durable sink is wired.
type MemoryStore struct {
	mu   sync.Mutex
	byID map[string]Quarantined
}

// NewMemoryStore returns an empty quarantine store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{byID: map[string]Quarantined{}} }

func (s *MemoryStore) Put(q Quarantined) error {
	if q.Hash == "" {
		return ErrBadContent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[q.Hash] = q
	return nil
}

func (s *MemoryStore) Get(hash string) (Quarantined, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, ok := s.byID[hash]
	return q, ok
}

func (s *MemoryStore) Discard(hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[hash]; !ok {
		return false
	}
	delete(s.byID, hash)
	return true
}

func (s *MemoryStore) Hashes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.byID))
	for h := range s.byID {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// MemoryJournal keeps incidents in process for tests and for the node until a
// durable audit sink is wired.
type MemoryJournal struct {
	mu        sync.Mutex
	incidents []Incident
}

// NewMemoryJournal returns an empty audit journal.
func NewMemoryJournal() *MemoryJournal { return &MemoryJournal{} }

func (j *MemoryJournal) Record(i Incident) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.incidents = append(j.incidents, i)
	return nil
}

func (j *MemoryJournal) Incidents() []Incident {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]Incident(nil), j.incidents...)
}

// Config builds a Guard.
type Config struct {
	RulePackVersion string
	Admins          []Admin
	Store           Store
	Journal         Journal
	Detector        Detector
	Clock           Clock
}

// Guard is the injection guard halt state for every run of this node.
type Guard struct {
	mu        sync.Mutex
	pack      string
	admins    map[string]Admin
	store     Store
	journal   Journal
	detector  Detector
	clock     Clock
	runs      map[string]*runState
	incidents map[string]Incident
	byHash    map[string][]string
	overrides map[string]TaskOverride
	seq       uint64
	incident  uint64
}

type runState struct {
	owner    string
	minRank  Rank
	halted   bool
	incident string
	allow    map[string]int
}

// TaskOverride is a per-task admin override. It is not a release: a task
// already halted by a detection still needs its own signed release.
type TaskOverride struct {
	Task      string
	Principal string
	Signed    bool
}

// NewGuard builds a guard. It refuses a configuration that would weaken the
// guard: no rule pack version, a duplicate admin, an admin without a key or a
// principal.
func NewGuard(cfg Config) (*Guard, error) {
	if strings.TrimSpace(cfg.RulePackVersion) == "" {
		return nil, fmt.Errorf("%w: a rule pack version is required", ErrBadConfig)
	}
	g := &Guard{
		pack:      cfg.RulePackVersion,
		admins:    map[string]Admin{},
		store:     cfg.Store,
		journal:   cfg.Journal,
		detector:  cfg.Detector,
		runs:      map[string]*runState{},
		incidents: map[string]Incident{},
		byHash:    map[string][]string{},
		overrides: map[string]TaskOverride{},
	}
	if g.store == nil {
		g.store = NewMemoryStore()
	}
	if g.journal == nil {
		g.journal = NewMemoryJournal()
	}
	if g.clock == nil {
		g.clock = counterClock()
	}
	for _, a := range cfg.Admins {
		if strings.TrimSpace(a.Principal) == "" {
			return nil, fmt.Errorf("%w: an admin needs a principal", ErrBadConfig)
		}
		if len(a.Pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: an admin needs an ed25519 public key", ErrBadConfig)
		}
		if _, dup := g.admins[a.Principal]; dup {
			return nil, fmt.Errorf("%w: two admins share a principal", ErrBadConfig)
		}
		g.admins[a.Principal] = a
	}
	return g, nil
}

func counterClock() Clock {
	var n int64
	return func() int64 {
		v := n
		n++
		return v
	}
}

// StartRun opens a run. The owner is the principal the run belongs to; when
// the owner is an admin, releases for that run need an admin of that rank or
// higher, and otherwise they need an admin.
func (g *Guard) StartRun(runID, owner string) error {
	if strings.TrimSpace(runID) == "" {
		return fmt.Errorf("%w: a run needs an id", ErrBadConfig)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.runs[runID]; ok {
		return fmt.Errorf("%w: the run is already open", ErrBadConfig)
	}
	need := RankAdmin
	if a, ok := g.admins[owner]; ok && a.Rank > need {
		need = a.Rank
	}
	g.runs[runID] = &runState{owner: owner, minRank: need, allow: map[string]int{}}
	return nil
}

// Screen runs the injection guard over content for a run. It returns
// ErrRunHalted when the run is already halted, so no further model call and no
// further tool call of that run can happen. A detection is never a warning.
func (g *Guard) Screen(runID, content string, origin Origin, point Point, layers LayerList) error {
	if !KnownPoint(point) {
		return fmt.Errorf("%w: %q is not a screening point", ErrBadConfig, string(point))
	}
	g.mu.Lock()
	run, ok := g.runs[runID]
	if !ok {
		g.mu.Unlock()
		return ErrNoRun
	}
	if run.halted {
		g.mu.Unlock()
		return fmt.Errorf("%w: incident %s", ErrRunHalted, run.incident)
	}
	hash := ContentHash(content)
	if n := run.allow[hash]; n > 0 {
		run.allow[hash] = n - 1
		g.store.Discard(hash)
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()

	det, err := g.screen(content, origin, point, layers)
	if err != nil {
		g.halt(runID, content, hash, origin, point, layers, nil, true)
		return fmt.Errorf("%w: %v", ErrGuardFault, err)
	}
	if !det.Flagged {
		return nil
	}
	inc := g.halt(runID, content, hash, origin, point, layers, det.RuleIDs, false)
	return fmt.Errorf("%w: incident %s", ErrRunHalted, inc.ID)
}

func (g *Guard) screen(content string, origin Origin, point Point, layers LayerList) (Detection, error) {
	if g.detector == nil {
		return Detection{}, ErrNoDetector
	}
	return g.detector(content, origin, point, layers)
}

func (g *Guard) halt(runID, content, hash string, origin Origin, point Point, layers LayerList, ruleIDs []string, fault bool) Incident {
	g.mu.Lock()
	defer g.mu.Unlock()
	run := g.runs[runID]
	g.seq++
	g.incident++
	inc := Incident{
		ID:              fmt.Sprintf("inj-%020d", g.incident),
		Seq:             g.seq,
		RunID:           runID,
		Point:           point,
		Origin:          origin,
		ContentHash:     hash,
		RulePackVersion: g.pack,
		Layers:          append(LayerList(nil), layers...),
		RuleIDs:         append([]string(nil), ruleIDs...),
		MinRank:         run.minRank,
		GuardFault:      fault,
		AtMs:            g.clock(),
	}
	q := Quarantined{Hash: hash, AtMs: inc.AtMs}
	if sealed, nonce, err := sealContent([]byte(content)); err == nil {
		q.Sealed = sealed
		q.Nonce = nonce
	}
	_ = g.store.Put(q)
	_ = g.journal.Record(inc)
	run.halted = true
	run.incident = inc.ID
	g.incidents[inc.ID] = inc
	g.byHash[hash] = append(g.byHash[hash], inc.ID)
	return inc
}

func sealContent(plaintext []byte) ([]byte, [contentcrypto.NonceSize]byte, error) {
	key := [contentcrypto.KeySize]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		return nil, [contentcrypto.NonceSize]byte{}, err
	}
	nonce := [contentcrypto.NonceSize]byte{}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, [contentcrypto.NonceSize]byte{}, err
	}
	sealed, err := contentcrypto.Seal(key, nonce, plaintext, nil)
	if err != nil {
		return nil, [contentcrypto.NonceSize]byte{}, err
	}
	return sealed, nonce, nil
}

// ReleaseRequest is a signed request to resume a halted run.
type ReleaseRequest struct {
	IncidentID string
	RunID      string
	Action     ReleaseAction
	Signer     string
	Sig        []byte
}

// ReleasePreimage is what the admin signs. It binds the incident, the run, the
// action and the signer, so a signature cannot be replayed elsewhere.
func ReleasePreimage(r ReleaseRequest) []byte {
	var b strings.Builder
	b.WriteString("skein-injectguard-release-v1\n")
	for _, part := range []string{r.IncidentID, r.RunID, r.Action.String(), r.Signer} {
		b.WriteString(fmt.Sprintf("%d:%s\n", len(part), part))
	}
	return []byte(b.String())
}

// Release verifies a signed release and resumes the run it names. Only an
// admin of equal or higher rank may sign, the signature must verify, and the
// release is for that incident only. Nothing else resumes a run.
func (g *Guard) Release(r ReleaseRequest) error {
	if strings.TrimSpace(r.IncidentID) == "" {
		return fmt.Errorf("%w: a release names an incident", ErrBadConfig)
	}
	if len(r.Sig) == 0 {
		return ErrUnsigned
	}
	g.mu.Lock()
	inc, ok := g.incidents[r.IncidentID]
	if !ok {
		g.mu.Unlock()
		return ErrNoIncident
	}
	admin, ok := g.admins[r.Signer]
	if !ok {
		g.mu.Unlock()
		return ErrNotAdmin
	}
	if admin.Rank < inc.MinRank {
		g.mu.Unlock()
		return ErrRankTooLow
	}
	run, ok := g.runs[inc.RunID]
	if !ok {
		g.mu.Unlock()
		return ErrNoRun
	}
	if r.RunID != "" && r.RunID != inc.RunID {
		g.mu.Unlock()
		return ErrWrongRun
	}
	if !run.halted {
		g.mu.Unlock()
		return ErrReleased
	}
	if run.incident != r.IncidentID {
		g.mu.Unlock()
		return fmt.Errorf("%w: the run is halted by incident %s", ErrWrongRun, run.incident)
	}
	g.mu.Unlock()

	if !ed25519.Verify(admin.Pub, ReleasePreimage(r), r.Sig) {
		return ErrBadSignature
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	run = g.runs[inc.RunID]
	if !run.halted || run.incident != r.IncidentID {
		return ErrReleased
	}
	switch r.Action {
	case ReleaseDiscard:
		g.store.Discard(inc.ContentHash)
	case ReleaseAllowOnce:
		run.allow[inc.ContentHash] = 1
	default:
		return fmt.Errorf("%w: unknown release action", ErrBadConfig)
	}
	run.halted = false
	run.incident = ""
	return nil
}

// Halted reports whether a run is halted by a detection, and by which incident.
func (g *Guard) Halted(runID string) (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	run, ok := g.runs[runID]
	if !ok {
		return false, ""
	}
	return run.halted, run.incident
}

// Incidents returns the audit journal.
func (g *Guard) Incidents() []Incident { return g.journal.Incidents() }

// Quarantined returns the content held for a hash, encrypted and referenced by
// hash only.
func (g *Guard) Quarantined(hash string) (Quarantined, bool) { return g.store.Get(hash) }

// RecordTaskOverride notes a per-task admin override. An override is not a
// release: a task already halted by a detection still needs its signed
// release, and an override never clears a halt.
func (g *Guard) RecordTaskOverride(taskID, principal string, signed bool) error {
	if strings.TrimSpace(taskID) == "" {
		return fmt.Errorf("%w: a task override names a task", ErrBadConfig)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.overrides[taskID] = TaskOverride{Task: taskID, Principal: principal, Signed: signed}
	return nil
}

// TaskOverride reports the override recorded for a task, if any.
func (g *Guard) TaskOverride(taskID string) (TaskOverride, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	o, ok := g.overrides[taskID]
	return o, ok
}

// ContentHash is the hash a quarantined item is referenced by.
func ContentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}
