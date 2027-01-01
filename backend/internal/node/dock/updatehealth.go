package dock

import (
	"errors"
	"sort"
	"strings"
	"sync"
)

// This file is the post-update health gate for the agent dock (G11-11).
// AfterUpdate is the entry point the next slice mounts on the dock restart and
// self-update path: it runs the health checks, flags the dock broken on any
// failure and offers Rollback or Pin. Nothing here starts a process, opens a
// socket or reads a home directory; the previous version is restored through an
// injected VersionStore. Capabilities reported by a new version stay pending
// and denied until a signed admin approves them (default deny, O6).

const VersionMaxIDLen = 64
const VersionMaxDigestLen = 128

// Version names one build of a docked agent.
type Version struct {
	ID     string
	Digest string
}

func (v Version) Valid() bool {
	id := strings.TrimSpace(v.ID)
	dg := strings.TrimSpace(v.Digest)
	if id == "" || dg == "" {
		return false
	}
	if len(id) > VersionMaxIDLen || len(dg) > VersionMaxDigestLen {
		return false
	}
	return true
}

func (v Version) Empty() bool {
	return strings.TrimSpace(v.ID) == "" && strings.TrimSpace(v.Digest) == ""
}

func (v Version) ChangedFrom(prev Version) bool {
	return strings.TrimSpace(v.ID) != strings.TrimSpace(prev.ID) ||
		strings.TrimSpace(v.Digest) != strings.TrimSpace(prev.Digest)
}

func (v Version) String() string {
	id := strings.TrimSpace(v.ID)
	if id == "" {
		return "[none]"
	}
	return id
}

// The four health checks that must pass after a version change or a restart.
const (
	CheckProbe    = "probe"
	CheckHook     = "hook_answering"
	CheckProvider = "provider_swarm"
	CheckNativeUI = "native_ui_loopback"
)

func RequiredChecks() []string {
	return []string{CheckProbe, CheckHook, CheckProvider, CheckNativeUI}
}

func KnownCheck(name string) bool {
	switch name {
	case CheckProbe, CheckHook, CheckProvider, CheckNativeUI:
		return true
	}
	return false
}

// CheckResult is one health check. Reason is a short operator-facing line and
// must never carry a token, a key or a message body.
type CheckResult struct {
	Name   string
	OK     bool
	Reason string
}

// UpdateHealth is the health report collected after an update or a restart.
type UpdateHealth struct {
	Checks   []CheckResult
	Reported []string
	Approved []string
}

func (h UpdateHealth) Failed() []CheckResult {
	var out []CheckResult
	for _, c := range h.Checks {
		if !c.OK {
			out = append(out, c)
		}
	}
	return out
}

func (h UpdateHealth) UnknownChecks() []string {
	var out []string
	for _, c := range h.Checks {
		if !KnownCheck(c.Name) {
			out = append(out, c.Name)
		}
	}
	return sortedUniqueNames(out)
}

func (h UpdateHealth) MissingChecks() []string {
	have := map[string]bool{}
	for _, c := range h.Checks {
		have[c.Name] = true
	}
	var out []string
	for _, name := range RequiredChecks() {
		if !have[name] {
			out = append(out, name)
		}
	}
	return out
}

func (h UpdateHealth) Passed() bool {
	return len(h.Failed()) == 0 && len(h.MissingChecks()) == 0 && len(h.UnknownChecks()) == 0
}

// PendingCapabilities are the capabilities the new version reports that were
// not approved before the update. They stay denied until a signed admin acts.
func (h UpdateHealth) PendingCapabilities() []string {
	approved := map[string]bool{}
	for _, c := range h.Approved {
		approved[c] = true
	}
	var out []string
	for _, c := range h.Reported {
		if approved[c] {
			continue
		}
		out = append(out, c)
	}
	return sortedUniqueNames(out)
}

func sortedUniqueNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// The remedies offered when the health check fails.
const (
	RemedyNone     = "none"
	RemedyRollback = "rollback"
	RemedyPin      = "pin"
)

// Outcome is what the dock does after an update or a restart.
type Outcome struct {
	Version         Version
	Previous        Version
	Changed         bool
	Healthy         bool
	Broken          bool
	Failed          []CheckResult
	Missing         []string
	Unknown         []string
	Remedy          string
	RollbackOffered bool
	PinOffered      bool
	Pending         []string
	Approved        []string
}

// AfterUpdate decides whether a version change or a restart leaves the dock
// usable. A failure of any required check, a missing check or an unknown check
// flags the dock broken. Rollback is offered only when the version changed and
// a different previous version is kept locally; a restart on the same version
// has nothing to roll back to and is offered Pin only. New capabilities stay
// pending and denied.
func AfterUpdate(prev, cur Version, health UpdateHealth) Outcome {
	o := Outcome{
		Version:  cur,
		Previous: prev,
		Changed:  cur.ChangedFrom(prev),
	}
	o.Unknown = health.UnknownChecks()
	o.Missing = health.MissingChecks()
	o.Failed = health.Failed()
	o.Healthy = len(o.Failed) == 0 && len(o.Missing) == 0 && len(o.Unknown) == 0
	o.Broken = !o.Healthy
	o.Approved = append([]string(nil), health.Approved...)
	if o.Changed {
		o.Pending = health.PendingCapabilities()
	}
	switch {
	case o.Broken && o.Changed && prev.Valid():
		o.Remedy = RemedyRollback
		o.RollbackOffered = true
		o.PinOffered = true
	case o.Broken:
		o.Remedy = RemedyPin
		o.PinOffered = true
	default:
		o.Remedy = RemedyNone
	}
	return o
}

var (
	ErrNoVersionStore         = errors.New("dock: no version store is installed")
	ErrBadVersion             = errors.New("dock: the version is incomplete")
	ErrNoPreviousVersion      = errors.New("dock: no previous version is kept locally")
	ErrNotBroken              = errors.New("dock: the dock is not flagged broken")
	ErrAlreadyPinned          = errors.New("dock: the current version is already pinned")
	ErrNotPinned              = errors.New("dock: no version is pinned")
	ErrUnknownCapability      = errors.New("dock: the capability is not pending")
	ErrAdminSignatureRequired = errors.New("dock: an admin signature is required")
	ErrDockBroken             = errors.New("dock: the dock is flagged broken and stays denied")
)

// VersionStore keeps the previous version locally so a rollback can restore it.
type VersionStore interface {
	Keep(v Version, blob []byte) error
	Load(v Version) ([]byte, bool)
	Drop(v Version) error
}

// MemoryVersionStore is an in-process VersionStore used by tests and by the
// node before the on-disk store lands.
type MemoryVersionStore struct {
	mu   sync.Mutex
	blob map[Version][]byte
}

func NewMemoryVersionStore() *MemoryVersionStore {
	return &MemoryVersionStore{blob: map[Version][]byte{}}
}

func (s *MemoryVersionStore) Keep(v Version, blob []byte) error {
	if !v.Valid() {
		return ErrBadVersion
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blob == nil {
		s.blob = map[Version][]byte{}
	}
	s.blob[v] = append([]byte(nil), blob...)
	return nil
}

func (s *MemoryVersionStore) Load(v Version) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blob[v]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), b...), true
}

func (s *MemoryVersionStore) Drop(v Version) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blob, v)
	return nil
}

func (s *MemoryVersionStore) Versions() []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Version
	for v := range s.blob {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// UpdateStatus is the projection of the dock after an update.
type UpdateStatus struct {
	Version  Version
	Previous Version
	Enabled  bool
	Broken   bool
	Pinned   bool
	Failed   []CheckResult
	Pending  []string
}

// UpdateGuard holds the dock state across an update, a rollback and a pin.
type UpdateGuard struct {
	mu       sync.Mutex
	store    VersionStore
	current  Version
	previous Version
	enabled  bool
	broken   bool
	failed   []CheckResult
	pinned   Version
	pending  map[string]bool
	approved map[string]bool
}

func NewUpdateGuard(store VersionStore) (*UpdateGuard, error) {
	if store == nil {
		return nil, ErrNoVersionStore
	}
	return &UpdateGuard{
		store:    store,
		enabled:  true,
		pending:  map[string]bool{},
		approved: map[string]bool{},
	}, nil
}

// Apply runs the health gate and records the result.
func (g *UpdateGuard) Apply(prev, cur Version, health UpdateHealth) (Outcome, error) {
	if !cur.Valid() {
		return Outcome{}, ErrBadVersion
	}
	out := AfterUpdate(prev, cur, health)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.previous = prev
	g.current = cur
	g.broken = out.Broken
	g.failed = append([]CheckResult(nil), out.Failed...)
	g.pending = map[string]bool{}
	for _, c := range out.Pending {
		g.pending[c] = true
	}
	g.approved = map[string]bool{}
	for _, c := range out.Approved {
		g.approved[c] = true
	}
	switch {
	case out.Broken:
		g.enabled = false
	case g.pinned.Valid() && !g.pinned.ChangedFrom(cur):
		g.enabled = false
	default:
		g.enabled = true
	}
	return out, nil
}

func (g *UpdateGuard) Current() Version {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current
}

func (g *UpdateGuard) Broken() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.broken
}

func (g *UpdateGuard) Enabled() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.enabled
}

func (g *UpdateGuard) Pinned() (Version, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.pinned.Valid() {
		return Version{}, false
	}
	return g.pinned, true
}

func (g *UpdateGuard) PendingCapabilities() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for c := range g.pending {
		out = append(out, c)
	}
	return sortedUniqueNames(out)
}

// CapabilityAllowed is default deny: a capability runs only when it was
// approved before the update and the dock is not broken.
func (g *UpdateGuard) CapabilityAllowed(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken || !g.enabled {
		return false
	}
	if g.pending[name] {
		return false
	}
	return g.approved[name]
}

// ApproveCapability lifts one pending capability. Only a signed admin may do
// it; nothing is approved by a timer, an agent or the server.
func (g *UpdateGuard) ApproveCapability(admin, capability string, signed bool) error {
	if admin == "" || !signed {
		return ErrAdminSignatureRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken {
		return ErrDockBroken
	}
	if !g.pending[capability] {
		return ErrUnknownCapability
	}
	delete(g.pending, capability)
	g.approved[capability] = true
	return nil
}

// Pin keeps the current version disabled until an admin unpins it and the dock
// is healthy again.
func (g *UpdateGuard) Pin() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.broken {
		return ErrNotBroken
	}
	if g.pinned.Valid() {
		return ErrAlreadyPinned
	}
	g.pinned = g.current
	g.enabled = false
	return nil
}

func (g *UpdateGuard) Unpin(admin string, signed bool) error {
	if admin == "" || !signed {
		return ErrAdminSignatureRequired
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.pinned.Valid() {
		return ErrNotPinned
	}
	g.pinned = Version{}
	g.enabled = false
	return nil
}

// Rollback restores the previous version kept locally through the store. It
// needs a broken dock and a previous version that differs from the current one.
func (g *UpdateGuard) Rollback() (Version, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.broken {
		return Version{}, ErrNotBroken
	}
	if !g.previous.Valid() || !g.previous.ChangedFrom(g.current) {
		return Version{}, ErrNoPreviousVersion
	}
	blob, ok := g.store.Load(g.previous)
	if !ok || len(blob) == 0 {
		return Version{}, ErrNoPreviousVersion
	}
	restored := g.previous
	g.current = restored
	g.previous = Version{}
	g.broken = false
	g.failed = nil
	g.enabled = true
	g.pending = map[string]bool{}
	return restored, nil
}

func (g *UpdateGuard) Status() UpdateStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	var pending []string
	for c := range g.pending {
		pending = append(pending, c)
	}
	return UpdateStatus{
		Version:  g.current,
		Previous: g.previous,
		Enabled:  g.enabled,
		Broken:   g.broken,
		Pinned:   g.pinned.Valid(),
		Failed:   append([]CheckResult(nil), g.failed...),
		Pending:  sortedUniqueNames(pending),
	}
}
