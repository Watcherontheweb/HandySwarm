// Package policy holds the signed routing limits a node evaluates before it
// starts a job.
//
// It is pure logic. The signed settings arrive as a parsed Settings value from
// the caller; nothing here reads a clock, a socket, the fold or the store, and
// nothing here approves anything on a timer, by an agent or by the server.
// Caps only ever take power away: a cap closes when a spend would exceed its
// limit and stays closed until an admin signs to reopen it. Every unknown or
// empty value is refused.
//
// The routing slice mounts this package: its job admission path calls
// CloudRefusal, Tracker.Spend and MachineRefusal before a job starts.
package policy

import (
	"errors"
	"sync"
)

// Cloud modes named by the signed settings.
const (
	CloudOff           = "off"
	CloudListed        = "listed"
	CloudAllNotPrivate = "all_not_private"
)

// MinHour and MaxHour bound the local hour the caller supplies.
const (
	MinHour = 0
	MaxHour = 23
)

var (
	ErrCloudUnknown      = errors.New("policy: cloud mode is not a known mode")
	ErrCloudOff          = errors.New("policy: cloud is off")
	ErrCloudPrivate      = errors.New("policy: a private job never goes to the cloud")
	ErrCategoryNotListed = errors.New("policy: the category is not listed")
	ErrProviderNotListed = errors.New("policy: the provider is not listed")
	ErrEmptyValue        = errors.New("policy: a required value is empty")

	ErrCapUnknown   = errors.New("policy: the cap is unknown")
	ErrCapClosed    = errors.New("policy: the cap is closed until an admin signs to reopen it")
	ErrCapExceeded  = errors.New("policy: the spend would exceed the cap")
	ErrBadAmount    = errors.New("policy: the spend amount must be positive")
	ErrBadLimit     = errors.New("policy: a cap limit must not be negative")
	ErrDuplicateCap = errors.New("policy: a cap name is listed twice")

	ErrNotSigned = errors.New("policy: a signed admin action is required")

	ErrMachineUnknown    = errors.New("policy: the machine is unknown")
	ErrMachineNotAllowed = errors.New("policy: the machine is not allowed")
	ErrAgentNotAllowed   = errors.New("policy: the machine is not allowed for that agent")
	ErrOffHours          = errors.New("policy: the hour is inside the machine's off hours")
	ErrBattery           = errors.New("policy: the machine refuses to run on battery")
	ErrGaming            = errors.New("policy: the machine refuses to run while gaming")
	ErrBadHour           = errors.New("policy: the hour is outside 0..23")
)

// Settings is the parsed form of the signed routing settings. The caller
// verifies the signature; this package only reads the fields.
type Settings struct {
	// Cloud is one of CloudOff, CloudListed or CloudAllNotPrivate.
	Cloud string
	// CloudCategories lists the categories allowed when Cloud is CloudListed.
	CloudCategories []string
	// Providers lists the cloud providers the household signed for.
	Providers []string
	// Caps are the spend caps that only take power away.
	Caps []Cap
	// MachineRules is keyed by a generic machine label.
	MachineRules map[string]MachineRule
	// AgentMachines maps an agent to the machine labels it may use. An agent
	// with no entry has no list and is not restricted by it.
	AgentMachines map[string][]string
}

// Cap is one spend cap. It can only ever be reduced, never raised, by this
// package.
type Cap struct {
	Name   string
	Limit  int64
	Used   int64
	Closed bool
}

// MachineRule is the signed rule for one generic machine label.
type MachineRule struct {
	Allowed   bool
	OffHours  []int
	NoBattery bool
	NoGaming  bool
}

// CloudRefusal reports why a job may not run in the cloud, or nil when it may.
// A private-marked job never goes to the cloud, whatever the mode says.
func CloudRefusal(s Settings, category string, private bool, provider string) error {
	switch s.Cloud {
	case CloudOff, CloudListed, CloudAllNotPrivate:
	default:
		return ErrCloudUnknown
	}
	if s.Cloud == CloudOff {
		return ErrCloudOff
	}
	if private {
		return ErrCloudPrivate
	}
	if category == "" || provider == "" {
		return ErrEmptyValue
	}
	if !listed(s.Providers, provider) {
		return ErrProviderNotListed
	}
	if s.Cloud == CloudListed && !listed(s.CloudCategories, category) {
		return ErrCategoryNotListed
	}
	return nil
}

// CloudAllowed reports whether a job of this category may run in the cloud.
func CloudAllowed(s Settings, category string, private bool, provider string) bool {
	return CloudRefusal(s, category, private, provider) == nil
}

// MachineRefusal reports why a job may not run on this machine, or nil when it
// may. Unknown labels, unknown agents, off hours, battery and gaming are all
// refused.
func MachineRefusal(s Settings, label, agent string, hour int, onBattery, gaming bool) error {
	if label == "" || agent == "" {
		return ErrEmptyValue
	}
	rule, ok := s.MachineRules[label]
	if !ok {
		return ErrMachineUnknown
	}
	if !rule.Allowed {
		return ErrMachineNotAllowed
	}
	if machines, has := s.AgentMachines[agent]; has && !listed(machines, label) {
		return ErrAgentNotAllowed
	}
	if hour < MinHour || hour > MaxHour {
		return ErrBadHour
	}
	for _, off := range rule.OffHours {
		if off == hour {
			return ErrOffHours
		}
	}
	if onBattery && rule.NoBattery {
		return ErrBattery
	}
	if gaming && rule.NoGaming {
		return ErrGaming
	}
	return nil
}

// MachineAllowed reports whether a job may run on this machine now.
func MachineAllowed(s Settings, label, agent string, hour int, onBattery, gaming bool) bool {
	return MachineRefusal(s, label, agent, hour, onBattery, gaming) == nil
}

// SpendCap applies one spend to a cap value. It refuses and closes the cap when
// the spend would exceed the limit; it never raises a limit and never reopens a
// closed cap.
func SpendCap(c Cap, n int64) (Cap, error) {
	if n <= 0 {
		return c, ErrBadAmount
	}
	if c.Limit < 0 {
		return c, ErrBadLimit
	}
	if c.Closed {
		return c, ErrCapClosed
	}
	if c.Used+n > c.Limit {
		c.Used = c.Limit
		c.Closed = true
		return c, ErrCapExceeded
	}
	c.Used += n
	return c, nil
}

// Tracker holds the live cap state for one node. It is safe for concurrent use.
type Tracker struct {
	mu   sync.Mutex
	caps map[string]Cap
}

// NewTracker builds a tracker from the signed caps. Duplicate names and
// negative limits are refused.
func NewTracker(caps []Cap) (*Tracker, error) {
	t := &Tracker{caps: map[string]Cap{}}
	for _, c := range caps {
		if c.Name == "" {
			return nil, ErrEmptyValue
		}
		if c.Limit < 0 {
			return nil, ErrBadLimit
		}
		if _, dup := t.caps[c.Name]; dup {
			return nil, ErrDuplicateCap
		}
		t.caps[c.Name] = c
	}
	return t, nil
}

// TrackerFor builds a tracker from the caps in a signed Settings value.
func TrackerFor(s Settings) (*Tracker, error) { return NewTracker(s.Caps) }

// Spend takes n away from the named cap. A spend that would exceed the limit is
// refused and closes the cap for good until an admin signs to reopen it.
func (t *Tracker) Spend(name string, n int64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.caps[name]
	if !ok {
		return ErrCapUnknown
	}
	next, err := SpendCap(c, n)
	t.caps[name] = next
	return err
}

// Reopen lifts a closed cap. Only a signed admin action may do it: an unsigned
// call is refused and changes nothing.
func (t *Tracker) Reopen(name string, signedAdmin bool) error {
	if !signedAdmin {
		return ErrNotSigned
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.caps[name]
	if !ok {
		return ErrCapUnknown
	}
	if !c.Closed {
		return nil
	}
	c.Closed = false
	c.Used = 0
	t.caps[name] = c
	return nil
}

// RollPeriod is called by the caller when a new spend period starts. It clears
// the used count of open caps only; a closed cap stays closed and keeps its
// count. Nothing in this package decides when a period starts.
func (t *Tracker) RollPeriod() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, c := range t.caps {
		if c.Closed {
			continue
		}
		c.Used = 0
		t.caps[name] = c
	}
}

// Cap returns the current state of one cap.
func (t *Tracker) Cap(name string) (Cap, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.caps[name]
	return c, ok
}

func listed(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
