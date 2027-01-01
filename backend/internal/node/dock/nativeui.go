// Package dock: native UI panel setting (G11-09).
//
// Rules enforced here:
//   - the setting is off by default for every agent;
//   - only an admin may open or close the panel (proposed default docking, O1);
//   - every change is appended to an injected journal with user, agent and
//     action only, never content (CONTRACTS 6);
//   - the panel binds loopback only (O3);
//   - after a restart the setting resets to off unless it is pinned (O2);
//   - requests from the panel to open an external browser or window are
//     blocked and returned as a Blocked notice for the panel.
package dock

import (
	"errors"
	"sync"
)

// NativeUISetting is the per-agent native UI panel setting.
// It is off by default for every agent and only an admin may turn it on (O1).
type NativeUISetting struct {
	Enabled bool
	Pinned  bool
}

// Native UI audit actions. The journal carries no content (CONTRACTS 6).
const (
	NativeUIActionOpen  = "open"
	NativeUIActionClose = "close"
)

// NativeUIBlockedNotice is the fixed text returned to the panel when a
// request is blocked.
const NativeUIBlockedNotice = "the native UI panel stays inside the node; opening an external browser or window is blocked"

var (
	// ErrNativeUIAdminOnly refuses a panel change by a non-admin (O1).
	ErrNativeUIAdminOnly = errors.New("dock: only an admin may change the native UI panel setting")
	// ErrNativeUIBind refuses a bind address that is not loopback (O3).
	ErrNativeUIBind = errors.New("dock: the native UI panel binds loopback only")
	// ErrNativeUIExternalOpen refuses a request to open an external browser or window.
	ErrNativeUINoJournal    = errors.New("dock: the native UI panel has no audit journal")
	ErrNativeUIExternalOpen = errors.New("dock: the native UI panel may not open an external browser or window")
)

// NativeUIJournal is the audit sink for native UI panel changes.
type NativeUIJournal interface {
	Append(a NativeUIAudit) error
}

// NativeUIAudit is one journal line: who, for which agent, and what action.
// It never carries content.
type NativeUIAudit struct {
	User   string
	Agent  string
	Action string
}

// NativeUIAdmin reports whether a user is an admin.
type NativeUIAdmin interface {
	IsAdmin(user string) bool
}

// NativeUIBlocked is the notice returned to the panel when a request is blocked.
type NativeUIBlocked struct {
	Notice string
}

// NativeUIPanel holds the per-agent native UI settings and enforces the rules:
// admin-only changes (O1), loopback binding only (O3), off after a restart
// unless pinned (O2), and no external browser or window.
type NativeUIPanel struct {
	mu       sync.Mutex
	admins   NativeUIAdmin
	journal  NativeUIJournal
	bind     string
	settings map[string]NativeUISetting
}

// NewNativeUIPanel builds a panel bound to addr, which must be loopback (O3).
func NewNativeUIPanel(admins NativeUIAdmin, journal NativeUIJournal, addr string) (*NativeUIPanel, error) {
	if err := CheckLoopback(addr); err != nil {
		return nil, ErrNativeUIBind
	}
	return &NativeUIPanel{
		admins:   admins,
		journal:  journal,
		bind:     addr,
		settings: map[string]NativeUISetting{},
	}, nil
}

// Setting returns the setting for an agent. Unknown agents are off by default.
func (p *NativeUIPanel) Setting(agent string) NativeUISetting {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.settings[agent]
}

// Open turns the native UI panel on for an agent. It is admin-only (O1),
// binds loopback only (O3) and is audited without content.
func (p *NativeUIPanel) Open(setting NativeUISetting, user, agent string) (NativeUISetting, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.admins == nil || !p.admins.IsAdmin(user) {
		return NativeUISetting{}, ErrNativeUIAdminOnly
	}
	if err := CheckLoopback(p.bind); err != nil {
		return NativeUISetting{}, ErrNativeUIBind
	}
	// Audit first: a change that cannot be journalled does not happen.
	if err := p.audit(user, agent, NativeUIActionOpen); err != nil {
		return NativeUISetting{}, err
	}
	next := setting
	next.Enabled = true
	p.settings[agent] = next
	return next, nil
}

// Close turns the native UI panel off for an agent. Admin-only and audited.
func (p *NativeUIPanel) Close(user, agent string) (NativeUISetting, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.admins == nil || !p.admins.IsAdmin(user) {
		return NativeUISetting{}, ErrNativeUIAdminOnly
	}
	if err := p.audit(user, agent, NativeUIActionClose); err != nil {
		return NativeUISetting{}, err
	}
	next := p.settings[agent]
	next.Enabled = false
	p.settings[agent] = next
	return next, nil
}

// ExternalOpen blocks any request from the panel to open an external browser
// or window and returns the blocked notice for the panel.
func (p *NativeUIPanel) ExternalOpen(target string) (NativeUIBlocked, error) {
	return NativeUIBlocked{Notice: NativeUIBlockedNotice}, ErrNativeUIExternalOpen
}

// AfterRestart resets a setting to off after a restart unless it is pinned (O2).
// audit appends one journal line. With no journal wired the change is
// refused: an unaudited open or close never happens (default deny).
func (p *NativeUIPanel) audit(user, agent, action string) error {
	if p.journal == nil {
		return ErrNativeUINoJournal
	}
	return p.journal.Append(NativeUIAudit{User: user, Agent: agent, Action: action})
}

func AfterRestart(s NativeUISetting) NativeUISetting {
	if s.Pinned {
		return s
	}
	s.Enabled = false
	return s
}
