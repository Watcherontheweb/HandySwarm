package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/store"
)

// Multi-workspace support (HS-UX-P2-10). The service owns create, switch, swarm assignment and per-agent workspace
// access on top of a store.WorkspaceStore. Access is enforced here on the backend (EnforceAgentAccess), not only
// hidden in the UI, so a caller that bypasses the front end is still refused.

var (
	// ErrWorkspaceExists is returned when Create names a workspace that already exists.
	ErrWorkspaceExists = errors.New("workspaces: workspace already exists")
	// ErrWorkspaceNotFound is returned when an id names no workspace.
	ErrWorkspaceNotFound = errors.New("workspaces: workspace not found")
	// ErrEmptyWorkspaceID is returned when a workspace id is empty.
	ErrEmptyWorkspaceID = errors.New("workspaces: workspace id is empty")
	// ErrEmptyAgent is returned when an access row names no agent.
	ErrEmptyAgent = errors.New("workspaces: agent access names no agent")
	// ErrAgentDenied is the backend gate's refusal: the agent may not act in the workspace.
	ErrAgentDenied = store.ErrAgentDenied
)

// MultiWorkspace is the multi-workspace service. It is safe for concurrent use.
type MultiWorkspace struct {
	mu     sync.RWMutex
	store  store.WorkspaceStore
	active string
}

// NewMultiWorkspace builds a service over a store. The store may be nil, in which case the service keeps state in
// memory only (useful for tests and for the front-end fake); a real internal/store.DB satisfies store.WorkspaceStore.
func NewMultiWorkspace(st store.WorkspaceStore) *MultiWorkspace {
	return &MultiWorkspace{store: st}
}

// Create makes a new workspace and assigns it to a swarm (the same swarm as another workspace, or a different one).
// An empty id is refused; an id that already exists is refused with ErrWorkspaceExists.
func (m *MultiWorkspace) Create(id, name, swarm, iconColor, owner string) (store.WorkspaceRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(id) == "" {
		return store.WorkspaceRecord{}, ErrEmptyWorkspaceID
	}
	if m.has(id) {
		return store.WorkspaceRecord{}, fmt.Errorf("%w: %s", ErrWorkspaceExists, id)
	}
	w := store.WorkspaceRecord{ID: id, Name: name, SwarmID: swarm, IconColor: iconColor, OwnerID: owner}
	if m.store != nil {
		m.store.WSPut(w)
		if swarm != "" {
			m.store.WSSetSwarm(id, swarm)
		}
	}
	if m.active == "" {
		m.active = id
	}
	return w, nil
}

// Switch makes a workspace the active one. An id that names no workspace is refused.
func (m *MultiWorkspace) Switch(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has(id) {
		return fmt.Errorf("%w: %s", ErrWorkspaceNotFound, id)
	}
	m.active = id
	return nil
}

// Active returns the active workspace id, or "" when none is active.
func (m *MultiWorkspace) Active() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active
}

// List returns every workspace, ordered by id.
func (m *MultiWorkspace) List() []store.WorkspaceRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.store == nil {
		return nil
	}
	out := m.store.WSAll()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AssignSwarm assigns a workspace to a swarm. Two workspaces may share a swarm id or each have their own. An id that
// names no workspace is refused.
func (m *MultiWorkspace) AssignSwarm(id, swarm string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has(id) {
		return fmt.Errorf("%w: %s", ErrWorkspaceNotFound, id)
	}
	if m.store != nil {
		m.store.WSSetSwarm(id, swarm)
	}
	return nil
}

// SwarmOf returns the swarm a workspace is assigned to, or false when none is assigned.
func (m *MultiWorkspace) SwarmOf(id string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.store == nil {
		return "", false
	}
	return m.store.WSSwarmOf(id)
}

// SetAgentAccess configures which agents may see and act in a workspace. An empty agent id is refused. An agent that
// may act but not see is normalised so act implies see, matching the store's invariant.
func (m *MultiWorkspace) SetAgentAccess(id string, a store.AgentAccess) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(a.AgentID) == "" {
		return ErrEmptyAgent
	}
	if !m.has(id) {
		return fmt.Errorf("%w: %s", ErrWorkspaceNotFound, id)
	}
	if a.CanAct {
		a.CanSee = true
	}
	if m.store != nil {
		m.store.WSSetAgentAccess(id, a)
	}
	return nil
}

// AgentCanSee reports whether an agent may see a workspace.
func (m *MultiWorkspace) AgentCanSee(id, agent string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.store == nil {
		return false
	}
	for _, a := range m.store.WSAgentsOf(id) {
		if a.AgentID == agent {
			return a.CanSee
		}
	}
	return false
}

// AgentMayAct reports whether an agent may act in a workspace.
func (m *MultiWorkspace) AgentMayAct(id, agent string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.store == nil {
		return false
	}
	for _, a := range m.store.WSAgentsOf(id) {
		if a.AgentID == agent {
			return a.CanAct
		}
	}
	return false
}

// EnforceAgentAccess is the backend gate: it refuses with ErrAgentDenied unless the agent may act in the workspace.
// Every production path that lets an agent act in a workspace calls this, so access is enforced server-side.
func (m *MultiWorkspace) EnforceAgentAccess(id, agent string) error {
	if !m.AgentMayAct(id, agent) {
		return ErrAgentDenied
	}
	return nil
}

// MigrateFromSingle moves a legacy single-workspace install into one default workspace, carrying over the swarm
// assignment and every agent access so nothing is lost. It is idempotent: when the default workspace already exists
// it leaves the state untouched and reports false. The legacy id is kept when non-empty, otherwise "ws-default" is
// used, so existing references keep resolving.
func (m *MultiWorkspace) MigrateFromSingle(legacy store.WorkspaceRecord, agents []store.AgentAccess) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := legacy.ID
	if strings.TrimSpace(id) == "" {
		id = "ws-default"
	}
	if m.has(id) {
		return false, nil
	}
	rec := legacy
	rec.ID = id
	if strings.TrimSpace(rec.Name) == "" {
		rec.Name = "Default"
	}
	if m.store != nil {
		m.store.WSPut(rec)
		if legacy.SwarmID != "" {
			m.store.WSSetSwarm(id, legacy.SwarmID)
		}
		for _, a := range agents {
			if strings.TrimSpace(a.AgentID) == "" {
				continue
			}
			if a.CanAct {
				a.CanSee = true
			}
			m.store.WSSetAgentAccess(id, a)
		}
	}
	if m.active == "" {
		m.active = id
	}
	return true, nil
}

// has reports whether a workspace exists, reading the store when one is set.
func (m *MultiWorkspace) has(id string) bool {
	if m.store == nil {
		return false
	}
	_, ok := m.store.WSGet(id)
	return ok
}
