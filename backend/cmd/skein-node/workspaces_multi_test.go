package main

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/store"
)

// fakeWSStore is an in-memory store.WorkspaceStore used by the multi-workspace tests. It records every mutation so
// assignment persistence can be checked across service reloads without a database.
type fakeWSStore struct {
	ws     map[string]store.WorkspaceRecord
	swarm  map[string]string
	agents map[string][]store.AgentAccess
}

func newFakeWSStore() *fakeWSStore {
	return &fakeWSStore{ws: map[string]store.WorkspaceRecord{}, swarm: map[string]string{}, agents: map[string][]store.AgentAccess{}}
}

func (f *fakeWSStore) WSAll() []store.WorkspaceRecord {
	out := make([]store.WorkspaceRecord, 0, len(f.ws))
	for _, w := range f.ws {
		out = append(out, w)
	}
	return out
}

func (f *fakeWSStore) WSGet(id string) (store.WorkspaceRecord, bool) {
	w, ok := f.ws[id]
	return w, ok
}

func (f *fakeWSStore) WSPut(w store.WorkspaceRecord) { f.ws[w.ID] = w }

func (f *fakeWSStore) WSSwarmOf(id string) (string, bool) {
	s, ok := f.swarm[id]
	return s, ok
}

func (f *fakeWSStore) WSSetSwarm(id, swarm string) {
	if swarm == "" {
		delete(f.swarm, id)
		return
	}
	f.swarm[id] = swarm
}

func (f *fakeWSStore) WSAgentsOf(id string) []store.AgentAccess {
	return append([]store.AgentAccess(nil), f.agents[id]...)
}

func (f *fakeWSStore) WSSetAgentAccess(id string, a store.AgentAccess) {
	if a.CanAct {
		a.CanSee = true
	}
	list := f.agents[id]
	for i, existing := range list {
		if existing.AgentID == a.AgentID {
			list[i] = a
			f.agents[id] = list
			return
		}
	}
	f.agents[id] = append(list, a)
}

func (f *fakeWSStore) WSRemoveAgent(id, agent string) {
	list := f.agents[id]
	out := list[:0]
	for _, a := range list {
		if a.AgentID != agent {
			out = append(out, a)
		}
	}
	f.agents[id] = out
}

// TestG3Workspace_CreateAndSwitch checks that workspaces can be created and switched between, that the active
// workspace is reported, and that switching to an unknown workspace is refused.
func TestG3Workspace_CreateAndSwitch(t *testing.T) {
	st := newFakeWSStore()
	mw := NewMultiWorkspace(st)

	if _, err := mw.Create("ws-a", "Alpha", "swarm-1", "#112233", "owner-1"); err != nil {
		t.Fatalf("create ws-a: %v", err)
	}
	if _, err := mw.Create("ws-b", "Beta", "swarm-2", "#445566", "owner-1"); err != nil {
		t.Fatalf("create ws-b: %v", err)
	}
	if got := mw.Active(); got != "ws-a" {
		t.Fatalf("active after create = %q, want ws-a", got)
	}
	if err := mw.Switch("ws-b"); err != nil {
		t.Fatalf("switch ws-b: %v", err)
	}
	if got := mw.Active(); got != "ws-b" {
		t.Fatalf("active after switch = %q, want ws-b", got)
	}
	if err := mw.Switch("ws-missing"); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("switch unknown = %v, want ErrWorkspaceNotFound", err)
	}
	if _, err := mw.Create("ws-a", "Again", "swarm-1", "#112233", "owner-1"); !errors.Is(err, ErrWorkspaceExists) {
		t.Fatalf("create duplicate = %v, want ErrWorkspaceExists", err)
	}
	if _, err := mw.Create("", "Empty", "swarm-1", "#112233", "owner-1"); !errors.Is(err, ErrEmptyWorkspaceID) {
		t.Fatalf("create empty id = %v, want ErrEmptyWorkspaceID", err)
	}
	if got := len(mw.List()); got != 2 {
		t.Fatalf("list len = %d, want 2", got)
	}
}

// TestG3Workspace_AssignmentPersistence checks that swarm assignment and per-agent access survive a service reload
// over the same store, and that two workspaces may share or differ in swarm.
func TestG3Workspace_AssignmentPersistence(t *testing.T) {
	st := newFakeWSStore()
	mw := NewMultiWorkspace(st)

	if _, err := mw.Create("ws-a", "Alpha", "swarm-shared", "#112233", "owner-1"); err != nil {
		t.Fatalf("create ws-a: %v", err)
	}
	if _, err := mw.Create("ws-b", "Beta", "swarm-shared", "#445566", "owner-1"); err != nil {
		t.Fatalf("create ws-b: %v", err)
	}
	if _, err := mw.Create("ws-c", "Gamma", "swarm-other", "#778899", "owner-1"); err != nil {
		t.Fatalf("create ws-c: %v", err)
	}
	if err := mw.AssignSwarm("ws-c", "swarm-other"); err != nil {
		t.Fatalf("assign swarm: %v", err)
	}
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "agent-1", CanSee: true, CanAct: true}); err != nil {
		t.Fatalf("set agent access: %v", err)
	}
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "agent-2", CanSee: true, CanAct: false}); err != nil {
		t.Fatalf("set agent-2 access: %v", err)
	}

	// Reload over the same store: assignments must still be there.
	mw2 := NewMultiWorkspace(st)
	if s, ok := mw2.SwarmOf("ws-a"); !ok || s != "swarm-shared" {
		t.Fatalf("swarm of ws-a after reload = %q,%v, want swarm-shared,true", s, ok)
	}
	if s, ok := mw2.SwarmOf("ws-c"); !ok || s != "swarm-other" {
		t.Fatalf("swarm of ws-c after reload = %q,%v, want swarm-other,true", s, ok)
	}
	if !mw2.AgentCanSee("ws-a", "agent-1") || !mw2.AgentMayAct("ws-a", "agent-1") {
		t.Fatalf("agent-1 access after reload = see %v act %v, want true,true", mw2.AgentCanSee("ws-a", "agent-1"), mw2.AgentMayAct("ws-a", "agent-1"))
	}
	if !mw2.AgentCanSee("ws-a", "agent-2") || mw2.AgentMayAct("ws-a", "agent-2") {
		t.Fatalf("agent-2 access after reload = see %v act %v, want true,false", mw2.AgentCanSee("ws-a", "agent-2"), mw2.AgentMayAct("ws-a", "agent-2"))
	}
	// An agent with no row in ws-b is denied.
	if mw2.AgentCanSee("ws-b", "agent-1") || mw2.AgentMayAct("ws-b", "agent-1") {
		t.Fatalf("agent-1 in ws-b = see %v act %v, want false,false", mw2.AgentCanSee("ws-b", "agent-1"), mw2.AgentMayAct("ws-b", "agent-1"))
	}
}

// TestG3Workspace_AgentAccessEnforced checks the backend gate refuses an agent that may not act, including the
// negative cases: no access row, see-only, and an empty agent id.
func TestG3Workspace_AgentAccessEnforced(t *testing.T) {
	st := newFakeWSStore()
	mw := NewMultiWorkspace(st)

	if _, err := mw.Create("ws-a", "Alpha", "swarm-1", "#112233", "owner-1"); err != nil {
		t.Fatalf("create ws-a: %v", err)
	}
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "agent-1", CanSee: true, CanAct: true}); err != nil {
		t.Fatalf("set agent-1: %v", err)
	}
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "agent-2", CanSee: true, CanAct: false}); err != nil {
		t.Fatalf("set agent-2: %v", err)
	}

	if err := mw.EnforceAgentAccess("ws-a", "agent-1"); err != nil {
		t.Fatalf("agent-1 allowed but refused: %v", err)
	}
	if err := mw.EnforceAgentAccess("ws-a", "agent-2"); !errors.Is(err, ErrAgentDenied) {
		t.Fatalf("agent-2 see-only = %v, want ErrAgentDenied", err)
	}
	if err := mw.EnforceAgentAccess("ws-a", "agent-3"); !errors.Is(err, ErrAgentDenied) {
		t.Fatalf("agent-3 no access = %v, want ErrAgentDenied", err)
	}
	if err := mw.EnforceAgentAccess("ws-a", ""); !errors.Is(err, ErrAgentDenied) {
		t.Fatalf("empty agent = %v, want ErrAgentDenied", err)
	}
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "", CanSee: true, CanAct: true}); !errors.Is(err, ErrEmptyAgent) {
		t.Fatalf("set empty agent = %v, want ErrEmptyAgent", err)
	}
	// act implies see: an agent granted act only is normalised to see+act.
	if err := mw.SetAgentAccess("ws-a", store.AgentAccess{AgentID: "agent-4", CanSee: false, CanAct: true}); err != nil {
		t.Fatalf("set agent-4: %v", err)
	}
	if !mw.AgentCanSee("ws-a", "agent-4") {
		t.Fatalf("agent-4 see after act-only grant = false, want true")
	}
}

// TestG3Workspace_Migration checks that a legacy single-workspace install migrates to one default workspace with no
// data loss: the swarm assignment and every agent access carry over, and migrating twice is a no-op.
func TestG3Workspace_Migration(t *testing.T) {
	st := newFakeWSStore()
	mw := NewMultiWorkspace(st)

	legacy := store.WorkspaceRecord{ID: "ws-legacy", Name: "Legacy", SwarmID: "swarm-legacy", IconColor: "#aabbcc", OwnerID: "owner-1"}
	agents := []store.AgentAccess{
		{AgentID: "agent-1", CanSee: true, CanAct: true},
		{AgentID: "agent-2", CanSee: true, CanAct: false},
	}
	moved, err := mw.MigrateFromSingle(legacy, agents)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if !moved {
		t.Fatalf("migrate moved = false, want true")
	}
	if got := mw.Active(); got != "ws-legacy" {
		t.Fatalf("active after migrate = %q, want ws-legacy", got)
	}
	if s, ok := mw.SwarmOf("ws-legacy"); !ok || s != "swarm-legacy" {
		t.Fatalf("swarm after migrate = %q,%v, want swarm-legacy,true", s, ok)
	}
	if !mw.AgentMayAct("ws-legacy", "agent-1") || !mw.AgentCanSee("ws-legacy", "agent-1") {
		t.Fatalf("agent-1 after migrate = act %v see %v, want true,true", mw.AgentMayAct("ws-legacy", "agent-1"), mw.AgentCanSee("ws-legacy", "agent-1"))
	}
	if mw.AgentMayAct("ws-legacy", "agent-2") {
		t.Fatalf("agent-2 after migrate = act true, want false")
	}
	if err := mw.EnforceAgentAccess("ws-legacy", "agent-1"); err != nil {
		t.Fatalf("agent-1 allowed after migrate but refused: %v", err)
	}
	if err := mw.EnforceAgentAccess("ws-legacy", "agent-2"); !errors.Is(err, ErrAgentDenied) {
		t.Fatalf("agent-2 after migrate = %v, want ErrAgentDenied", err)
	}

	// Migrating again is a no-op and loses nothing.
	moved2, err := mw.MigrateFromSingle(legacy, agents)
	if err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if moved2 {
		t.Fatalf("second migrate moved = true, want false")
	}
	if !mw.AgentMayAct("ws-legacy", "agent-1") {
		t.Fatalf("agent-1 lost after second migrate")
	}
	if got := len(mw.List()); got != 1 {
		t.Fatalf("list len after migrate = %d, want 1", got)
	}
}
