package model

import (
	"encoding/json"
	"reflect"
	"testing"
)

// g758Str returns a pointer to s, for the optional pointer fields on the wire types.
func g758Str(s string) *string { return &s }

// g758Keys marshals v and returns the set of JSON object keys it produced.
func g758Keys(t *testing.T, v any) map[string]bool {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %T: %v", v, err)
	}
	keys := make(map[string]bool, len(m))
	for k := range m {
		keys[k] = true
	}
	return keys
}

// g758SameKeys fails the test unless keys and want hold exactly the same names.
func g758SameKeys(t *testing.T, keys, want map[string]bool) {
	t.Helper()
	for k := range want {
		if !keys[k] {
			t.Errorf("missing json key %q", k)
		}
	}
	for k := range keys {
		if !want[k] {
			t.Errorf("unexpected json key %q", k)
		}
	}
}

func TestG3Model_ApprovalDecidedFinalStatuses(t *testing.T) {
	for _, status := range []string{ApprovalApproved, ApprovalDenied, ApprovalCanceled, ApprovalExpired} {
		if !ApprovalDecided(status) {
			t.Errorf("ApprovalDecided(%q) = false, want true", status)
		}
	}
}

func TestG3Model_ApprovalDecidedPendingAndUnknownAreNotFinal(t *testing.T) {
	for _, status := range []string{ApprovalPending, "", "unknown", "Approved", "expired "} {
		if ApprovalDecided(status) {
			t.Errorf("ApprovalDecided(%q) = true, want false", status)
		}
	}
}

func TestG3Model_JobTerminalStatuses(t *testing.T) {
	for _, status := range []string{JobDone, JobFailed, JobCanceled, JobRejected} {
		if !JobTerminal(status) {
			t.Errorf("JobTerminal(%q) = false, want true", status)
		}
	}
}

func TestG3Model_JobNonTerminalStatuses(t *testing.T) {
	for _, status := range []string{JobQueued, JobAwaitingApproval, JobRunning, "active", "review", "", "done "} {
		if JobTerminal(status) {
			t.Errorf("JobTerminal(%q) = true, want false", status)
		}
	}
}

func TestG3Model_JobCloneCopiesSlicesAndWorkerPointer(t *testing.T) {
	j := Job{
		ID:          "job-1",
		Status:      JobRunning,
		RequestedBy: "owner-1",
		Phase:       "tools",
		Progress:    0.5,
		WorkerID:    g758Str("worker-1"),
		Plan: []PlannedTool{
			{Name: "read_file", Args: `{"path":"notes/a.md"}`, Need: 1},
		},
		ToolCalls: []ToolCall{
			{ID: "tc-1", Name: "read_file", Args: "{}", Status: "running"},
		},
		History: []JobTransition{
			{Status: JobQueued, At: "2024-01-01T00:00:00Z"},
		},
	}

	c := j.Clone()

	if c.ID != j.ID || c.Status != j.Status || c.RequestedBy != j.RequestedBy {
		t.Errorf("clone scalars differ: got %+v, want %+v", c, j)
	}
	if c.Progress != j.Progress {
		t.Errorf("clone progress = %v, want %v", c.Progress, j.Progress)
	}
	if len(c.Plan) != 1 || c.Plan[0].Name != "read_file" || c.Plan[0].Need != 1 {
		t.Fatalf("clone plan = %+v, want one read_file tool with need 1", c.Plan)
	}
	if len(c.ToolCalls) != 1 || c.ToolCalls[0].ID != "tc-1" {
		t.Fatalf("clone tool calls = %+v, want one tc-1", c.ToolCalls)
	}
	if len(c.History) != 1 || c.History[0].Status != JobQueued {
		t.Fatalf("clone history = %+v, want one queued transition", c.History)
	}
	if c.WorkerID == nil || *c.WorkerID != "worker-1" {
		t.Fatalf("clone worker id = %v, want worker-1", c.WorkerID)
	}

	// Mutating the clone must not reach the original.
	c.Plan[0].Name = "write_file"
	c.ToolCalls[0].Status = "ok"
	c.History[0].Status = JobDone
	*c.WorkerID = "worker-2"

	if j.Plan[0].Name != "read_file" {
		t.Errorf("original plan changed through the clone: %q", j.Plan[0].Name)
	}
	if j.ToolCalls[0].Status != "running" {
		t.Errorf("original tool call changed through the clone: %q", j.ToolCalls[0].Status)
	}
	if j.History[0].Status != JobQueued {
		t.Errorf("original history changed through the clone: %q", j.History[0].Status)
	}
	if *j.WorkerID != "worker-1" {
		t.Errorf("original worker id changed through the clone: %q", *j.WorkerID)
	}

	// Appending to the clone must not grow the original.
	c.ToolCalls = append(c.ToolCalls, ToolCall{ID: "tc-2", Name: "list_dir", Status: "running"})
	if len(j.ToolCalls) != 1 {
		t.Errorf("original tool calls grew through the clone: %d, want 1", len(j.ToolCalls))
	}
}

func TestG3Model_JobCloneKeepsNilFieldsNil(t *testing.T) {
	src := Job{ID: "job-2"}
	c := src.Clone()
	if c.Plan != nil {
		t.Errorf("clone plan = %+v, want nil", c.Plan)
	}
	if c.ToolCalls != nil {
		t.Errorf("clone tool calls = %+v, want nil", c.ToolCalls)
	}
	if c.History != nil {
		t.Errorf("clone history = %+v, want nil", c.History)
	}
	if c.WorkerID != nil {
		t.Errorf("clone worker id = %q, want nil", *c.WorkerID)
	}
	if c.ID != "job-2" {
		t.Errorf("clone id = %q, want job-2", c.ID)
	}
}

func TestG3Model_JobCloneMatchesOriginal(t *testing.T) {
	j := Job{
		ID:        "job-3",
		Status:    JobAwaitingApproval,
		Kind:      "dm",
		Adapter:   "local",
		WorkerID:  g758Str("worker-3"),
		Plan:      []PlannedTool{{Name: "read_file", Args: "{}", Need: 3}},
		ToolCalls: []ToolCall{{ID: "tc-3", Name: "read_file", Args: "{}", Status: "blocked"}},
		History:   []JobTransition{{Status: JobQueued, At: "2024-01-01T00:00:00Z", Note: "queued"}},
	}
	if got := j.Clone(); !reflect.DeepEqual(got, j) {
		t.Errorf("clone = %+v, want an equal job %+v", got, j)
	}
}

func TestG3Model_MessageCloneCopiesToolCalls(t *testing.T) {
	m := Message{
		ID:        "msg-1",
		ChannelID: "chan-1",
		AuthorID:  "agent-1",
		Content:   "working on it",
		CreatedAt: "2024-01-01T00:00:00Z",
		Streaming: true,
		JobID:     "job-1",
		ToolCalls: []ToolCall{
			{ID: "tc-1", Name: "read_file", Args: "{}", Status: "running"},
		},
	}

	c := m.Clone()
	if !reflect.DeepEqual(c.ToolCalls, m.ToolCalls) || c.ID != m.ID || c.JobID != m.JobID || !c.Streaming {
		t.Fatalf("clone = %+v, want an equal message %+v", c, m)
	}

	c.ToolCalls[0].Status = "ok"
	c.ToolCalls = append(c.ToolCalls, ToolCall{ID: "tc-2", Name: "list_dir", Status: "running"})

	if m.ToolCalls[0].Status != "running" {
		t.Errorf("original tool call changed through the clone: %q", m.ToolCalls[0].Status)
	}
	if len(m.ToolCalls) != 1 {
		t.Errorf("original tool calls grew through the clone: %d, want 1", len(m.ToolCalls))
	}
}

func TestG3Model_MessageCloneKeepsNilToolCallsNil(t *testing.T) {
	src := Message{ID: "msg-2"}
	c := src.Clone()
	if c.ToolCalls != nil {
		t.Errorf("clone tool calls = %+v, want nil", c.ToolCalls)
	}
	if c.ID != "msg-2" {
		t.Errorf("clone id = %q, want msg-2", c.ID)
	}
}

func TestG3Model_ReadyPayloadJSONKeys(t *testing.T) {
	got := g758Keys(t, ReadyPayload{})
	want := map[string]bool{
		"user_id": true, "users": true, "guilds": true, "channels": true,
		"roles": true, "members": true, "layout": true, "approvals": true, "jobs": true,
	}
	g758SameKeys(t, got, want)
}

func TestG3Model_JobJSONKeysSeededHistory(t *testing.T) {
	j := Job{
		ID:          "job-1",
		Title:       "seeded job",
		Project:     "notes",
		Status:      JobDone,
		RequestedBy: "owner-1",
		Phase:       "done",
		Progress:    1,
		TokensIn:    100,
		TokensOut:   20,
		CreatedAt:   "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:01:00Z",
	}
	got := g758Keys(t, j)
	want := map[string]bool{
		"id": true, "title": true, "project": true, "status": true, "worker_id": true,
		"requested_by": true, "phase": true, "progress": true,
		"tokens_in": true, "tokens_out": true,
		"created_at": true, "updated_at": true,
	}
	g758SameKeys(t, got, want)

	// worker_id is not omitempty: a seeded job carries an explicit null.
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal job: %v", err)
	}
	var back map[string]json.RawMessage
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal job: %v", err)
	}
	if string(back["worker_id"]) != "null" {
		t.Errorf("worker_id = %s, want null", back["worker_id"])
	}
}

func TestG3Model_JobJSONKeysDispatched(t *testing.T) {
	j := Job{
		ID:          "job-2",
		Title:       "dispatched job",
		Project:     "notes",
		Status:      JobAwaitingApproval,
		WorkerID:    g758Str("worker-1"),
		RequestedBy: "owner-1",
		Phase:       "guardrails",
		CreatedAt:   "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:00:00Z",
		Kind:        "mention",
		GuildID:     "guild-1",
		ChannelID:   "chan-1",
		AgentID:     "agent-1",
		Prompt:      "summarise notes/a.md",
		Plan:        []PlannedTool{{Name: "read_file", Args: "{}", Need: 1}},
		Need:        1,
		Grants:      2,
		ApprovalID:  "ap-1",
		ApprovedBy:  "coowner-1",
		Adapter:     "local",
		Worker:      "worker-1",
		MessageID:   "msg-1",
		ToolCalls:   []ToolCall{{ID: "tc-1", Name: "read_file", Args: "{}", Status: "ok", Result: "done", DurationMS: 5}},
		Output:      "done",
		History:     []JobTransition{{Status: JobQueued, At: "2024-01-01T00:00:00Z", Note: "queued"}},
	}
	got := g758Keys(t, j)
	want := map[string]bool{
		"id": true, "title": true, "project": true, "status": true, "worker_id": true,
		"requested_by": true, "phase": true, "progress": true, "tokens_in": true, "tokens_out": true,
		"created_at": true, "updated_at": true,
		"kind": true, "guild_id": true, "channel_id": true, "agent_id": true, "prompt": true,
		"plan": true, "need": true, "grants": true, "approval_id": true, "approved_by": true,
		"adapter": true, "worker": true, "message_id": true, "tool_calls": true,
		"output": true, "history": true,
	}
	g758SameKeys(t, got, want)

	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal job: %v", err)
	}
	var back struct {
		Plan      []PlannedTool   `json:"plan"`
		ToolCalls []ToolCall      `json:"tool_calls"`
		History   []JobTransition `json:"history"`
	}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal job: %v", err)
	}
	if len(back.Plan) != 1 || back.Plan[0].Name != "read_file" || back.Plan[0].Args != "{}" || back.Plan[0].Need != 1 {
		t.Errorf("plan round trip = %+v, want one read_file tool", back.Plan)
	}
	if len(back.ToolCalls) != 1 || back.ToolCalls[0].Result != "done" || back.ToolCalls[0].DurationMS != 5 {
		t.Errorf("tool calls round trip = %+v, want one ok call with a result", back.ToolCalls)
	}
	if len(back.History) != 1 || back.History[0].Note != "queued" {
		t.Errorf("history round trip = %+v, want one noted transition", back.History)
	}
}

func TestG3Model_UserJSONKeys(t *testing.T) {
	bare := User{
		ID:          "user-1",
		Username:    "owner-1",
		DisplayName: "Owner One",
		AccountType: Human,
		AvatarColor: "#123456",
		Status:      "online",
	}
	g758SameKeys(t, g758Keys(t, bare), map[string]bool{
		"id": true, "username": true, "display_name": true,
		"account_type": true, "avatar_color": true, "status": true,
	})

	full := User{
		ID:          "user-2",
		Username:    "agent-1",
		DisplayName: "Agent One",
		AccountType: Agent,
		AvatarColor: "#654321",
		Status:      "idle",
		Activity:    g758Str("reading notes/a.md"),
		GuardianID:  g758Str("user-1"),
		IsMinor:     true,
		OwnerID:     g758Str("user-1"),
		Agent: &AgentInfo{
			Title:             "Agent One",
			Model:             "model-a",
			Host:              "node-a.example",
			ContextWindow:     8000,
			OutputReservation: 512,
			ContextUsed:       1024,
			Tools:             []string{"read_file"},
			CurrentJobID:      g758Str("job-1"),
		},
	}
	g758SameKeys(t, g758Keys(t, full), map[string]bool{
		"id": true, "username": true, "display_name": true, "account_type": true,
		"avatar_color": true, "status": true, "activity": true, "guardian_id": true,
		"is_minor": true, "owner_id": true, "agent": true,
	})
	g758SameKeys(t, g758Keys(t, full.Agent), map[string]bool{
		"title": true, "model": true, "host": true, "context_window": true,
		"output_reservation": true, "context_used": true, "tools": true, "current_job_id": true,
	})
}

func TestG3Model_ChannelAndGuildJSONKeys(t *testing.T) {
	g758SameKeys(t, g758Keys(t, Channel{
		ID:       "chan-1",
		Name:     "general",
		Kind:     "text",
		Position: 0,
	}), map[string]bool{
		"id": true, "guild_id": true, "name": true, "kind": true, "parent_id": true, "position": true,
	})

	g758SameKeys(t, g758Keys(t, Channel{
		ID:         "chan-2",
		GuildID:    g758Str("guild-1"),
		Name:       "agent room",
		Kind:       "text",
		ParentID:   g758Str("cat-1"),
		Position:   2,
		Topic:      "agent work",
		Recipients: []string{"user-1", "user-2"},
		AgentIDs:   []string{"agent-1"},
	}), map[string]bool{
		"id": true, "guild_id": true, "name": true, "kind": true, "parent_id": true,
		"position": true, "topic": true, "recipients": true, "agent_ids": true,
	})

	g758SameKeys(t, g758Keys(t, Guild{
		ID:        "guild-1",
		Name:      "Example Guild",
		IconColor: "#abcdef",
		OwnerID:   "user-1",
	}), map[string]bool{
		"id": true, "name": true, "icon_color": true, "owner_id": true, "template": true,
	})
}

func TestG3Model_RoleMemberApprovalAuditLayoutJSONKeys(t *testing.T) {
	g758SameKeys(t, g758Keys(t, Role{
		ID: "role-1", GuildID: "guild-1", Name: "member", Position: 1, Permissions: 7, Scope: "any",
	}), map[string]bool{
		"id": true, "guild_id": true, "name": true, "color": true,
		"position": true, "permissions": true, "hoist": true, "scope": true,
	})

	g758SameKeys(t, g758Keys(t, Role{
		ID: "role-2", GuildID: "guild-1", Name: "agent", Color: g758Str("#0f0f0f"),
		Position: 2, Permissions: 1, Hoist: true, Scope: "agent",
	}), map[string]bool{
		"id": true, "guild_id": true, "name": true, "color": true,
		"position": true, "permissions": true, "hoist": true, "scope": true,
	})

	g758SameKeys(t, g758Keys(t, Member{
		GuildID: "guild-1", UserID: "user-1", Roles: []string{"role-1"}, JoinedAt: "2024-01-01T00:00:00Z",
	}), map[string]bool{
		"guild_id": true, "user_id": true, "roles": true, "joined_at": true,
	})

	g758SameKeys(t, g758Keys(t, Approval{
		ID: "ap-1", GuildID: "guild-1", ChannelID: "chan-1", RequesterID: "agent-1",
		ApproverID: "user-1", Summary: "read notes/a.md", Reason: "job-1",
		Status: ApprovalPending, CreatedAt: "2024-01-01T00:00:00Z",
	}), map[string]bool{
		"id": true, "guild_id": true, "channel_id": true, "requester_id": true,
		"approver_id": true, "summary": true, "reason": true, "status": true, "created_at": true,
	})

	g758SameKeys(t, g758Keys(t, Approval{
		ID: "ap-2", GuildID: "guild-1", ChannelID: "chan-1", RequesterID: "agent-1",
		ApproverID: "user-1", Summary: "s", Reason: "r", Status: ApprovalExpired,
		CreatedAt: "2024-01-01T00:00:00Z", DecidedAt: g758Str("2024-01-01T00:02:00Z"),
	}), map[string]bool{
		"id": true, "guild_id": true, "channel_id": true, "requester_id": true,
		"approver_id": true, "summary": true, "reason": true, "status": true,
		"created_at": true, "decided_at": true,
	})

	g758SameKeys(t, g758Keys(t, AuditEntry{
		ID: "au-1", GuildID: "guild-1", ActorID: "agent-1", Action: "tool.read",
		Target: "notes/a.md", Detail: "allowed by plan", Outcome: "allowed",
		CreatedAt: "2024-01-01T00:00:00Z",
	}), map[string]bool{
		"id": true, "guild_id": true, "actor_id": true, "action": true,
		"target": true, "detail": true, "outcome": true, "created_at": true,
	})

	g758SameKeys(t, g758Keys(t, LayoutItem{Kind: "guild", ID: "guild-1"}), map[string]bool{
		"kind": true, "id": true,
	})
	g758SameKeys(t, g758Keys(t, LayoutItem{
		Kind: "folder", ID: "folder-1", Name: "Work", Color: g758Str("#111111"), Guilds: []string{"guild-1"},
	}), map[string]bool{
		"kind": true, "id": true, "name": true, "color": true, "guilds": true,
	})
}

func TestG3Model_ToolCallJSONKeys(t *testing.T) {
	g758SameKeys(t, g758Keys(t, ToolCall{
		ID: "tc-1", Name: "read_file", Args: "{}", Status: "running",
	}), map[string]bool{
		"id": true, "name": true, "args": true, "status": true,
	})
	g758SameKeys(t, g758Keys(t, ToolCall{
		ID: "tc-2", Name: "read_file", Args: "{}", Status: "error", Result: "no such file", DurationMS: 12,
	}), map[string]bool{
		"id": true, "name": true, "args": true, "status": true, "result": true, "duration_ms": true,
	})
}

func TestG3Model_EventJSONRoundTrip(t *testing.T) {
	raw := []byte(`{"t":"job.updated","d":{"id":"job-1","status":"running"}}`)
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if ev.T != "job.updated" {
		t.Errorf("event t = %q, want job.updated", ev.T)
	}
	d, ok := ev.D.(map[string]any)
	if !ok {
		t.Fatalf("event d is %T, want a decoded JSON object", ev.D)
	}
	if d["id"] != "job-1" || d["status"] != "running" {
		t.Errorf("event d = %v, want id job-1 and status running", d)
	}

	out, err := json.Marshal(Event{T: "ready", D: map[string]any{"user_id": "owner-1"}})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if string(out) != `{"t":"ready","d":{"user_id":"owner-1"}}` {
		t.Errorf("event json = %s, want the frozen frame shape", out)
	}
}

func TestG3Model_ReadyPayloadRoundTrip(t *testing.T) {
	in := ReadyPayload{
		UserID: "user-1",
		Users: []User{{
			ID: "user-1", Username: "owner-1", DisplayName: "Owner One",
			AccountType: Human, AvatarColor: "#123456", Status: "online",
			Agent: &AgentInfo{
				Title: "Agent One", Model: "model-a", Host: "node-a.example",
				ContextWindow: 8000, OutputReservation: 512, ContextUsed: 1024,
				Tools: []string{"read_file"}, CurrentJobID: g758Str("job-1"),
			},
		}},
		Guilds:   []Guild{{ID: "guild-1", Name: "Example Guild", IconColor: "#abcdef", OwnerID: "user-1", Template: g758Str("household")}},
		Channels: []Channel{{ID: "chan-1", GuildID: g758Str("guild-1"), Name: "general", Kind: "text", Position: 0}},
		Roles:    []Role{{ID: "role-1", GuildID: "guild-1", Name: "member", Position: 1, Permissions: 7, Scope: "any"}},
		Members:  []Member{{GuildID: "guild-1", UserID: "user-1", Roles: []string{"role-1"}, JoinedAt: "2024-01-01T00:00:00Z"}},
		Layout:   []LayoutItem{{Kind: "guild", ID: "guild-1"}},
		Approvals: []Approval{{
			ID: "ap-1", GuildID: "guild-1", ChannelID: "chan-1", RequesterID: "agent-1",
			ApproverID: "user-1", Summary: "read notes/a.md", Reason: "job-1",
			Status: ApprovalPending, CreatedAt: "2024-01-01T00:00:00Z",
		}},
		Jobs: []Job{{
			ID: "job-1", Title: "dispatched job", Project: "notes", Status: JobRunning,
			RequestedBy: "owner-1", Phase: "tools", Progress: 0.75, TokensIn: 10, TokensOut: 4,
			CreatedAt: "2024-01-01T00:00:00Z", UpdatedAt: "2024-01-01T00:00:30Z",
			Kind: "mention", GuildID: "guild-1", ChannelID: "chan-1", AgentID: "agent-1",
			Adapter: "local", Worker: "worker-1",
			Plan:      []PlannedTool{{Name: "read_file", Args: "{}", Need: 1}},
			ToolCalls: []ToolCall{{ID: "tc-1", Name: "read_file", Args: "{}", Status: "ok", Result: "done", DurationMS: 5}},
			History:   []JobTransition{{Status: JobQueued, At: "2024-01-01T00:00:00Z"}},
		}},
	}

	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal ready payload: %v", err)
	}
	var out ReadyPayload
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal ready payload: %v", err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("ready payload round trip differs:\n got %+v\nwant %+v", out, in)
	}
}
