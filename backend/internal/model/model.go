// Package model holds the SkeinWorks M6 wire types. Field names and JSON shapes match frontend/src/lib/types.ts
// exactly; the frontend is the contract.
package model

type AccountType string

const (
	Human AccountType = "human"
	Agent AccountType = "agent"
)

type AgentInfo struct {
	Title             string   `json:"title"`
	Model             string   `json:"model"`
	Host              string   `json:"host"` // generic label only, never a real hostname or address
	ContextWindow     int      `json:"context_window"`
	OutputReservation int      `json:"output_reservation"`
	ContextUsed       int      `json:"context_used"`
	Tools             []string `json:"tools"`
	CurrentJobID      *string  `json:"current_job_id,omitempty"`
	Directives        string   `json:"directives,omitempty"`
	SoulFile          string   `json:"soul_file,omitempty"`
	Voice             string   `json:"voice,omitempty"`
	AvatarIcon        string   `json:"avatar_icon,omitempty"`
	ApprovalLevel     string   `json:"approval_level,omitempty"`
	Archived          bool     `json:"archived,omitempty"`
	// AgentSoftware is the program that answers this bot: "" (the local model directly), "hermes", "opencode" or "openclaw".
	AgentSoftware string `json:"agent_software,omitempty"`
	// OwnLine asks for a reserved line on the model server so this bot never waits behind another one.
	OwnLine bool `json:"own_line,omitempty"`
	// Chat bot tools (slice S6). ToolsEnabled is off by default.
	ToolsEnabled     bool   `json:"tools_enabled,omitempty"`
	Paused           bool   `json:"paused,omitempty"`
	PausedReason     string `json:"paused_reason,omitempty"`
	ToolsUnsupported bool   `json:"tools_unsupported,omitempty"`
}

type User struct {
	ID          string      `json:"id"`
	Username    string      `json:"username"`
	DisplayName string      `json:"display_name"`
	AccountType AccountType `json:"account_type"`
	AvatarColor string      `json:"avatar_color"`
	Status      string      `json:"status"`
	Activity    *string     `json:"activity,omitempty"`
	GuardianID  *string     `json:"guardian_id,omitempty"`
	IsMinor     bool        `json:"is_minor,omitempty"`
	// AccountProfile is "administrator", "standard" or "kid" for people (filled in READY).
	AccountProfile string   `json:"account_profile,omitempty"`
	OwnerID     *string     `json:"owner_id,omitempty"`
	Agent       *AgentInfo  `json:"agent,omitempty"`
}

type Guild struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	IconColor string  `json:"icon_color"`
	OwnerID   string  `json:"owner_id"`
	Template  *string `json:"template"`
}

type Channel struct {
	ID         string   `json:"id"`
	GuildID    *string  `json:"guild_id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // text | category | dm
	ParentID   *string  `json:"parent_id"`
	Position   int      `json:"position"`
	Topic      string   `json:"topic,omitempty"`
	Recipients []string `json:"recipients,omitempty"`
	AgentIDs   []string `json:"agent_ids,omitempty"`
}

type Role struct {
	ID          string  `json:"id"`
	GuildID     string  `json:"guild_id"`
	Name        string  `json:"name"`
	Color       *string `json:"color"`
	Position    int     `json:"position"`
	Permissions uint64  `json:"permissions"`
	Hoist       bool    `json:"hoist"`
	Scope       string  `json:"scope"` // any | human | agent
}

type Member struct {
	GuildID  string   `json:"guild_id"`
	UserID   string   `json:"user_id"`
	Roles    []string `json:"roles"`
	JoinedAt string   `json:"joined_at"`
}

type ToolCall struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Args       string `json:"args"`
	Status     string `json:"status"` // running | waiting | approved | denied | expired | failed | cancelled | finished | blocked (legacy ok | error)
	Result     string `json:"result,omitempty"`
	DurationMS int    `json:"duration_ms,omitempty"`

	Summary       string `json:"summary,omitempty"`
	Detail        string `json:"detail,omitempty"`
	IsBinary      bool   `json:"is_binary,omitempty"`
	BinaryBytes   int    `json:"binary_bytes,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
	RequesterID   string `json:"requester_id,omitempty"`
	RequesterName string `json:"requester_name,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	ForMinor      bool   `json:"for_minor,omitempty"`
	GuardianID    string `json:"guardian_id,omitempty"`
	ActionPreview string `json:"action_preview,omitempty"`
	JobID         string `json:"job_id,omitempty"`
	// OutsideInfluence is true when text from other people, other bots,
	// files or the web influenced the turn that asked for this call.
	OutsideInfluence bool `json:"outside_influence,omitempty"`
	ProposalID       string `json:"proposal_id,omitempty"`
}

type Message struct {
	ID         string     `json:"id"`
	ChannelID  string     `json:"channel_id"`
	AuthorID   string     `json:"author_id"`
	Content    string     `json:"content"`
	CreatedAt  string     `json:"created_at"`
	Streaming  bool       `json:"streaming,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	Kind       string     `json:"kind,omitempty"`
	ApprovalID string     `json:"approval_id,omitempty"`
	JobID      string     `json:"job_id,omitempty"` // the job whose output this message streams
	Model      string     `json:"model,omitempty"`  // actual model ID that generated this reply
	ToolsUnsupported bool `json:"tools_unsupported,omitempty"`
	Intake           any  `json:"intake,omitempty"` // prompt intake view ("Understood as…"), filled in on copies sent to the interface
}

// Approval statuses. "expired" is a final status like approved/denied/canceled: an expired approval can never be
// approved or denied afterwards.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalCanceled = "canceled"
	ApprovalExpired  = "expired"
)

// ApprovalDecided reports whether an approval has reached a final status and can no longer be acted on.
func ApprovalDecided(status string) bool {
	switch status {
	case ApprovalApproved, ApprovalDenied, ApprovalCanceled, ApprovalExpired:
		return true
	}
	return false
}

type Approval struct {
	ID          string  `json:"id"`
	GuildID     string  `json:"guild_id"`
	ChannelID   string  `json:"channel_id"`
	RequesterID string  `json:"requester_id"`
	ApproverID  string  `json:"approver_id"`
	Summary     string  `json:"summary"`
	Reason      string  `json:"reason"`
	Status      string  `json:"status"` // pending | approved | denied | canceled | expired
	CreatedAt   string  `json:"created_at"`
	DecidedAt   *string `json:"decided_at,omitempty"`
}

type AuditEntry struct {
	ID        string `json:"id"`
	GuildID   string `json:"guild_id"`
	ActorID   string `json:"actor_id"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Detail    string `json:"detail"`
	Outcome   string `json:"outcome"` // allowed | blocked
	CreatedAt string `json:"created_at"`
}

// Job statuses. Seeded history also uses "active" (running before this shim existed) and "review".
const (
	JobQueued           = "queued"
	JobAwaitingApproval = "awaiting_approval"
	JobRunning          = "running"
	JobDone             = "done"
	JobFailed           = "failed"
	JobCanceled         = "canceled"
	JobRejected         = "rejected"
)

// JobTerminal reports whether a job can no longer change.
func JobTerminal(status string) bool {
	switch status {
	case JobDone, JobFailed, JobCanceled, JobRejected:
		return true
	}
	return false
}

// PlannedTool is one tool call a job is allowed to make, with the permission bits it needs. The plan is fixed when
// the job passes the guardrails; a worker that reports any other tool is stopped.
type PlannedTool struct {
	Name string `json:"name"`
	Args string `json:"args"`
	Need uint64 `json:"need"`
}

// JobTransition is one recorded status change.
type JobTransition struct {
	Status string `json:"status"`
	At     string `json:"at"`
	Note   string `json:"note,omitempty"`
}

type Job struct {
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	Project     string  `json:"project"`
	Status      string  `json:"status"`
	WorkerID    *string `json:"worker_id"`
	RequestedBy string  `json:"requested_by"`
	Phase       string  `json:"phase"`
	Progress    float64 `json:"progress"`
	TokensIn    int     `json:"tokens_in"`
	TokensOut   int     `json:"tokens_out"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
	Note        string  `json:"note,omitempty"`

	// Filled in on copies sent to the interface; never stored.
	NoteCode string            `json:"-"`
	NoteArgs map[string]string `json:"-"`

	// Dispatched jobs (absent on seeded history).
	Kind       string          `json:"kind,omitempty"` // mention | dm | job
	GuildID    string          `json:"guild_id,omitempty"`
	ChannelID  string          `json:"channel_id,omitempty"`
	AgentID    string          `json:"agent_id,omitempty"`
	Prompt     string          `json:"prompt,omitempty"`
	Plan       []PlannedTool   `json:"plan,omitempty"`
	Need       uint64          `json:"need,omitempty"`
	Grants     uint64          `json:"grants,omitempty"` // bits a guardian's approval granted for this job only
	ApprovalID string          `json:"approval_id,omitempty"`
	ApprovedBy string          `json:"approved_by,omitempty"`
	Adapter    string          `json:"adapter,omitempty"` // local | skeind
	Worker     string          `json:"worker,omitempty"`  // the worker the adapter reported
	MessageID  string          `json:"message_id,omitempty"`
	ToolCalls  []ToolCall      `json:"tool_calls,omitempty"`
	Output     string          `json:"output,omitempty"`
	History    []JobTransition `json:"history,omitempty"`
}

type LayoutItem struct {
	Kind   string   `json:"kind"` // guild | folder
	ID     string   `json:"id"`
	Name   string   `json:"name,omitempty"`
	Color  *string  `json:"color,omitempty"`
	Guilds []string `json:"guilds,omitempty"`
}

type ReadyPayload struct {
	UserID    string       `json:"user_id"`
	Users     []User       `json:"users"`
	Guilds    []Guild      `json:"guilds"`
	Channels  []Channel    `json:"channels"`
	Roles     []Role       `json:"roles"`
	Members   []Member     `json:"members"`
	Layout    []LayoutItem `json:"layout"`
	Approvals []Approval   `json:"approvals"`
	Jobs      []Job        `json:"jobs"`

	// Chat-only people (not administrators): the page shows only chat. AllowedRooms/AllowedBots are the lists an
	// administrator saved; absent means no list was saved.
	ChatOnly     bool     `json:"chat_only,omitempty"`
	AllowedRooms []string `json:"allowed_rooms,omitempty"`
	AllowedBots  []string `json:"allowed_bots,omitempty"`
	RoomsLimited bool     `json:"rooms_limited,omitempty"`
	BotsLimited  bool     `json:"bots_limited,omitempty"`
	// Readback is this person's saved read-aloud choice (per person, all their chats).
	Readback *bool `json:"readback,omitempty"`
}

// Event is one gateway frame: {"t": "...", "d": ...}.
type Event struct {
	T string `json:"t"`
	D any    `json:"d"`
}

// Clone returns a copy that shares no slices with j (jobs are updated in place under the store lock while copies
// are encoded outside it).
func (j *Job) Clone() Job {
	c := *j
	c.Plan = append([]PlannedTool(nil), j.Plan...)
	c.ToolCalls = append([]ToolCall(nil), j.ToolCalls...)
	c.History = append([]JobTransition(nil), j.History...)
	c.annotateNote()
	if j.WorkerID != nil {
		w := *j.WorkerID
		c.WorkerID = &w
	}
	return c
}

// Clone returns a copy that shares no slices with m.
func (m *Message) Clone() Message {
	c := *m
	c.ToolCalls = append([]ToolCall(nil), m.ToolCalls...)
	return c
}
