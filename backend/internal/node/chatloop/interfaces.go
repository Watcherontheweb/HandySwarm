// Package chatloop is the multi-round tool loop for bots in chat
// (chat bot tools, slice S4). It carries model tool calls through the
// existing policy, permission and guardrail checks, approvals, taint
// tracking and audit, and only then hands a call to an executor.
//
// The file tools, the command runners and the passkey approval store are
// built on other branches. The loop talks to them only through the small
// interfaces in this file, so it can be tested with stand-ins and wired to
// the real parts later.
package chatloop

import (
	"context"
	"time"

	"skeinworks/shim/internal/node/engines"
)

// Tool names of the 0.1 catalogue.
const (
	ToolReadFile    = "read_file"
	ToolListDir     = "list_dir"
	ToolSearchFiles = "search_files"
	ToolWriteFile   = "write_file"
	ToolRunCommand  = "run_command"
	// ToolSendToWebBot sends a message to a saved web bot (a webhook contact).
	ToolSendToWebBot = "send_to_webbot"
	// ToolSendToGrokBot is an older name for ToolSendToWebBot.
	ToolSendToGrokBot = "send_to_grokbot"
	ToolGenerateImage = "generate_image"
)

// Model is one chat model that understands tool calls. The engine client
// from slice S1 implements it.
type Model interface {
	Complete(ctx context.Context, req engines.ChatToolRequest) (engines.ChatToolReply, ModelInfo, error)
}

// ModelInfo reports facts about how the model answered.
type ModelInfo struct {
	// ToolsUnsupported is set when the model or provider cannot take tools
	// and answered as plain chat.
	ToolsUnsupported bool
}

// Call is one validated tool call handed to an executor.
type Call struct {
	ID        string
	Tool      string
	Arguments string // canonical JSON object
	BotID     string
	// BotDisplayName is the bot's display name, for the default git commit name.
	BotDisplayName string
}

// Authorization is the loop's explicit permission to run one checked call.
// It is bound to the bot, the tool and the exact canonical arguments. Its
// fields are unexported, so code outside this package cannot make one, and
// only the loop creates one, after the policy decision (and approval, when
// one was needed).
type Authorization struct {
	tool   string
	botID  string
	digest string
	valid  bool
}

// Digest returns the canonical argument digest the authorization is bound to.
func (a Authorization) Digest() string {
	if !a.valid {
		return ""
	}
	return a.digest
}

// Matches reports whether a is valid and bound to exactly this bot, tool and
// canonical argument digest. Executors must refuse a call when it is false.
func (a Authorization) Matches(botID, tool, digest string) bool {
	return a.valid && a.botID == botID && a.tool == tool && a.digest == digest
}

// Capabilities says what an executor can do on this computer. The loop asks
// the executor instead of assuming anything about the operating system, so
// Windows commands work as soon as the Windows executor reports them.
type Capabilities struct {
	FileTools      bool
	RunCommand     bool
	Platform       string
	CommandsReason string // fixed code when RunCommand is false
}

// Result is the bounded output of one executed call.
type Result struct {
	Content   string // text fed back to the model
	ExitCode  int
	Bytes     int
	Truncated bool
	// Source labels where the content came from for taint tracking, for
	// example "own_workspace_file". Empty means the tool's default.
	Source string
}

// Executor runs one checked call. Run must verify that auth matches the
// bot, tool and canonical arguments, and refuse otherwise.
type Executor interface {
	Capabilities() Capabilities
	Run(ctx context.Context, call Call, auth Authorization) (Result, error)
}

// Proposal is one call waiting for a person's decision.
type Proposal struct {
	ID          string
	TurnID      string
	// ConversationID is the chat the proposal belongs to.
	ConversationID string
	// Preview is a plain description of the call, including the content a
	// write would save.
	Preview string
	BotID       string
	RequesterID string
	ApproverID  string // the requester, or the guardian for a minor
	Minor       bool
	Tool        string
	Canonical   string // canonical JSON arguments shown on the card
	Digest      string
	Tainted     bool
	ExpiresAt   time.Time
}

// Decision outcomes.
const (
	DecisionApproved = "approved"
	DecisionDenied   = "denied"
	DecisionExpired  = "expired"
	DecisionChanged  = "changed"
)

// ApprovalDecision is the answer to a proposal.
type ApprovalDecision struct {
	Outcome    string
	ApproverID string
	GrantKind  string // once, direction, ... (audit only)
	// Digest is the canonical argument digest the approver saw. When it is
	// set and differs from the proposal, the call counts as changed.
	Digest string
}

// Approvals stores proposals and delivers decisions. Wait blocks until a
// decision arrives or ctx ends; it must not poll.
type Approvals interface {
	Propose(ctx context.Context, p Proposal) error
	Wait(ctx context.Context, proposalID string) (ApprovalDecision, error)
	// Close ends a proposal that will no longer be waited on (cancel,
	// restart). Later decisions for it are ignored.
	Close(proposalID string)
	// Open lists proposals still waiting in a conversation, for reload.
	Open(conversationID string) []Proposal
}

// AuditEntry is one audit record. It never carries file contents, argument
// values, prompt text or secrets: only ids, names, digests, sizes and fixed
// codes.
type AuditEntry struct {
	Kind       string `json:"kind"`
	TurnID     string `json:"turn_id"`
	BotID      string `json:"bot_id"`
	CallID     string `json:"call_id,omitempty"`
	Tool       string `json:"tool,omitempty"`
	ArgDigest  string `json:"arg_digest,omitempty"`
	Actor      string `json:"actor,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Reason     string `json:"reason,omitempty"`
	GrantKind  string `json:"grant_kind,omitempty"`
	Bytes      int    `json:"bytes,omitempty"`
	ExitCode   int    `json:"exit_code,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
}

// Audit receives audit entries.
type Audit interface {
	Record(e AuditEntry)
}

// Journal records calls that change something before and after they run,
// so a restart can mark them interrupted instead of running them again.
type Journal interface {
	Started(turnID, callID, tool, digest string) error
	Finished(turnID, callID, status string) error
	// Unfinished lists started calls with no finish record.
	Unfinished() []JournalEntry
	MarkInterrupted(turnID, callID string) error
}

// JournalEntry is one started call.
type JournalEntry struct {
	TurnID string
	CallID string
	Tool   string
	Digest string
}

// Settings reports the per-bot tool switch and pause state. It is read
// again before every call.
type Settings interface {
	ToolsEnabled(botID string) bool
	Paused(botID string) bool
	Pause(botID string)
}

// StandingGrant is one live standing approval.
type StandingGrant struct {
	Kind   string // time, always, modified, direction
	Tool   string
	Digest string // canonical argument digest; empty matches the tool
}

// Grants lists standing grants for a bot and revokes them when taint
// enters a turn.
type Grants interface {
	Live(botID string) []StandingGrant
	SuspendForTaint(botID string)
}
