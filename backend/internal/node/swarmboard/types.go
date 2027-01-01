// Package swarmboard implements a clean-room, local-only asynchronous message
// board for multi-agent teams with evidence-only enforcement, anti-sycophancy
// rules, per-agent unseen cursors, mention-wakes, separate verifier sign-off,
// least-privilege scoped agent credentials, and deterministic auto-stop guards.
package swarmboard

import "time"

// BoardMode controls how strictly posts on a team board are validated.
type BoardMode string

const (
	// ModeEvidenceOnly rejects opinion, vote, or bandwagon-only posts and
	// requires structured claims backed by a verification method or artifact.
	ModeEvidenceOnly BoardMode = "evidence_only"
	// ModeStructured allows structured coordination posts while still enforcing
	// anti-sycophancy rules (no blind agreement, revisions must cite an error).
	ModeStructured BoardMode = "structured"
)

// SessionStatus represents the plan-then-approve lifecycle of a team session.
type SessionStatus string

const (
	StatusPendingApproval SessionStatus = "pending_approval"
	StatusActive          SessionStatus = "active"
	StatusCompleted       SessionStatus = "completed"
	StatusStopped         SessionStatus = "stopped"
	StatusCancelled       SessionStatus = "cancelled"
)

// MemberRole defines a team member's responsibility on the board.
type MemberRole string

const (
	RoleCoordinator MemberRole = "coordinator"
	RoleWorker      MemberRole = "worker"
	RoleVerifier    MemberRole = "verifier"
)

// PostKind categorizes structured entries posted to a team board.
type PostKind string

const (
	KindPlan         PostKind = "plan"
	KindEvidence     PostKind = "evidence"
	KindChallenge    PostKind = "challenge"
	KindRevision     PostKind = "revision"
	KindVerification PostKind = "verification"
)

// CheckStatus states whether a claim or teammate output was independently verified.
type CheckStatus string

const (
	CheckVerified    CheckStatus = "verified"
	CheckIndependent CheckStatus = "independent_check"
	CheckNotChecked  CheckStatus = "not_checked"
	CheckFailed      CheckStatus = "failed"
)

// EvidenceArtifact records a local check or sandbox result supporting a post.
// Raw prompts and external URLs are never required or transmitted off-node.
type EvidenceArtifact struct {
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
	Ref     string `json:"ref,omitempty"`
	Passed  *bool  `json:"passed,omitempty"`
}

// BoardPost is a single immutable entry on a session's message board.
type BoardPost struct {
	Seq         int64             `json:"seq"`
	AuthorID    string            `json:"author_id"`
	AuthorRole  MemberRole        `json:"author_role"`
	Kind        PostKind          `json:"kind"`
	Claim       string            `json:"claim"`
	Method      string            `json:"method,omitempty"`
	CheckStatus CheckStatus       `json:"check_status"`
	CitedError  string            `json:"cited_error,omitempty"`
	Artifact    *EvidenceArtifact `json:"artifact,omitempty"`
	Mentions    []string          `json:"mentions,omitempty"`
	TokensUsed  int               `json:"tokens_used"`
	CreatedAt   time.Time         `json:"created_at"`
}

// MemberSpec defines a proposed or active agent in a team plan.
type MemberSpec struct {
	AgentID string     `json:"agent_id"`
	Role    MemberRole `json:"role"`
	Brief   string     `json:"brief"`
	Model   string     `json:"model,omitempty"`
}

// MemberState tracks a member's unread cursor, token spend, and stall status.
type MemberState struct {
	AgentID         string     `json:"agent_id"`
	Role            MemberRole `json:"role"`
	Brief           string     `json:"brief"`
	Model           string     `json:"model,omitempty"`
	LastCursor      int64      `json:"last_cursor"`
	TokensUsed      int        `json:"tokens_used"`
	PendingMentions int        `json:"pending_mentions"`
	LastPostSeq     int64      `json:"last_post_seq"`
	LastActiveAt    time.Time  `json:"last_active_at"`
	IdleSeconds     int        `json:"idle_seconds"`
	Stalled         bool       `json:"stalled"`
	ZeroTokenIdle   bool       `json:"zero_token_idle"`
}

// VerifierSignOff records the mandatory independent verifier gate before close.
type VerifierSignOff struct {
	SignedOff  bool              `json:"signed_off"`
	VerifierID string            `json:"verifier_id,omitempty"`
	Approved   bool              `json:"approved"`
	Summary    string            `json:"summary,omitempty"`
	Artifact   *EvidenceArtifact `json:"artifact,omitempty"`
	SignedAt   *time.Time        `json:"signed_at,omitempty"`
}

// BoardSession holds the full state of a plan-then-approve team board run.
// Scoped agent tokens are never serialized into session snapshots.
type BoardSession struct {
	ID             string          `json:"id"`
	Goal           string          `json:"goal"`
	Mode           BoardMode       `json:"mode"`
	Status         SessionStatus   `json:"status"`
	CreatedAt      time.Time       `json:"created_at"`
	ApprovedAt     *time.Time      `json:"approved_at,omitempty"`
	ClosedAt       *time.Time      `json:"closed_at,omitempty"`
	StopReason     string          `json:"stop_reason,omitempty"`
	TokenBudget    int             `json:"token_budget"`
	TokensUsed     int             `json:"tokens_used"`
	RoundBudget    int             `json:"round_budget"`
	RoundsUsed     int             `json:"rounds_used"`
	IdleTimeoutSec int             `json:"idle_timeout_sec"`
	Members        []MemberState   `json:"members"`
	Posts          []BoardPost     `json:"posts"`
	SignOff        VerifierSignOff `json:"sign_off"`
	RulesSource    string          `json:"rules_source"`
	RulesHash      string          `json:"rules_hash"`
}

// PlanRequest creates a new session in pending_approval state.
type PlanRequest struct {
	Goal           string       `json:"goal"`
	Mode           BoardMode    `json:"mode,omitempty"`
	TokenBudget    int          `json:"token_budget,omitempty"`
	RoundBudget    int          `json:"round_budget,omitempty"`
	IdleTimeoutSec int          `json:"idle_timeout_sec,omitempty"`
	Members        []MemberSpec `json:"members,omitempty"`
	RulesSource    string       `json:"rules_source,omitempty"`
}

// PostRequest submits a structured entry to an active board.
type PostRequest struct {
	AuthorID    string            `json:"author_id"`
	Kind        PostKind          `json:"kind"`
	Claim       string            `json:"claim"`
	Method      string            `json:"method,omitempty"`
	CheckStatus CheckStatus       `json:"check_status,omitempty"`
	CitedError  string            `json:"cited_error,omitempty"`
	Artifact    *EvidenceArtifact `json:"artifact,omitempty"`
	Mentions    []string          `json:"mentions,omitempty"`
	TokensUsed  int               `json:"tokens_used,omitempty"`
}

// ReadUnreadResult is returned when an agent polls the board with its cursor.
type ReadUnreadResult struct {
	SessionID       string        `json:"session_id"`
	AgentID         string        `json:"agent_id"`
	PreviousCursor  int64         `json:"previous_cursor"`
	NewCursor       int64         `json:"new_cursor"`
	Posts           []BoardPost   `json:"posts"`
	Mentioned       bool          `json:"mentioned"`
	ShouldWake      bool          `json:"should_wake"`
	SessionStatus   SessionStatus `json:"session_status"`
	TokensRemaining int           `json:"tokens_remaining"`
	RoundsRemaining int           `json:"rounds_remaining"`
}

// SignOffRequest records a separate verifier's review of the board.
type SignOffRequest struct {
	VerifierID string            `json:"verifier_id"`
	Approved   bool              `json:"approved"`
	Summary    string            `json:"summary"`
	Artifact   *EvidenceArtifact `json:"artifact,omitempty"`
}

// ProposedDefaults returns the proposed default settings for new team boards.
func ProposedDefaults() map[string]any {
	return map[string]any{
		"mode":             ModeEvidenceOnly,
		"token_budget":     12000,
		"round_budget":     24,
		"idle_timeout_sec": 120,
		"require_verifier": true,
		"label":            "proposed default",
	}
}
