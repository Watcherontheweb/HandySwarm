// Package remotejob defines the shared unit-of-work contract, security policy,
// server handler, and client interfaces for cross-machine job orchestration.
//
// Multiple paired machines are the normal execution path; local single-machine
// execution is the fallback. Model API keys always remain on the machine that
// owns the model and are never carried in Unit or Result payloads.
package remotejob

import (
	"context"
	"errors"
	"time"
)

// JobStatus tracks the lifecycle of a placed unit of work.
type JobStatus string

const (
	StatusQueued    JobStatus = "queued"
	StatusRunning   JobStatus = "running"
	StatusSucceeded JobStatus = "succeeded"
	StatusFailed    JobStatus = "failed"
	StatusCancelled JobStatus = "cancelled"
	StatusRejected  JobStatus = "rejected"
)

// Terminal reports whether a job status will no longer change.
func (s JobStatus) Terminal() bool {
	switch s {
	case StatusSucceeded, StatusFailed, StatusCancelled, StatusRejected:
		return true
	default:
		return false
	}
}

// Common errors returned by servers, clients, and dispatchers.
var (
	ErrNotAccepted     = errors.New("remotejob: receiving machine has not agreed to accept remote jobs")
	ErrMinorForbidden  = errors.New("remotejob: minor principal is not permitted to dispatch remote jobs")
	ErrModelNotAllowed = errors.New("remotejob: requested model is not allowed on this machine")
	ErrLimitExceeded   = errors.New("remotejob: request exceeds receiving machine limits")
	ErrBusy            = errors.New("remotejob: receiving machine is at concurrent job capacity")
	ErrNotFound        = errors.New("remotejob: job not found")
	ErrReplay          = errors.New("remotejob: replayed request nonce")
	ErrInvalidUnit     = errors.New("remotejob: invalid unit of work")
	ErrNoMachine       = errors.New("remotejob: no eligible machine available")
	ErrJunkOutput      = errors.New("remotejob: model returned empty or invalid output")
)

// FileInput carries a named file's contents for a review or coding unit.
type FileInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	SHA256  string `json:"sha256,omitempty"`
}

// FileOutput carries a modified or created file returned by a coding unit.
type FileOutput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	SHA256  string `json:"sha256,omitempty"`
}

// Limits bounds the resources a unit of work may consume.
type Limits struct {
	MaxTokens        int   `json:"max_tokens,omitempty"`
	MaxWallSeconds   int   `json:"max_wall_seconds,omitempty"`
	MaxBytes         int   `json:"max_bytes,omitempty"`
	MinContextTokens int   `json:"min_context_tokens,omitempty"`
	MinVRAMBytes     int64 `json:"min_vram_bytes,omitempty"`
}

// Unit is one self-contained unit of work submitted to a placed machine.
type Unit struct {
	JobID               string      `json:"job_id,omitempty"`
	Attempt             int         `json:"attempt,omitempty"`
	Role                string      `json:"role,omitempty"`
	Prompt              string      `json:"prompt"`
	SystemPrompt        string      `json:"system_prompt,omitempty"`
	Files               []FileInput `json:"files,omitempty"`
	RequiredModel       string      `json:"required_model,omitempty"`
	RequiredModelFamily string      `json:"required_model_family,omitempty"`
	ExcludeModelFamily  string      `json:"exclude_model_family,omitempty"`
	PassCondition       string         `json:"pass_condition,omitempty"`
	Limits              Limits         `json:"limits,omitempty"`
	DisableThinking     bool           `json:"disable_thinking,omitempty"`
	ResponseSchema      map[string]any `json:"response_schema,omitempty"`
	CallerPrincipal     string      `json:"caller_principal,omitempty"`
	CallerRole          string      `json:"caller_role,omitempty"`
}

// StatusView reports the live state of a submitted job.
type StatusView struct {
	JobID        string    `json:"job_id"`
	Status       JobStatus `json:"status"`
	MachineID    string    `json:"machine_id"`
	MachineLabel string    `json:"machine_label,omitempty"`
	Model        string    `json:"model,omitempty"`
	ModelFamily  string    `json:"model_family,omitempty"`
	StartedAt    time.Time `json:"started_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
	ElapsedMS    int64     `json:"elapsed_ms,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// Evidence records execution telemetry and verification signals for a completed unit.
type Evidence struct {
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
	DurationMS       int64  `json:"duration_ms,omitempty"`
	FinishReason     string `json:"finish_reason,omitempty"`
	ChecksPassed     bool   `json:"checks_passed,omitempty"`
	Notes            string `json:"notes,omitempty"`
}

// Result is the final output and provenance of a completed unit of work.
type Result struct {
	JobID        string       `json:"job_id"`
	Status       JobStatus    `json:"status"`
	Output       string       `json:"output,omitempty"`
	Files        []FileOutput `json:"files,omitempty"`
	Evidence     Evidence     `json:"evidence,omitempty"`
	MachineID    string       `json:"machine_id"`
	MachineLabel string       `json:"machine_label,omitempty"`
	Model        string       `json:"model,omitempty"`
	ModelFamily  string       `json:"model_family,omitempty"`
	Error        string       `json:"error,omitempty"`
}

// Target identifies a specific destination machine for a direct Client call.
type Target struct {
	MachineID    string `json:"machine_id"`
	MachineLabel string `json:"machine_label,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	Transport    string `json:"transport,omitempty"`
}

// Client is the low-level transport interface for submitting and tracking a
// unit of work on a specific placed machine.
type Client interface {
	Submit(ctx context.Context, target Target, unit Unit) (StatusView, error)
	Status(ctx context.Context, target Target, jobID string) (StatusView, error)
	Result(ctx context.Context, target Target, jobID string) (Result, error)
	Cancel(ctx context.Context, target Target, jobID string) (StatusView, error)
}

// Dispatcher is the placement-aware orchestration interface used by chunking,
// review, coding, and Team Board callers. Multiple paired machines are normal;
// local execution is the fallback.
type Dispatcher interface {
	SubmitPlaced(ctx context.Context, unit Unit) (StatusView, error)
	RunPlaced(ctx context.Context, unit Unit) (Result, error)
	Status(ctx context.Context, jobID string) (StatusView, error)
	Result(ctx context.Context, jobID string) (Result, error)
	Cancel(ctx context.Context, jobID string) (StatusView, error)
}

// ReceiverPolicy holds owner-configured limits on a machine that accepts
// remote jobs from paired household peers.
type ReceiverPolicy struct {
	AcceptRemoteJobs  bool     `json:"accept_remote_jobs"`
	AllowedModels     []string `json:"allowed_models,omitempty"`
	MaxPromptBytes    int      `json:"max_prompt_bytes,omitempty"`
	MaxFileBytes      int      `json:"max_file_bytes,omitempty"`
	MaxWallSeconds    int      `json:"max_wall_seconds,omitempty"`
	MaxConcurrent     int      `json:"max_concurrent,omitempty"`
	AllowMinorCallers bool     `json:"allow_minor_callers,omitempty"`
}

// EffectiveDefaults returns a copy of ReceiverPolicy with safe non-zero defaults.
func (p ReceiverPolicy) EffectiveDefaults() ReceiverPolicy {
	if p.MaxPromptBytes <= 0 {
		p.MaxPromptBytes = 256 * 1024
	}
	if p.MaxFileBytes <= 0 {
		p.MaxFileBytes = 2 * 1024 * 1024
	}
	if p.MaxWallSeconds <= 0 {
		p.MaxWallSeconds = 300
	}
	if p.MaxConcurrent <= 0 {
		p.MaxConcurrent = 1
	}
	return p
}
