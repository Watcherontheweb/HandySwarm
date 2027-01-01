// Package winsandbox runs commands for a HandySwarm chat bot inside a
// Windows AppContainer and Job Object without administrator rights.
//
// Security invariants enforced by this package:
//   - Fail closed: if the startup probe fails on this machine, or on any
//     non-Windows OS, Run refuses with ErrSandboxUnavailable and never falls
//     back to unsandboxed execution.
//   - Explicit authorization: every Run call must carry a non-zero
//     Authorization value naming the bot, its workspace, and the policy
//     decision/grant ID.
//   - Zero network capabilities: the per-bot AppContainer is created with zero
//     capabilities (no internetClient, no privateNetworkClientServer).
//   - Workspace-only writes: ACLs are granted only to the bot's workspace
//     directory, never to user profile roots or system directories.
//   - Job Object before resume: every child process is created suspended,
//     assigned to a Job Object with KILL_ON_JOB_CLOSE, process/memory/CPU
//     limits, UI restrictions, and no breakaway, and only then resumed.
//   - Argv-only execution: commands are passed as an argument list, never a
//     shell string; .bat/.cmd scripts are refused; executables are resolved
//     without searching the current working directory.
//   - Safe error messages: refusal errors carry fixed codes only and never
//     include argument text, paths, environment values, or secrets.
package winsandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Reason is a fixed machine-readable refusal code.
type Reason string

const (
	ReasonNone               Reason = ""
	ReasonUnauthorized       Reason = "unauthorized"
	ReasonSandboxUnavailable Reason = "sandbox_unavailable"
	ReasonEmptyArgv          Reason = "empty_argv"
	ReasonUnsafeExecutable   Reason = "unsafe_executable"
	ReasonUnsafeArgument     Reason = "unsafe_argument"
	ReasonInvalidWorkspace   Reason = "invalid_workspace"
	ReasonPathEscape         Reason = "path_escape"
	ReasonUnsafePath         Reason = "unsafe_path"
	ReasonCommandNotFound    Reason = "command_not_found"
	ReasonTimeout            Reason = "timeout"
	ReasonCanceled           Reason = "canceled"
	ReasonProcessError       Reason = "process_error"
)

// Sentinel refusal errors. Messages are fixed strings and never contain
// user arguments, file paths, environment values, or secrets.
var (
	ErrUnauthorized       = errors.New("winsandbox: command invocation is not authorized")
	ErrSandboxUnavailable = errors.New("winsandbox: windows sandbox is unavailable")
	ErrEmptyArgv          = errors.New("winsandbox: command argv is empty")
	ErrUnsafeExecutable   = errors.New("winsandbox: executable type is refused")
	ErrUnsafeArgument     = errors.New("winsandbox: command argument is unsafe")
	ErrInvalidWorkspace   = errors.New("winsandbox: workspace path is invalid")
	ErrPathEscape         = errors.New("winsandbox: path escapes bot workspace")
	ErrUnsafePath         = errors.New("winsandbox: unsafe device or network path")
	ErrCommandNotFound    = errors.New("winsandbox: executable not found in safe path")
	ErrTimeout            = errors.New("winsandbox: command timed out")
	ErrCanceled           = errors.New("winsandbox: command canceled")
)

// RefusalError is a typed refusal returned when validation, policy, or
// sandbox enforcement rejects an invocation.
type RefusalError struct {
	Reason  Reason
	Err     error
	Details string // fixed safe diagnostic code only
}

func (e *RefusalError) Error() string {
	if e == nil {
		return ""
	}
	base := "winsandbox: refused"
	if e.Err != nil {
		base = e.Err.Error()
	}
	if e.Details != "" {
		return fmt.Sprintf("%s (%s)", base, e.Details)
	}
	return base
}

func (e *RefusalError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func refuse(reason Reason, sentinel error, details string) error {
	return &RefusalError{Reason: reason, Err: sentinel, Details: details}
}

// Blocker is a fixed code naming one reason the Windows sandbox cannot run.
type Blocker string

const (
	BlockerNotWindows    Blocker = "not_windows"
	BlockerMissingAPI    Blocker = "missing_win32_api"
	BlockerAppContainer  Blocker = "appcontainer_failed"
	BlockerJobObject     Blocker = "job_object_failed"
	BlockerACLFailed     Blocker = "acl_failed"
	BlockerProcessLaunch Blocker = "probe_launch_failed"
)

// ProbeReport describes whether the Windows sandbox is verified and ready on
// this computer.
type ProbeReport struct {
	Available bool
	Backend   string
	Blockers  []Blocker
	// Limits lists what commands inside the Windows sandbox cannot do, so
	// the app and the model can be told honestly. Empty off Windows.
	Limits []CommandLimit
}

// Blocked reports whether any blocker prevents sandboxed execution.
func (r ProbeReport) Blocked() bool {
	return !r.Available || len(r.Blockers) > 0
}

// Err returns an error wrapping ErrSandboxUnavailable when any blocker is
// present, or nil when the sandbox is verified ready.
func (r ProbeReport) Err() error {
	if !r.Blocked() {
		return nil
	}
	if len(r.Blockers) == 0 {
		return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, "not_available")
	}
	names := make([]string, 0, len(r.Blockers))
	for _, b := range r.Blockers {
		names = append(names, string(b))
	}
	return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, strings.Join(names, ","))
}

// Authorization proves that the node policy engine explicitly authorized this
// command invocation for a specific bot and workspace. A zero or incomplete
// Authorization is always refused before any OS handle is created.
type Authorization struct {
	// BotID identifies the bot whose AppContainer profile and workspace are used.
	BotID string
	// BotDisplayName is the bot's display name, used as the default git commit
	// name when the repository sets none. Optional; "Bot" is used when empty.
	BotDisplayName string
	// WorkspaceDir is the absolute path to the bot's private workspace directory.
	WorkspaceDir string
	// DecisionID is the non-empty policy decision or passkey grant ID.
	DecisionID string
	// Approved must be explicitly true.
	Approved bool
}

// Validate checks that Authorization is complete and explicitly approved.
func (a Authorization) Validate() error {
	if !a.Approved {
		return refuse(ReasonUnauthorized, ErrUnauthorized, "not_approved")
	}
	if strings.TrimSpace(a.BotID) == "" {
		return refuse(ReasonUnauthorized, ErrUnauthorized, "missing_bot_id")
	}
	if strings.TrimSpace(a.WorkspaceDir) == "" {
		return refuse(ReasonUnauthorized, ErrUnauthorized, "missing_workspace")
	}
	if strings.TrimSpace(a.DecisionID) == "" {
		return refuse(ReasonUnauthorized, ErrUnauthorized, "missing_decision_id")
	}
	return nil
}

// Resource and output limit defaults and hard ceilings.
const (
	DefaultTimeout        = 60 * time.Second
	MaxTimeout            = 10 * time.Minute
	DefaultMaxOutputBytes = 256 * 1024 // 256 KiB
	MaxAllowedOutputBytes = 4 * 1024 * 1024
	DefaultMaxProcesses   = uint32(16)
	MaxAllowedProcesses   = uint32(64)
	DefaultMaxMemoryBytes = uintptr(512 * 1024 * 1024) // 512 MiB
	MaxAllowedMemoryBytes = uintptr(2 * 1024 * 1024 * 1024)
	DefaultMaxCPUTime     = 60 * time.Second
	MaxAllowedCPUTime     = 10 * time.Minute
)

// Limits caps time, output, process count, committed memory, and CPU time for
// one sandboxed command. Zero fields use defaults; values above hard ceilings
// are clamped.
type Limits struct {
	Timeout        time.Duration
	MaxOutputBytes int
	MaxProcesses   uint32
	MaxMemoryBytes uintptr
	MaxCPUTime     time.Duration
}

// DefaultLimits returns the safe default limits for a chat bot command.
func DefaultLimits() Limits {
	return Limits{
		Timeout:        DefaultTimeout,
		MaxOutputBytes: DefaultMaxOutputBytes,
		MaxProcesses:   DefaultMaxProcesses,
		MaxMemoryBytes: DefaultMaxMemoryBytes,
		MaxCPUTime:     DefaultMaxCPUTime,
	}
}

// normalize fills zero fields with defaults and clamps values to safe ceilings.
func (l Limits) normalize() Limits {
	d := DefaultLimits()
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	} else if l.Timeout > MaxTimeout {
		l.Timeout = MaxTimeout
	}
	if l.MaxOutputBytes <= 0 {
		l.MaxOutputBytes = d.MaxOutputBytes
	} else if l.MaxOutputBytes > MaxAllowedOutputBytes {
		l.MaxOutputBytes = MaxAllowedOutputBytes
	}
	if l.MaxProcesses == 0 {
		l.MaxProcesses = d.MaxProcesses
	} else if l.MaxProcesses > MaxAllowedProcesses {
		l.MaxProcesses = MaxAllowedProcesses
	}
	if l.MaxMemoryBytes == 0 {
		l.MaxMemoryBytes = d.MaxMemoryBytes
	} else if l.MaxMemoryBytes > MaxAllowedMemoryBytes {
		l.MaxMemoryBytes = MaxAllowedMemoryBytes
	}
	if l.MaxCPUTime <= 0 {
		l.MaxCPUTime = d.MaxCPUTime
	} else if l.MaxCPUTime > MaxAllowedCPUTime {
		l.MaxCPUTime = MaxAllowedCPUTime
	}
	return l
}

// Request describes one sandboxed command execution.
type Request struct {
	// Auth is the explicit policy authorization for this run.
	Auth Authorization
	// Argv is the command and arguments as a slice (never a shell string).
	Argv []string
	// Cwd is an optional directory relative to Auth.WorkspaceDir.
	Cwd string
	// Env holds optional extra environment variables; only keys present in
	// AllowEnv and not on the deny list are passed to the child.
	Env map[string]string
	// AllowEnv lists environment variable names that Env is allowed to set.
	AllowEnv []string
	// ExtraPathDirs optionally lists validated absolute read-only tool
	// directories (such as a Git or Python install folder) searched when
	// resolving bare command names. Never searched: CWD, workspace, UNC, or
	// device paths.
	ExtraPathDirs []string
	// Limits overrides default resource and output limits when non-zero.
	Limits Limits
}

// Result holds the outcome of one sandboxed command execution.
type Result struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	TimedOut  bool
	Canceled  bool
	Duration  time.Duration
	// StartupStepAdded is true when the runner put the fixed PowerShell
	// start-up step (Bot drive at the workspace) in front of the bot's
	// -Command text. The bot's own command text is kept exactly.
	StartupStepAdded bool
}

// Sandbox runs authorized commands inside per-bot Windows AppContainers with
// Job Object limits. Construct with New(ctx), which probes the host first.
type Sandbox struct {
	report ProbeReport
}

// New probes the host and returns a ready Sandbox, or fails closed with
// ErrSandboxUnavailable if any isolation check fails.
func New(ctx context.Context) (*Sandbox, error) {
	rep, err := Probe(ctx)
	if err != nil {
		return nil, err
	}
	return &Sandbox{report: rep}, nil
}

// Report returns the startup probe report for this Sandbox.
func (s *Sandbox) Report() ProbeReport {
	if s == nil {
		return ProbeReport{Available: false, Backend: "none", Blockers: []Blocker{BlockerAppContainer}}
	}
	return s.report
}
