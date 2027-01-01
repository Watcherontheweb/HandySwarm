package dock

import (
	"errors"
	"fmt"
	"strings"
)

// Sandbox modes for docked agent instances (agent sandbox Phase 1).
const (
	ModeSandboxed   = "sandboxed"
	ModeUnsandboxed = "unsandboxed"
)

// Verified modes reported by the backend after checking the running process.
const (
	VerifiedSandboxed   = "sandboxed"
	VerifiedUnsandboxed = "unsandboxed"
	VerifiedNotPlatform = "not_sandboxed_platform"
	VerifiedUnknown     = "unknown"
)

// UnsandboxedConfirmWord is the confirmation a person must give to launch an
// agent unsandboxed.
const UnsandboxedConfirmWord = "UNSANDBOXED"

var (
	// ErrBadSandboxMode refuses a mode value other than sandboxed/unsandboxed.
	ErrBadSandboxMode = errors.New("dock: mode must be sandboxed or unsandboxed")
	// ErrSandboxUnavailable refuses a Sandboxed launch when the sandbox cannot
	// start or cannot be verified. It never falls back to unsandboxed.
	ErrSandboxUnavailable = errors.New("dock: sandboxed mode is not available")
	// ErrNoAgentCommand refuses a launch when no agent program can be found.
	ErrNoAgentCommand = errors.New("dock: no agent program was found for this adapter")
	// ErrConfirmRequired refuses an unsandboxed launch without confirmation.
	ErrConfirmRequired = errors.New("dock: launching unsandboxed needs confirmation")
	// ErrModeChangeWhileRunning refuses changing the mode of a running agent in place.
	ErrModeChangeWhileRunning = errors.New("dock: stop or restart the agent to change its mode")
	// ErrAgentExited refuses a launch whose agent program exited immediately.
	ErrAgentExited = errors.New("dock: the agent program exited right after starting")
)

// SandboxUnavailableError carries the plain reason a Sandboxed launch was refused.
type SandboxUnavailableError struct {
	Reason   string
	Blockers []string
}

func (e *SandboxUnavailableError) Error() string {
	return "Sandboxed mode is not available on this computer: " + e.Reason + ". The agent was not started."
}

func (e *SandboxUnavailableError) Is(target error) bool { return target == ErrSandboxUnavailable }

// LaunchReport is what a supervisor reports about a started process.
type LaunchReport struct {
	PID            int
	VerifiedMode   string
	Backend        string
	Limits         string // "systemd_user_scope", "prlimit" or "none"
	Scope          string
	Bridge         bool
	Platform       string
	LimitsDegraded bool
	// Lookups is true when the lookup socket was bound into this sandboxed
	// launch because the task held a lookup grant.
	Lookups bool
}

// Supervisor launches and stops real agent processes for instances.
type Supervisor interface {
	// Launch starts the instance's command in the requested mode and verifies
	// the result. On any failure nothing is left running.
	Launch(req LaunchRequest) (LaunchReport, error)
	// Stop ends the instance's process and everything it started, and waits
	// until they are gone.
	Stop(instanceID string) error
	// Running reports whether the supervisor still has a live process.
	Running(instanceID string) bool
	// Capability describes whether Sandboxed mode can be offered here.
	Capability() SandboxCapability
	// Close stops every supervised process.
	Close()
}

// LaunchRequest describes one process launch.
type LaunchRequest struct {
	InstanceID  string
	AdapterType string
	Mode        string
	Argv        []string
	WorkDir     string // instance private folder
	ProfileDir  string
	Token       string
	PinnedModel string
	RoutingMode string
	OnExit      func(instanceID string)
}

// SandboxCapability is the platform sandbox status shown to the GUI.
type SandboxCapability struct {
	Platform         string   `json:"platform"`
	SandboxAvailable bool     `json:"sandbox_available"`
	Backend          string   `json:"backend"`
	Reason           string   `json:"reason,omitempty"`
	Blockers         []string `json:"blockers,omitempty"`
	Limits           string   `json:"limits,omitempty"`
}

// NormalizeMode returns the requested mode; empty means sandboxed.
func NormalizeMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "":
		return ModeSandboxed, nil
	case ModeSandboxed, ModeUnsandboxed:
		return m, nil
	}
	return "", fmt.Errorf("%w: %q", ErrBadSandboxMode, mode)
}

// Inside-sandbox fixed paths and ports for the Phase 1 bridge.
const (
	SandboxHome       = "/home/agent"
	SandboxBridgeDir  = "/bridge"
	SandboxHelperPath = "/opt/handyswarm/skein-node"
	SandboxModelPort  = 18431
	SandboxToolsPort  = 18432
	// SandboxLookupPort is the inside-sandbox loopback port for socket 3
	// (lookups through the egress proxy). It is opened only when the task
	// holds a lookup grant.
	SandboxLookupPort = 18433
)
