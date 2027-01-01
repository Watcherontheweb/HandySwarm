//go:build !windows

package winsandbox

import "context"

// Probe always reports BlockerNotWindows on non-Windows operating systems.
func Probe(_ context.Context) (ProbeReport, error) {
	rep := ProbeReport{
		Available: false,
		Backend:   "none",
		Blockers:  []Blocker{BlockerNotWindows},
	}
	return rep, rep.Err()
}

// Run always fails closed on non-Windows operating systems.
func (s *Sandbox) Run(_ context.Context, _ Request) (Result, error) {
	return Result{}, refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerNotWindows))
}

// CleanupProfile is unavailable on non-Windows operating systems.
func CleanupProfile(_ string) error {
	return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerNotWindows))
}
