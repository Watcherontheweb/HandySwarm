//go:build !linux

package chattools

import (
	"context"
	"runtime"
)

// Executor on non-Linux platforms (Windows, macOS) always refuses run_command
// with CodePlatformUnsupported because no verified OS sandbox is wired in 0.1.
type Executor struct{}

// NewExecutor returns the non-Linux Executor.
func NewExecutor() *Executor {
	return &Executor{}
}

// CommandCapabilities honestly reports that run_command is unavailable on this OS.
func CommandCapabilities() Capabilities {
	return Capabilities{
		Available: false,
		Platform:  runtime.GOOS,
		Reason:    CodePlatformUnsupported,
	}
}

// RunCommand always refuses on Windows and macOS with a clear reason.
func (e *Executor) RunCommand(ctx context.Context, ws *Workspace, req RunCommandRequest, auth Authorization) (RunCommandResult, error) {
	if err := ws.checkOpen(); err != nil {
		return RunCommandResult{}, err
	}
	wantDigest, err := canonicalRunCommandDigest(ws.BotID(), req)
	if err != nil {
		if !auth.Valid() {
			return RunCommandResult{}, refuse(CodeUnauthorized, "missing tool authorization")
		}
		return RunCommandResult{}, err
	}
	if err := auth.verify(toolRunCommand, ws.BotID(), wantDigest); err != nil {
		return RunCommandResult{}, err
	}
	return RunCommandResult{}, refuse(CodePlatformUnsupported, "sandboxed command execution is only available on Linux in 0.1")
}
