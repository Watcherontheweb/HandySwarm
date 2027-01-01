//go:build windows

package chatwire

import (
	"context"
	"errors"
	"strings"

	"skeinworks/shim/internal/node/chattools"
	"skeinworks/shim/internal/node/winsandbox"
)

// windowsRunner runs commands in the Windows AppContainer + Job Object
// sandbox. Availability comes from the sandbox probe.
type windowsRunner struct {
	sb    *winsandbox.Sandbox
	rep   winsandbox.ProbeReport
	probe error
}

func newWindowsRunner() CommandRunner {
	sb, err := winsandbox.New(context.Background())
	r := &windowsRunner{sb: sb, probe: err}
	if sb != nil {
		r.rep = sb.Report()
	} else {
		r.rep, _ = winsandbox.Probe(context.Background())
	}
	return r
}

func (r *windowsRunner) Capabilities() chattools.Capabilities {
	c := chattools.Capabilities{Platform: "windows", Available: r.sb != nil && r.probe == nil && r.rep.Available && !r.rep.Blocked()}
	if !c.Available {
		c.Reason = chattools.CodeSandboxUnavailable
		for _, b := range r.rep.Blockers {
			_ = b
		}
	}
	return c
}

// windowsAuthorization builds the sandbox authorization. It is the only
// place in the app that sets Approved, and it is called only after the
// loop authorization was checked against the same bot, tool and exact
// arguments.
func windowsAuthorization(botID, botDisplayName, workspaceDir, decisionID string) winsandbox.Authorization {
	return winsandbox.Authorization{BotID: botID, BotDisplayName: botDisplayName, WorkspaceDir: workspaceDir, DecisionID: decisionID, Approved: true}
}

func (r *windowsRunner) RunCommand(ctx context.Context, ws *chattools.Workspace, req chattools.RunCommandRequest, auth chattools.Authorization) (chattools.RunCommandResult, error) {
	if !r.Capabilities().Available {
		return chattools.RunCommandResult{}, errors.New("sandbox_unavailable")
	}
	// chattools binds its own authorization to the bot and canonical
	// arguments; re-check it through the shared verifier before building
	// the sandbox authorization.
	if err := verifyCommandAuth(ws, req, auth); err != nil {
		return chattools.RunCommandResult{}, err
	}
	if reason := windowsListingCommand(req.Argv); reason != "" {
		return chattools.RunCommandResult{ExitCode: 1, Stderr: reason}, nil
	}
	decision := auth.Digest()
	if decision == "" {
		return chattools.RunCommandResult{}, ErrNotAuthorized
	}
	res, err := r.sb.Run(ctx, winsandbox.Request{
		Auth: windowsAuthorization(ws.BotID(), req.BotDisplayName, ws.Dir(), decision),
		Argv: req.Argv,
		Cwd:  req.Cwd,
	})
	if err != nil {
		return chattools.RunCommandResult{}, err
	}
	out := chattools.RunCommandResult{ExitCode: res.ExitCode, Stdout: string(res.Stdout), Stderr: string(res.Stderr), Truncated: res.Truncated, TimedOut: res.TimedOut, Duration: res.Duration}
	if msg := perUserProgramFailure(req.Argv, res.ExitCode, out.Stderr); msg != "" {
		out.Stderr = msg
	}
	if res.StartupStepAdded {
		// The runner started PowerShell in the bot folder (the Bot drive).
		// Say so, so the bot reads relative paths as inside its own folder.
		if out.Stderr != "" {
			out.Stderr += "\n"
		}
		out.Stderr += PowerShellStartupNote
	}
	return out, nil
}

var _ = strings.TrimSpace
