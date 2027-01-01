package chattools

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"skeinworks/shim/internal/node/runner"
)

const (
	DefaultCommandTimeout   = 60 * time.Second
	MaxCommandTimeout       = 60 * time.Second
	DefaultMaxOutputBytes   = 256 * 1024
	MaxCommandOutputBytes   = 256 * 1024
	MaxCommandArgs          = 128
	MaxCommandArgTotalBytes = 32 * 1024

	DefaultMaxProcs         = 32
	DefaultMaxMemBytes      = 512 * 1024 * 1024 // 512 MiB
	DefaultMaxFileSizeBytes = 16 * 1024 * 1024  // 16 MiB
	DefaultMaxOpenFiles     = 64
	DefaultMaxCPUSeconds    = 60

	killGracePeriod = 2 * time.Second
)

// ExecLimits caps resources for one sandboxed command invocation.
// Zero fields use safe defaults; values above the hard maximums are clamped.
type ExecLimits struct {
	MaxOutputBytes   int
	MaxProcs         int
	MaxMemBytes      int64
	MaxFileSizeBytes int64
	MaxOpenFiles     int
	MaxCPUSeconds    int
}

// RunCommandRequest describes one run_command call. Argv is always an explicit
// argument vector and never a shell command string.
type RunCommandRequest struct {
	Argv    []string
	Cwd     string        // optional relative directory inside the bot workspace
	Timeout time.Duration // optional; default and hard cap are 60s
	Limits  *ExecLimits   // optional tighter resource caps
	BotDisplayName string // optional; default git commit name on Windows
}

// RunCommandResult is the bounded output of RunCommand.
type RunCommandResult struct {
	ExitCode       int
	Stdout         string
	Stderr         string
	Truncated      bool
	DroppedBytes   int64
	TimedOut       bool
	Duration       time.Duration
	LimitsEnforced bool
	ArgHash        string
}

// BlockerNoPrlimit is reported in Capabilities.Blockers when /usr/bin/prlimit
// is missing on Linux and process/memory caps cannot be enforced.
const BlockerNoPrlimit runner.Blocker = "no_prlimit"

// Capabilities describes whether run_command is available on this host.
type Capabilities struct {
	Available bool
	Platform  string
	Reason    RefusalCode
	Blockers  []runner.Blocker
	Detail    string
}

func validateArgv(argv []string) error {
	if len(argv) == 0 {
		return refuse(CodeInvalidArgument, "command argv must not be empty")
	}
	if len(argv) > MaxCommandArgs {
		return refuse(CodeInvalidArgument, "command carries too many arguments")
	}
	if strings.TrimSpace(argv[0]) == "" {
		return refuse(CodeInvalidArgument, "command executable name is required")
	}
	total := 0
	for _, a := range argv {
		if !utf8.ValidString(a) || strings.ContainsRune(a, 0) {
			return refuse(CodeInvalidArgument, "command argument contains invalid UTF-8 or NUL byte")
		}
		total += len(a)
		if total > MaxCommandArgTotalBytes {
			return refuse(CodeInvalidArgument, "command arguments exceed maximum total length")
		}
	}
	return nil
}

func normalizeLimits(in *ExecLimits) ExecLimits {
	lim := ExecLimits{
		MaxOutputBytes:   DefaultMaxOutputBytes,
		MaxProcs:         DefaultMaxProcs,
		MaxMemBytes:      DefaultMaxMemBytes,
		MaxFileSizeBytes: DefaultMaxFileSizeBytes,
		MaxOpenFiles:     DefaultMaxOpenFiles,
		MaxCPUSeconds:    DefaultMaxCPUSeconds,
	}
	if in == nil {
		return lim
	}
	if in.MaxOutputBytes > 0 && in.MaxOutputBytes < lim.MaxOutputBytes {
		lim.MaxOutputBytes = in.MaxOutputBytes
	}
	if in.MaxProcs > 0 && in.MaxProcs < lim.MaxProcs {
		lim.MaxProcs = in.MaxProcs
	}
	if in.MaxMemBytes > 0 && in.MaxMemBytes < lim.MaxMemBytes {
		lim.MaxMemBytes = in.MaxMemBytes
	}
	if in.MaxFileSizeBytes > 0 && in.MaxFileSizeBytes < lim.MaxFileSizeBytes {
		lim.MaxFileSizeBytes = in.MaxFileSizeBytes
	}
	if in.MaxOpenFiles > 0 && in.MaxOpenFiles < lim.MaxOpenFiles {
		lim.MaxOpenFiles = in.MaxOpenFiles
	}
	if in.MaxCPUSeconds > 0 && in.MaxCPUSeconds < lim.MaxCPUSeconds {
		lim.MaxCPUSeconds = in.MaxCPUSeconds
	}
	return lim
}

func normalizeTimeout(d time.Duration) time.Duration {
	if d <= 0 || d > MaxCommandTimeout {
		return MaxCommandTimeout
	}
	return d
}

// RunCommand executes one authorized command using the default host Executor.
func RunCommand(ctx context.Context, ws *Workspace, req RunCommandRequest, auth Authorization) (RunCommandResult, error) {
	return NewExecutor().RunCommand(ctx, ws, req, auth)
}
