// Package chatwire connects the chat tool turn loop (chatloop) to the real
// app: the bot workspace tools (chattools), the model engine client, and
// the stored journal, audit and safety counters.
package chatwire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/chattools"
)

// CommandRunner runs one authorized command in a bot workspace. Each
// platform supplies its own; the Windows sandbox can be plugged in later.
type CommandRunner interface {
	Capabilities() chattools.Capabilities
	RunCommand(ctx context.Context, ws *chattools.Workspace, req chattools.RunCommandRequest, auth chattools.Authorization) (chattools.RunCommandResult, error)
}

type hostRunner struct{}

func (hostRunner) Capabilities() chattools.Capabilities { return chattools.CommandCapabilities() }

func (hostRunner) RunCommand(ctx context.Context, ws *chattools.Workspace, req chattools.RunCommandRequest, auth chattools.Authorization) (chattools.RunCommandResult, error) {
	return chattools.RunCommand(ctx, ws, req, auth)
}

// unavailableRunner reports commands as unavailable with a fixed reason.
type unavailableRunner struct{ reason chattools.RefusalCode }

func (u unavailableRunner) Capabilities() chattools.Capabilities {
	return chattools.Capabilities{Available: false, Platform: runtime.GOOS, Reason: u.reason}
}

func (u unavailableRunner) RunCommand(context.Context, *chattools.Workspace, chattools.RunCommandRequest, chattools.Authorization) (chattools.RunCommandResult, error) {
	return chattools.RunCommandResult{}, errors.New("chatwire: commands unavailable")
}

// DefaultCommandRunner returns the command runner for this platform. On
// Linux it is the sandboxed runner. On Windows commands stay unavailable
// until the Windows sandbox is merged; elsewhere they are unavailable.
func DefaultCommandRunner() CommandRunner {
	if runtime.GOOS == "linux" {
		return hostRunner{}
	}
	if runtime.GOOS == "windows" {
		return newWindowsRunner()
	}
	return unavailableRunner{reason: chattools.CodePlatformUnsupported}
}

// Executor adapts chattools to chatloop.Executor.
type Executor struct {
	workspaces *chattools.Manager
	runner     CommandRunner
}

// NewExecutor builds an executor over the bot workspace manager.
func NewExecutor(m *chattools.Manager, runner CommandRunner) *Executor {
	if runner == nil {
		runner = DefaultCommandRunner()
	}
	return &Executor{workspaces: m, runner: runner}
}

func (e *Executor) Capabilities() chatloop.Capabilities {
	c := chatloop.Capabilities{FileTools: e.workspaces != nil, Platform: runtime.GOOS}
	if e.runner != nil {
		rc := e.runner.Capabilities()
		c.RunCommand = rc.Available
		if !rc.Available {
			c.CommandsReason = string(rc.Reason)
			if c.CommandsReason == "" {
				c.CommandsReason = "sandbox_unavailable"
			}
		}
	}
	return c
}

type writeArgs struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode"`
}

type readArgs struct {
	Path       string `json:"path"`
	OffsetLine int    `json:"offset_line"`
	MaxLines   int    `json:"max_lines"`
}

type listArgs struct {
	Path       string `json:"path"`
	MaxEntries int    `json:"max_entries"`
}

type searchArgs struct {
	Query      string `json:"query"`
	Path       string `json:"path"`
	MaxMatches int    `json:"max_matches"`
}

type runArgs struct {
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
}

// tidyPath accepts the harmless spellings models often use for a path
// inside the workspace: a leading "./" and a trailing "/". It never
// rewrites "..", absolute paths or anything else the file tools refuse.
func tidyPath(p string) string {
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") && !strings.HasSuffix(p, "../") {
		p = strings.TrimRight(p, "/")
	}
	if p == "" || p == "./" {
		return "."
	}
	return p
}

func decodeStrict(args string, v any) error {
	dec := json.NewDecoder(strings.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid_arguments")
	}
	return nil
}

func writeRequest(args string) (chattools.WriteFileRequest, error) {
	var a writeArgs
	if err := decodeStrict(args, &a); err != nil {
		return chattools.WriteFileRequest{}, err
	}
	mode := chattools.WriteMode(a.Mode)
	if mode == "" {
		mode = chattools.WriteModeOverwrite
	}
	return chattools.WriteFileRequest{Path: a.Path, Content: a.Content, Mode: mode}, nil
}

func runRequest(args string) (chattools.RunCommandRequest, error) {
	var a runArgs
	if err := decodeStrict(args, &a); err != nil {
		return chattools.RunCommandRequest{}, err
	}
	return chattools.RunCommandRequest{Argv: a.Argv, Cwd: a.Cwd}, nil
}

// ErrNotAuthorized is returned when the loop authorization does not match
// the call, or chattools refuses the derived authorization.
var ErrNotAuthorized = errors.New("chatwire: call is not authorized")

// checkAuth verifies the loop authorization is bound to this exact call.
func checkAuth(call chatloop.Call, auth chatloop.Authorization) error {
	if !auth.Matches(call.BotID, call.Tool, chatloop.CanonicalDigest(call.BotID, call.Tool, call.Arguments)) {
		return ErrNotAuthorized
	}
	return nil
}

// Run executes one checked call.
func (e *Executor) Run(ctx context.Context, call chatloop.Call, auth chatloop.Authorization) (chatloop.Result, error) {
	if e.workspaces == nil {
		return chatloop.Result{}, errors.New("chatwire: no workspace manager")
	}
	mutating := call.Tool == chatloop.ToolWriteFile || call.Tool == chatloop.ToolRunCommand
	if mutating {
		if err := checkAuth(call, auth); err != nil {
			return chatloop.Result{}, err
		}
	} else if auth.Digest() != "" {
		if err := checkAuth(call, auth); err != nil {
			return chatloop.Result{}, err
		}
	}
	ws, err := e.workspaces.Open(call.BotID)
	if err != nil {
		return chatloop.Result{}, err
	}
	defer ws.Close()
	switch call.Tool {
	case chatloop.ToolReadFile:
		var a readArgs
		if err := decodeStrict(call.Arguments, &a); err != nil {
			return chatloop.Result{}, err
		}
		a.Path = tidyPath(a.Path)
		res, err := chattools.ReadFile(ctx, ws, chattools.ReadFileRequest{Path: a.Path, OffsetLine: a.OffsetLine, MaxLines: a.MaxLines})
		if err != nil {
			return chatloop.Result{}, err
		}
		return chatloop.Result{Content: res.Content, Bytes: len(res.Content), Truncated: res.Truncated, Source: "own_workspace_file"}, nil
	case chatloop.ToolListDir:
		var a listArgs
		if err := decodeStrict(call.Arguments, &a); err != nil {
			return chatloop.Result{}, err
		}
		if a.Path != "" {
			a.Path = tidyPath(a.Path)
		}
		res, err := chattools.ListDir(ctx, ws, chattools.ListDirRequest{Path: a.Path, MaxEntries: a.MaxEntries})
		if err != nil {
			return chatloop.Result{}, err
		}
		var b strings.Builder
		for _, en := range res.Entries {
			fmt.Fprintf(&b, "%s\t%s\t%d\n", en.Kind, en.Name, en.Size)
		}
		return chatloop.Result{Content: b.String(), Bytes: b.Len(), Truncated: res.Truncated, Source: "own_workspace_file"}, nil
	case chatloop.ToolSearchFiles:
		var a searchArgs
		if err := decodeStrict(call.Arguments, &a); err != nil {
			return chatloop.Result{}, err
		}
		if a.Path != "" {
			a.Path = tidyPath(a.Path)
		}
		res, err := chattools.SearchFiles(ctx, ws, chattools.SearchFilesRequest{Query: a.Query, Path: a.Path, MaxMatches: a.MaxMatches})
		if err != nil {
			return chatloop.Result{}, err
		}
		var b strings.Builder
		for _, m := range res.Matches {
			fmt.Fprintf(&b, "%s:%d: %s\n", m.Path, m.Line, m.Text)
		}
		return chatloop.Result{Content: b.String(), Bytes: b.Len(), Truncated: res.Truncated, Source: "own_workspace_file"}, nil
	case chatloop.ToolWriteFile:
		req, err := writeRequest(call.Arguments)
		if err != nil {
			return chatloop.Result{}, err
		}
		req.Path = tidyPath(req.Path)
		// The chattools authorization is derived only here, after the loop
		// authorization was checked against this bot, tool and arguments.
		ca, err := chattools.AuthorizeWriteFile(call.BotID, req)
		if err != nil {
			return chatloop.Result{}, err
		}
		res, err := chattools.WriteFile(ctx, ws, req, ca)
		if err != nil {
			return chatloop.Result{}, err
		}
		return chatloop.Result{Content: fmt.Sprintf("Wrote %s (%d bytes).", res.Path, res.BytesWritten), Bytes: res.BytesWritten}, nil
	case chatloop.ToolRunCommand:
		req, err := runRequest(call.Arguments)
		if err != nil {
			return chatloop.Result{}, err
		}
		req.BotDisplayName = call.BotDisplayName
		ca, err := chattools.AuthorizeRunCommand(call.BotID, req)
		if err != nil {
			return chatloop.Result{}, err
		}
		res, err := e.runner.RunCommand(ctx, ws, req, ca)
		if err != nil {
			return chatloop.Result{}, err
		}
		out := res.Stdout
		if res.Stderr != "" {
			out += "\n" + res.Stderr
		}
		out += fmt.Sprintf("\n(exit code %d)", res.ExitCode)
		return chatloop.Result{Content: out, ExitCode: res.ExitCode, Bytes: len(out), Truncated: res.Truncated}, nil
	}
	return chatloop.Result{}, errors.New("unknown_tool")
}

// CommandBlockers lists the command runner's blocker codes, for the
// capabilities route.
func (e *Executor) CommandBlockers() []string {
	if e.runner == nil {
		return nil
	}
	var out []string
	for _, b := range e.runner.Capabilities().Blockers {
		out = append(out, string(b))
	}
	return out
}
