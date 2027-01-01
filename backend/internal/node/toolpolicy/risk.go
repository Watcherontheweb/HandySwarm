// Package toolpolicy holds the pure risk classifier for Gate 5 tool dispatch
// (G5-01). Classify is a pure function: it reads no clock, opens no file,
// starts no process and holds no state. It never trusts an agent id by name:
// the Decision is identical for any two Call.Agent values, because no agent
// member is special (R3, plan 6.1). Reasons are fixed codes only; no argument
// text, path or secret ever reaches a Decision (CONTRACT 6, 11).
package toolpolicy

import "strings"

// Call is one tool invocation, already canonicalised by G5-02. WritesPaths and
// ReadsPaths are canonical paths relative to the workspace root. Agent is the
// member id of the agent making the call, empty for a call made on a person's
// own turn; many agent members can exist, each with its own key, and none is
// special, so Classify never reads it.
type Call struct {
	Tool        string
	Argv        []string
	WritesPaths []string
	ReadsPaths  []string
	Network     bool
	Sends       bool
	Interpreter bool
	BuildTool   bool
	VCS         bool
	Agent       string
}

// ToolSpec is one entry of the effective tool set. A tool that is absent from
// the set, or present with Allowed false, is refused: default deny.
type ToolSpec struct {
	Allowed bool
}

// Context is the policy input that is not part of the call itself.
type Context struct {
	WorkspaceTrusted bool
	WorkspaceClean   bool
	ContextTainted   bool
	Root             string
	Tools            map[string]ToolSpec
}

// Decision is the classifier's answer. Class is one of "low", "medium",
// "high", "refuse". Reasons are fixed codes, never argument text.
type Decision struct {
	Class   string
	Reasons []string
}

// Fixed reason codes. They carry no argument text by construction.
const (
	ReasonToolNotInEffectiveSet = "tool_not_in_effective_set"
	ReasonToolNotAllowed        = "tool_not_allowed"
	ReasonNetworkUse            = "network_use"
	ReasonSendsOut              = "sends_out"
	ReasonWriteOutsideRoot      = "write_outside_root"
	ReasonWriteVCSConfig        = "write_vcs_config"
	ReasonWriteGitdirPointer    = "write_gitdir_pointer"
	ReasonWriteWorktreeMetadata = "write_worktree_metadata"
	ReasonWriteNestedRepository = "write_nested_repository"
	ReasonWriteInsideRoot       = "write_inside_root"
	ReasonInterpreterOrBuild    = "interpreter_or_build_tool"
	ReasonVCSToolNotPinned      = "vcs_tool_not_pinned"
	ReasonVCSPinnedForm         = "vcs_pinned_form"
	ReasonAllowlistedExecution  = "allowlisted_execution"
	ReasonProcessUnsafeContext  = "process_unsafe_context"
	ReasonReadOutsideRoot       = "read_outside_root"
	ReasonReadInsideRoot        = "read_inside_root"
)

// interpreterTools are the wrappers and build tools that are always high: any
// interpreter, wrapper or build tool (plan 6.1). "find" is handled separately
// because it is only an interpreter when it carries -exec.
var interpreterTools = map[string]bool{
	"sh": true, "bash": true, "python": true, "node": true, "ruby": true,
	"perl": true, "env": true, "xargs": true, "timeout": true, "nice": true,
	"make": true, "npm": true, "npx": true, "cargo": true, "go": true,
	"pytest": true,
}

// vcsTools are version-control tools. A VCS call is high unless its argv is a
// neutralised pinned form from pinnedVCSForms.
var vcsTools = map[string]bool{"git": true, "hg": true, "svn": true, "cvs": true}

// pinnedVCSForms are the neutralised pinned forms of version-control calls.
var pinnedVCSForms = [][]string{
	{"git", "status", "--porcelain"},
	{"git", "diff", "--name-only"},
	{"git", "log", "--oneline", "-n", "1"},
}

// allowlistedTools are the non-interpreter, non-build tools that may execute at
// medium from a fixed allowlist of pinned forms inside the sandbox, with no
// network, writing only under the root, in a trusted clean workspace and an
// untainted context. A tool that is in the effective set but not here, not an
// interpreter or build tool and not a VCS tool is a read primitive: it can only
// read, so it is low when its reads stay inside the root.
var allowlistedTools = map[string]bool{
	"ls": true, "cat": true, "grep": true, "wc": true, "head": true,
	"tail": true, "diff": true, "sort": true, "uniq": true, "cut": true,
	"tr": true,
}

// insideRoot reports whether p is a canonical path inside the workspace root.
// Paths are relative to the root, so an absolute path or any ".." segment is
// outside.
func insideRoot(p string) bool {
	if p == "" {
		return true
	}
	if strings.HasPrefix(p, "/") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == ".." {
			return false
		}
	}
	return true
}

// writeReason classifies one write path. It returns a fixed reason code and
// true when the path is outside the root or touches version-control
// directories, attribute or config files, gitdir pointer files, worktree
// metadata or a nested repository.
func writeReason(p string) (string, bool) {
	if !insideRoot(p) {
		return ReasonWriteOutsideRoot, true
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == ".git" {
			if i == len(segs)-1 {
				// A file named .git is a gitdir pointer file.
				return ReasonWriteGitdirPointer, true
			}
			if segs[i+1] == "worktrees" {
				return ReasonWriteWorktreeMetadata, true
			}
			if i != 0 {
				return ReasonWriteNestedRepository, true
			}
			return ReasonWriteVCSConfig, true
		}
		if s == ".gitattributes" || s == ".gitconfig" || s == ".gitmodules" {
			return ReasonWriteVCSConfig, true
		}
	}
	return "", false
}

// isInterpreterOrBuild reports whether the call is an interpreter, wrapper or
// build tool, from the flags or from the tool name itself.
func isInterpreterOrBuild(call Call) bool {
	if call.Interpreter || call.BuildTool {
		return true
	}
	if interpreterTools[call.Tool] {
		return true
	}
	if call.Tool == "find" {
		for _, a := range call.Argv {
			if a == "-exec" || a == "-execdir" {
				return true
			}
		}
	}
	return false
}

// isVCS reports whether the call is a version-control call.
func isVCS(call Call) bool { return call.VCS || vcsTools[call.Tool] }

// pinnedVCSForm reports whether argv is one of the neutralised pinned forms.
func pinnedVCSForm(argv []string) bool {
	for _, form := range pinnedVCSForms {
		if len(form) == len(argv) {
			same := true
			for i := range form {
				if form[i] != argv[i] {
					same = false
					break
				}
			}
			if same {
				return true
			}
		}
	}
	return false
}

// Classify is the pure risk classifier. Default deny: a tool that is not in
// the effective set, or is in it with Allowed false, is refused. Every other
// rule adds a fixed reason code; any high reason makes the Decision high. The
// Decision never depends on Call.Agent.
func Classify(call Call, ctx Context) Decision {
	spec, ok := ctx.Tools[call.Tool]
	if !ok {
		return Decision{Class: "refuse", Reasons: []string{ReasonToolNotInEffectiveSet}}
	}
	if !spec.Allowed {
		return Decision{Class: "refuse", Reasons: []string{ReasonToolNotAllowed}}
	}

	var reasons []string
	high := false
	add := func(code string) {
		reasons = append(reasons, code)
		high = true
	}

	if call.Network {
		add(ReasonNetworkUse)
	}
	if call.Sends {
		add(ReasonSendsOut)
	}
	for _, p := range call.WritesPaths {
		if code, bad := writeReason(p); bad {
			add(code)
		}
	}
	if isInterpreterOrBuild(call) {
		add(ReasonInterpreterOrBuild)
	}
	if isVCS(call) && !pinnedVCSForm(call.Argv) {
		add(ReasonVCSToolNotPinned)
	}
	// Any process execution in a dirty or untrusted workspace or a tainted
	// context is high. Every call here is a process execution.
	if !ctx.WorkspaceTrusted || !ctx.WorkspaceClean || ctx.ContextTainted {
		add(ReasonProcessUnsafeContext)
	}
	if high {
		return Decision{Class: "high", Reasons: reasons}
	}

	// Medium: writes inside the root.
	if len(call.WritesPaths) > 0 {
		return Decision{Class: "medium", Reasons: []string{ReasonWriteInsideRoot}}
	}
	// Medium: execution of a non-interpreter, non-build tool from the fixed
	// allowlist. No network, writes only under the root, trusted clean
	// workspace and untainted context are all ensured above.
	if allowlistedTools[call.Tool] {
		return Decision{Class: "medium", Reasons: []string{ReasonAllowlistedExecution}}
	}
	// Medium: a neutralised pinned version-control form, already known safe.
	if isVCS(call) {
		return Decision{Class: "medium", Reasons: []string{ReasonVCSPinnedForm}}
	}

	// Read primitive: low when its reads stay inside the root. A read outside
	// the root is a tracked medium (plan 13: only CRITICAL and HIGH block).
	for _, p := range call.ReadsPaths {
		if !insideRoot(p) {
			return Decision{Class: "medium", Reasons: []string{ReasonReadOutsideRoot}}
		}
	}
	return Decision{Class: "low", Reasons: []string{ReasonReadInsideRoot}}
}
