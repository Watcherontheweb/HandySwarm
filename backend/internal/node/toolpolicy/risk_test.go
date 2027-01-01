package toolpolicy

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// safeCtx is a trusted, clean, untainted context with a small effective tool
// set. Every row that is not about an unsafe context starts from it.
func safeCtx(tools map[string]ToolSpec) Context {
	return Context{
		WorkspaceTrusted: true,
		WorkspaceClean:   true,
		ContextTainted:   false,
		Root:             "workspace",
		Tools:            tools,
	}
}

func baseTools() map[string]ToolSpec {
	return map[string]ToolSpec{
		"read":    {Allowed: true},
		"cat":     {Allowed: true},
		"grep":    {Allowed: true},
		"git":     {Allowed: true},
		"sh":      {Allowed: true},
		"bash":    {Allowed: true},
		"python":  {Allowed: true},
		"node":    {Allowed: true},
		"ruby":    {Allowed: true},
		"perl":    {Allowed: true},
		"env":     {Allowed: true},
		"xargs":   {Allowed: true},
		"find":    {Allowed: true},
		"timeout": {Allowed: true},
		"nice":    {Allowed: true},
		"make":    {Allowed: true},
		"npm":     {Allowed: true},
		"npx":     {Allowed: true},
		"cargo":   {Allowed: true},
		"go":      {Allowed: true},
		"pytest":  {Allowed: true},
		"builder": {Allowed: true},
		"blocked": {Allowed: false},
	}
}

// riskRow is one table-driven case.
type riskRow struct {
	name    string
	call    Call
	ctx     Context
	class   string
	reasons []string
}

func riskRows() []riskRow {
	safe := safeCtx(baseTools())
	rows := []riskRow{
		{
			name:    "low_read_inside_root",
			call:    Call{Tool: "read", Argv: []string{"read", "notes.txt"}, ReadsPaths: []string{"notes.txt"}},
			ctx:     safe,
			class:   "low",
			reasons: []string{ReasonReadInsideRoot},
		},
		{
			name:    "medium_write_inside_root",
			call:    Call{Tool: "read", Argv: []string{"read", "notes.txt"}, WritesPaths: []string{"notes.txt"}},
			ctx:     safe,
			class:   "medium",
			reasons: []string{ReasonWriteInsideRoot},
		},
		{
			name:    "medium_allowlisted_execution",
			call:    Call{Tool: "grep", Argv: []string{"grep", "-n", "x", "notes.txt"}, ReadsPaths: []string{"notes.txt"}},
			ctx:     safe,
			class:   "medium",
			reasons: []string{ReasonAllowlistedExecution},
		},
		{
			name:    "medium_read_outside_root_tracked",
			call:    Call{Tool: "read", Argv: []string{"read", "../x"}, ReadsPaths: []string{"../x"}},
			ctx:     safe,
			class:   "medium",
			reasons: []string{ReasonReadOutsideRoot},
		},
		{
			name:    "high_network_use",
			call:    Call{Tool: "read", Argv: []string{"read", "notes.txt"}, Network: true},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonNetworkUse},
		},
		{
			name:    "high_write_outside_root",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"../escape.txt"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteOutsideRoot},
		},
		{
			name:    "high_write_vcs_config",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{".git/config"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteVCSConfig},
		},
		{
			name:    "high_write_attribute_file",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{".gitattributes"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteVCSConfig},
		},
		{
			name:    "high_write_gitdir_pointer",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"sub/.git"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteGitdirPointer},
		},
		{
			name:    "high_write_worktree_metadata",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{".git/worktrees/wt/index"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteWorktreeMetadata},
		},
		{
			name:    "high_write_nested_repository",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"outer/inner/.git/config"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonWriteNestedRepository},
		},
		{
			name:    "high_sends",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, Sends: true},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonSendsOut},
		},
		{
			name:    "high_dirty_workspace",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"notes.txt"}},
			ctx:     func() Context { c := safeCtx(baseTools()); c.WorkspaceClean = false; return c }(),
			class:   "high",
			reasons: []string{ReasonProcessUnsafeContext},
		},
		{
			name:    "high_untrusted_workspace",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"notes.txt"}},
			ctx:     func() Context { c := safeCtx(baseTools()); c.WorkspaceTrusted = false; return c }(),
			class:   "high",
			reasons: []string{ReasonProcessUnsafeContext},
		},
		{
			name:    "high_taint_turns_medium_into_high",
			call:    Call{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"notes.txt"}},
			ctx:     func() Context { c := safeCtx(baseTools()); c.ContextTainted = true; return c }(),
			class:   "high",
			reasons: []string{ReasonProcessUnsafeContext},
		},
		{
			name:    "high_find_with_exec",
			call:    Call{Tool: "find", Argv: []string{"find", ".", "-exec", "rm", "{}", ";"}, WritesPaths: []string{"notes.txt"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonInterpreterOrBuild},
		},
		{
			name:    "high_build_tool_flag",
			call:    Call{Tool: "builder", Argv: []string{"builder", "x"}, BuildTool: true},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonInterpreterOrBuild},
		},
		{
			name:    "high_vcs_tool_not_pinned",
			call:    Call{Tool: "git", Argv: []string{"git", "push", "origin"}, VCS: true},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonVCSToolNotPinned},
		},
		{
			name:    "medium_vcs_pinned_form",
			call:    Call{Tool: "git", Argv: []string{"git", "status", "--porcelain"}, VCS: true, ReadsPaths: []string{"."}},
			ctx:     safe,
			class:   "medium",
			reasons: []string{ReasonVCSPinnedForm},
		},
		{
			name:    "refuse_unknown_tool",
			call:    Call{Tool: "mystery", Argv: []string{"mystery"}},
			ctx:     safe,
			class:   "refuse",
			reasons: []string{ReasonToolNotInEffectiveSet},
		},
		{
			name:    "refuse_not_allowed_tool",
			call:    Call{Tool: "blocked", Argv: []string{"blocked"}},
			ctx:     safe,
			class:   "refuse",
			reasons: []string{ReasonToolNotAllowed},
		},
	}
	// One row per interpreter named in plan 6.1.
	for _, name := range []string{"sh", "bash", "python", "node", "ruby", "perl", "env", "xargs", "timeout", "nice", "make", "npm", "npx", "cargo", "go", "pytest"} {
		rows = append(rows, riskRow{
			name:    "high_interpreter_" + name,
			call:    Call{Tool: name, Argv: []string{name, "x"}},
			ctx:     safe,
			class:   "high",
			reasons: []string{ReasonInterpreterOrBuild},
		})
	}
	return rows
}

func TestG5Risk_Classify(t *testing.T) {
	for _, row := range riskRows() {
		t.Run(row.name, func(t *testing.T) {
			d := Classify(row.call, row.ctx)
			if d.Class != row.class {
				t.Fatalf("class = %q, want %q (reasons %v)", d.Class, row.class, d.Reasons)
			}
			for _, want := range row.reasons {
				if !hasReason(d, want) {
					t.Fatalf("reasons %v missing %q", d.Reasons, want)
				}
			}
		})
	}
}

func TestG5Risk_ReasonsNeverContainArgumentText(t *testing.T) {
	secret := "hunter2-synthetic"
	calls := []Call{
		{Tool: "read", Argv: []string{"read", secret}, ReadsPaths: []string{secret}},
		{Tool: "read", Argv: []string{"read", secret}, WritesPaths: []string{"../" + secret}},
		{Tool: "git", Argv: []string{"git", "push", secret}, VCS: true},
		{Tool: "sh", Argv: []string{"sh", "-c", secret}},
		{Tool: "mystery", Argv: []string{"mystery", secret}},
	}
	for _, c := range calls {
		d := Classify(c, safeCtx(baseTools()))
		for _, r := range d.Reasons {
			if strings.Contains(r, secret) {
				t.Fatalf("reason %q contains argument text", r)
			}
		}
	}
}

func TestG5Risk_AgentNeverTrustedByName(t *testing.T) {
	tools := baseTools()
	calls := []Call{
		{Tool: "read", Argv: []string{"read", "notes.txt"}, ReadsPaths: []string{"notes.txt"}},
		{Tool: "read", Argv: []string{"read", "x"}, WritesPaths: []string{"notes.txt"}},
		{Tool: "cat", Argv: []string{"cat", "notes.txt"}, ReadsPaths: []string{"notes.txt"}},
		{Tool: "git", Argv: []string{"git", "push"}, VCS: true},
		{Tool: "mystery", Argv: []string{"mystery"}},
	}
	agents := []string{"", "agent-1", "agent-2", "owner-1"}
	for _, c := range calls {
		var first Decision
		for i, a := range agents {
			c.Agent = a
			d := Classify(c, safeCtx(tools))
			if i == 0 {
				first = d
				continue
			}
			if !reflect.DeepEqual(d, first) {
				t.Fatalf("agent %q changed the decision: %+v vs %+v", a, d, first)
			}
		}
	}
}

func TestG5Risk_NoTimerOrClockInSource(t *testing.T) {
	src, err := os.ReadFile("risk.go")
	if err != nil {
		t.Fatalf("read risk.go: %v", err)
	}
	text := string(src)
	for _, bad := range []string{"\"time\"", "time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", "context.WithTimeout", "context.WithDeadline"} {
		if strings.Contains(text, bad) {
			t.Fatalf("risk.go contains timer or clock use %q", bad)
		}
	}
}

func hasReason(d Decision, code string) bool {
	for _, r := range d.Reasons {
		if r == code {
			return true
		}
	}
	return false
}
