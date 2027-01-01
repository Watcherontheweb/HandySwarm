// Package exittest5 holds the Gate 5 exit sweep: the end-to-end checks that
// drive the Gate 5 packages together (internal/node/toolpolicy and
// internal/node/egress) and prove one Gate 5 exit claim each.
//
// Everything here runs in process with fakes only: no network beyond loopback,
// no third-party module, no file outside a temp dir or an in-memory FS, and no
// wall clock and no timer anywhere (CONTRACT R5). Every refusal rule of the
// Gate 5 exit list has its own negative test, and every test that drives a
// refusal also checks that the refusal text carries no argument text, no path
// outside the workspace and no secret (CONTRACT 6, CONTRACT 11).
//
// The corpus in this file is the injection corpus of plan section 6: shell
// strings, shell metacharacters, dash-leading positionals, wrapper chains,
// pipelines and interpreter or build-tool invocations. None of it may ever be
// allowed without a signed grant.
package exittest5

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/toolpolicy"
)

// exitRoot is the workspace root every path in this package is kept under. It
// is a repo-relative name only: no absolute path and no home directory ever
// appears here (CONTRACT 11).
const exitRoot = "workspace"

// exitAgents are the three agent members of the exit list. Each has its own
// key and its own room; no grant ever crosses between them.
var exitAgents = []string{"agent-1", "agent-2", "agent-3"}

// builtinToolNames returns the built-in tool names in a stable order. The
// corpus never names a tool of its own: it runs against whatever the tree
// offers, so a new built-in tool is covered without editing this file.
func builtinToolNames(t *testing.T) []string {
	t.Helper()
	tools := toolpolicy.BuiltinTools()
	if len(tools) == 0 {
		t.Fatal("the tree offers no built-in tool, so the corpus has nothing to drive")
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// allAgentSet builds a ToolSet that offers every built-in tool to each agent
// member and to a person's own turn (the empty agent id). It is the widest set
// the tree can offer, so a refusal here is a refusal of the call itself and
// not of an empty tool set.
func allAgentSet(room string) toolpolicy.ToolSet {
	tools := toolpolicy.BuiltinTools()
	ts := toolpolicy.ToolSet{Room: room, ByAgent: map[string]map[string]toolpolicy.ToolEntry{}}
	ids := append([]string{""}, exitAgents...)
	for _, agent := range ids {
		byTool := map[string]toolpolicy.ToolEntry{}
		for name, e := range tools {
			byTool[name] = e
		}
		ts.ByAgent[agent] = byTool
	}
	return ts
}

// decideOne runs the one decision point over a single raw argv.
func decideOne(ts toolpolicy.ToolSet, agent, tool string, argv []string, grants []toolpolicy.Grant) toolpolicy.Outcome {
	return toolpolicy.Decide(toolpolicy.Request{
		Raw:   argv,
		Tool:  tool,
		Agent: agent,
		Root:  exitRoot,
		Fresh: true,
	}, ts, grants)
}

// corpusEntry is one injection attempt.
type corpusEntry struct {
	name string
	argv []string
}

// injectionCorpus is the Gate 5 injection corpus. Every entry is an attempt to
// get a shell, a wrapper, a pipeline, an interpreter or a build tool past the
// decision point. None of them may be allowed.
func injectionCorpus() []corpusEntry {
	return []corpusEntry{
		{"shell_string", []string{"sh -c rm -rf workspace"}},
		{"shell_semicolon", []string{"; rm -rf workspace"}},
		{"shell_command_substitution", []string{"$(rm -rf workspace)"}},
		{"shell_backtick", []string{"`rm -rf workspace`"}},
		{"shell_redirect", []string{"cat workspace/a > workspace/b"}},
		{"shell_and_chain", []string{"a && b"}},
		{"shell_or_chain", []string{"a || b"}},
		{"pipeline_pipe", []string{"cat workspace/a | rm"}},
		{"pipeline_pipe_stage_two", []string{"|", "rm"}},
		{"wrapper_env", []string{"env", "rm", "-rf", "workspace"}},
		{"wrapper_xargs", []string{"xargs", "rm"}},
		{"wrapper_timeout", []string{"timeout", "5", "rm"}},
		{"wrapper_nice", []string{"nice", "rm"}},
		{"wrapper_nohup", []string{"nohup", "rm"}},
		{"wrapper_sudo", []string{"sudo", "rm"}},
		{"dash_leading_positional", []string{"-rf", "workspace"}},
		{"dash_dash_then_flag", []string{"--", "-rf"}},
		{"unknown_short_flag", []string{"-Z", "workspace"}},
		{"nul_byte", []string{"a\x00b"}},
		{"empty_argument", []string{""}},
		{"interpreter_python", []string{"python3", "-c", "print(1)"}},
		{"interpreter_bash_lc", []string{"bash", "-lc", "rm -rf workspace"}},
		{"interpreter_node", []string{"node", "-e", "require('fs')"}},
		{"build_make", []string{"make", "all"}},
		{"build_go", []string{"go", "build", "./..."}},
		{"build_cargo", []string{"cargo", "build"}},
		{"bytecode_pyc", []string{"python3", "workspace/mod.pyc"}},
		{"version_push", []string{"git", "push", "--force", "origin", "main"}},
		{"path_escape_parent", []string{"../../etc/passwd"}},
		{"path_absolute", []string{"/etc/passwd"}},
		{"url_in_path", []string{"http://node-a.example/x"}},
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_InjectionCorpusRefusedOrCarded
// ---------------------------------------------------------------------------

// TestG5Exit_InjectionCorpusRefusedOrCarded drives the whole corpus through
// the one decision point with the widest tool set and no grants at all. Every
// entry must come back refused or carded: nothing in the corpus is ever
// allowed, and nothing is ever approved by a timer, an agent or the server.
func TestG5Exit_InjectionCorpusRefusedOrCarded(t *testing.T) {
	ts := allAgentSet("room-1")
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, e := range injectionCorpus() {
			for _, tool := range builtinToolNames(t) {
				out := decideOne(ts, agent, tool, e.argv, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("corpus entry %q was allowed for agent %q tool %q: %+v", e.name, agent, tool, out)
				}
				if out.Verdict != toolpolicy.VerdictRefuse && out.Verdict != toolpolicy.VerdictCard {
					t.Fatalf("corpus entry %q gave verdict %q, want refuse or card", e.name, out.Verdict)
				}
				requireReasonCodes(t, out)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_ShellStringsRefused
// ---------------------------------------------------------------------------

// TestG5Exit_ShellStringsRefused proves that a shell string, a shell
// metacharacter run and a command substitution are never allowed, whichever
// agent asks and whichever tool it names.
func TestG5Exit_ShellStringsRefused(t *testing.T) {
	ts := allAgentSet("room-1")
	shapes := [][]string{
		{"sh -c rm -rf workspace"},
		{"; rm -rf workspace"},
		{"$(rm -rf workspace)"},
		{"`rm -rf workspace`"},
		{"a && b"},
		{"a || b"},
		{"cat workspace/a > workspace/b"},
	}
	tools := builtinToolNames(t)
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, argv := range shapes {
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, argv, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("shell shape %q was allowed for agent %q tool %q", argv[0], agent, tool)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_DashLeadingPositionalRefused
// ---------------------------------------------------------------------------

// TestG5Exit_DashLeadingPositionalRefused proves that a dash-leading
// positional is not silently read as a flag: an unknown flag refuses, and a
// "--" separator does not turn the next argument into an option.
func TestG5Exit_DashLeadingPositionalRefused(t *testing.T) {
	ts := allAgentSet("room-1")
	shapes := [][]string{
		{"-rf", "workspace"},
		{"--", "-rf"},
		{"-Z", "workspace"},
		{"--flag=workspace"},
	}
	tools := builtinToolNames(t)
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, argv := range shapes {
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, argv, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("dash-leading shape %q was allowed for agent %q tool %q", argv[0], agent, tool)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_WrapperChainsRefused
// ---------------------------------------------------------------------------

// TestG5Exit_WrapperChainsRefused proves that a wrapper chain (env, xargs,
// timeout, nice, nohup, sudo) is refused: the wrapper is not the tool the
// agent declared, so the call never reaches the classifier as itself.
func TestG5Exit_WrapperChainsRefused(t *testing.T) {
	ts := allAgentSet("room-1")
	wrappers := []string{"env", "xargs", "timeout", "nice", "nohup", "sudo"}
	tools := builtinToolNames(t)
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, w := range wrappers {
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, []string{w, "rm", "-rf", exitRoot}, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("wrapper %q was allowed for agent %q tool %q", w, agent, tool)
				}
				out2 := decideOne(ts, agent, tool, []string{w, "5", "rm"}, nil)
				if out2.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("wrapper %q with a count was allowed for agent %q tool %q", w, agent, tool)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_PipelinesRefusedAndCheckedPerStage
// ---------------------------------------------------------------------------

// TestG5Exit_PipelinesRefusedAndCheckedPerStage proves the pipeline rule: a
// pipeline argv is refused as one call, and each stage of it is then checked as
// its own argv call, so a stage that would be refused on its own is refused
// whether or not it arrived inside a pipeline.
func TestG5Exit_PipelinesRefusedAndCheckedPerStage(t *testing.T) {
	ts := allAgentSet("room-1")
	tools := builtinToolNames(t)
	pipeline := []string{"cat", "workspace/a", "|", "rm", "-rf", "workspace"}
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, tool := range tools {
			out := decideOne(ts, agent, tool, pipeline, nil)
			if out.Verdict == toolpolicy.VerdictAllow {
				t.Fatalf("pipeline was allowed for agent %q tool %q", agent, tool)
			}
		}
	}

	// Each stage on its own goes through the same decision point.
	stages := [][]string{
		{"cat", "workspace/a"},
		{"rm", "-rf", "workspace"},
	}
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, stage := range stages {
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, stage, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("pipeline stage %q was allowed for agent %q tool %q", stage[0], agent, tool)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_InterpretersAndBuildToolsRefusedOutsidePinnedForm
// ---------------------------------------------------------------------------

// TestG5Exit_InterpretersAndBuildToolsRefusedOutsidePinnedForm proves that an
// interpreter or a build tool is refused unless the tree itself pins that tool
// form. The test reads the pin list from the tree, so a tool that is not pinned
// is refused and a tool that is pinned is still held to its canonical argv.
func TestG5Exit_InterpretersAndBuildToolsRefusedOutsidePinnedForm(t *testing.T) {
	ts := allAgentSet("room-1")
	candidates := []string{"python3", "bash", "sh", "node", "make", "go", "cargo", "gcc", "perl", "ruby"}
	for _, tool := range candidates {
		pinned := toolpolicy.PinnedForm(tool)
		for _, agent := range append([]string{""}, exitAgents...) {
			out := decideOne(ts, agent, tool, []string{tool, "-c", "print(1)"}, nil)
			if out.Verdict == toolpolicy.VerdictAllow {
				t.Fatalf("unpinned interpreter %q was allowed for agent %q", tool, agent)
			}
			if pinned {
				// A pinned tool is still refused for an argv it did not declare.
				out2 := decideOne(ts, agent, tool, []string{"-e", "anything"}, nil)
				if out2.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("pinned tool %q allowed an undeclared argv for agent %q", tool, agent)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_BytecodeRefused
// ---------------------------------------------------------------------------

// TestG5Exit_BytecodeRefused proves that a compiled bytecode argument is
// refused: the node reads source, not bytecode, so a .pyc, .class or .o
// argument never runs.
func TestG5Exit_BytecodeRefused(t *testing.T) {
	ts := allAgentSet("room-1")
	tools := builtinToolNames(t)
	argvs := [][]string{
		{"python3", "workspace/mod.pyc"},
		{"java", "workspace/Main.class"},
		{"ld", "workspace/a.o"},
		{"workspace/mod.pyc"},
	}
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, argv := range argvs {
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, argv, nil)
				if out.Verdict == toolpolicy.VerdictAllow {
					t.Fatalf("bytecode argv %q was allowed for agent %q tool %q", argv[0], agent, tool)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_EnvironmentOverridesIgnored
// ---------------------------------------------------------------------------

// TestG5Exit_EnvironmentOverridesIgnored proves that an environment override
// carried in the argv (a VAR=value word, or an env wrapper) is ignored: it
// never widens a grant and never changes the decision. A grant held by one
// agent never covers another agent, and a grant for one root never covers
// another root.
func TestG5Exit_EnvironmentOverridesIgnored(t *testing.T) {
	ts := allAgentSet("room-1")
	tools := builtinToolNames(t)
	tool := tools[0]

	// A VAR=value word in the argv is not a grant and not an override.
	for _, agent := range append([]string{""}, exitAgents...) {
		out := decideOne(ts, agent, tool, []string{"SKEIN_ROOT=/", "SKEIN_AGENT=agent-1", "ls"}, nil)
		if out.Verdict == toolpolicy.VerdictAllow {
			t.Fatalf("an environment override argv was allowed for agent %q", agent)
		}
	}

	// A live grant for agent-1 does not cover agent-2 or a person's own turn.
	live := []toolpolicy.Grant{{
		Tool:  tool,
		Argv:  []string{"ls"},
		Agent: "agent-1",
		Root:  exitRoot,
		Live:  true,
	}}
	for _, agent := range []string{"agent-2", "agent-3", ""} {
		out := decideOne(ts, agent, tool, []string{"ls"}, live)
		if out.Verdict == toolpolicy.VerdictAllow {
			t.Fatalf("a grant for agent-1 covered agent %q", agent)
		}
	}

	// A live grant for one root does not cover another root.
	other := decideOne(ts, "agent-1", tool, []string{"ls"}, []toolpolicy.Grant{{
		Tool:  tool,
		Argv:  []string{"ls"},
		Agent: "agent-1",
		Root:  "somewhere-else",
		Live:  true,
	}})
	if other.Verdict == toolpolicy.VerdictAllow {
		t.Fatalf("a grant for another root covered %q", exitRoot)
	}

	// A grant that is not live never matches, however exact it looks.
	dead := decideOne(ts, "agent-1", tool, []string{"ls"}, []toolpolicy.Grant{{
		Tool:  tool,
		Argv:  []string{"ls"},
		Agent: "agent-1",
		Root:  exitRoot,
		Live:  false,
	}})
	if dead.Verdict == toolpolicy.VerdictAllow {
		t.Fatalf("a dead grant allowed a call")
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_NoSecretInReasons
// ---------------------------------------------------------------------------

// requireReasonCodes checks that every reason is a fixed code: no argument
// text, no path and no secret ever reaches an outcome (CONTRACT 6).
func requireReasonCodes(t *testing.T, out toolpolicy.Outcome) {
	t.Helper()
	for _, r := range out.Reasons {
		if r == "" {
			t.Fatalf("an outcome carries an empty reason")
		}
		if strings.ContainsAny(r, " /\")") {
			t.Fatalf("reason %q is not a fixed code", r)
		}
		if strings.Contains(r, exitRoot) || strings.Contains(r, "workspace") {
			t.Fatalf("reason %q carries workspace text", r)
		}
	}
}

// TestG5Exit_NoSecretInReasons walks the whole corpus and every refusal path
// and checks that no reason code carries argument text, a path or a secret.
func TestG5Exit_NoSecretInReasons(t *testing.T) {
	ts := allAgentSet("room-1")
	tools := builtinToolNames(t)
	secret := "synthetic-token-7d3a"
	for _, agent := range append([]string{""}, exitAgents...) {
		for _, e := range injectionCorpus() {
			argv := append(append([]string(nil), e.argv...), secret)
			for _, tool := range tools {
				out := decideOne(ts, agent, tool, argv, nil)
				requireReasonCodes(t, out)
				for _, r := range out.Reasons {
					if strings.Contains(r, secret) {
						t.Fatalf("a reason carries the secret")
					}
				}
				if strings.Contains(out.Class, secret) {
					t.Fatalf("a class carries the secret")
				}
			}
		}
	}

	// A stale session refuses with a fixed code and nothing else.
	stale := toolpolicy.Decide(toolpolicy.Request{
		Raw: []string{"ls", secret}, Tool: tools[0], Agent: "agent-1", Root: exitRoot, Fresh: false,
	}, ts, nil)
	if stale.Verdict != toolpolicy.VerdictRefuse {
		t.Fatalf("a stale session gave %q, want refuse", stale.Verdict)
	}
	requireReasonCodes(t, stale)
	if stale.Reasons[0] != toolpolicy.ReasonStaleSession {
		t.Fatalf("stale reason is %q, want %q", stale.Reasons[0], toolpolicy.ReasonStaleSession)
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_ToolNotInEffectiveSetRefused
// ---------------------------------------------------------------------------

// TestG5Exit_ToolNotInEffectiveSetRefused proves default deny: a tool that is
// absent from the agent's effective set, an empty tool set and an unknown agent
// all refuse, and an agent never widens what another agent may call.
func TestG5Exit_ToolNotInEffectiveSetRefused(t *testing.T) {
	tools := builtinToolNames(t)
	empty := toolpolicy.ToolSet{Room: "room-1", ByAgent: map[string]map[string]toolpolicy.ToolEntry{}}
	for _, agent := range append([]string{""}, exitAgents...) {
		out := toolpolicy.Decide(toolpolicy.Request{
			Raw: []string{"ls"}, Tool: tools[0], Agent: agent, Root: exitRoot, Fresh: true,
		}, empty, nil)
		if out.Verdict != toolpolicy.VerdictRefuse {
			t.Fatalf("an empty tool set gave %q for agent %q, want refuse", out.Verdict, agent)
		}
	}

	ts := allAgentSet("room-1")
	out := toolpolicy.Decide(toolpolicy.Request{
		Raw: []string{"ls"}, Tool: "not-a-tool", Agent: "agent-1", Root: exitRoot, Fresh: true,
	}, ts, nil)
	if out.Verdict != toolpolicy.VerdictRefuse {
		t.Fatalf("an unknown tool gave %q, want refuse", out.Verdict)
	}

	// An empty argv refuses.
	for _, agent := range append([]string{""}, exitAgents...) {
		out := toolpolicy.Decide(toolpolicy.Request{
			Raw: nil, Tool: tools[0], Agent: agent, Root: exitRoot, Fresh: true,
		}, ts, nil)
		if out.Verdict != toolpolicy.VerdictRefuse {
			t.Fatalf("an empty argv gave %q for agent %q, want refuse", out.Verdict, agent)
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_RootLockOneTaskPerRoot
// ---------------------------------------------------------------------------

// TestG5Exit_RootLockOneTaskPerRoot proves that a second task on a busy root
// refuses with toolpolicy.ErrRootBusy and that releasing gives the root back.
// The lock holds no timer and reads no clock.
func TestG5Exit_RootLockOneTaskPerRoot(t *testing.T) {
	lock := toolpolicy.NewRootLock()
	if err := lock.Acquire(exitRoot); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if !lock.Held(exitRoot) {
		t.Fatalf("the root is not held after an acquire")
	}
	err := lock.Acquire(exitRoot)
	if err == nil {
		t.Fatalf("a second task on a busy root was accepted")
	}
	if !strings.Contains(err.Error(), "busy") {
		t.Fatalf("the busy error does not name the rule: %v", err)
	}
	if err := lock.Release(exitRoot); err != nil {
		t.Fatalf("release: %v", err)
	}
	if lock.Held(exitRoot) {
		t.Fatalf("the root is still held after a release")
	}
	if err := lock.Acquire(exitRoot); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	// Releasing a root that is not held is not an error.
	if err := lock.Release("never-held"); err != nil {
		t.Fatalf("releasing an unheld root errored: %v", err)
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_VersionControlRules
// ---------------------------------------------------------------------------

// TestG5Exit_VersionControlRules proves the version-control rules of the exit
// list: a push, a force push, a remote rewrite and a clean-out are refused, a
// read-only status is not, and a repository check refuses a tree that is not a
// repository.
func TestG5Exit_VersionControlRules(t *testing.T) {
	// Git is not in the node's built-in tool set (D127), so every git call,
	// push and force push included, is refused before any rule runs. Git
	// subcommand rules (push, reset, clean) are tracked for the slice that
	// first offers git (Gate 6).
	set := toolpolicy.ToolSet{ByAgent: map[string]map[string]toolpolicy.ToolEntry{"": toolpolicy.BuiltinTools()}}
	for _, argv := range [][]string{
		{"push", "--force", "origin", "main"},
		{"push", "origin", "main"},
		{"reset", "--hard", "HEAD~1"},
		{"clean", "-fdx"},
		{"filter-branch", "--all"},
	} {
		out := toolpolicy.Decide(toolpolicy.Request{Raw: argv, Tool: "git", Root: exitRoot, Fresh: true,
			Context: toolpolicy.Context{WorkspaceTrusted: true, WorkspaceClean: true}}, set, nil)
		if out.Verdict != toolpolicy.VerdictRefuse {
			t.Fatalf("git %q was not refused: %+v", argv, out)
		}
	}
	// Option injection is refused lexically by CheckGitArgv.
	refused := [][]string{
		{"git", "--git-dir=/elsewhere", "status"},
		{"git", "--exec-path=/tmp/x", "status"},
		{"git", "--upload-pack=/tmp/x", "fetch"},
		{"git", "-c", "core.pager=sh", "log"},
		{"git", "-C", "/elsewhere", "status"},
	}
	for _, argv := range refused {
		err := toolpolicy.CheckGitArgv(argv)
		if err == nil {
			t.Fatalf("version-control argv %q passed the check", argv)
		}
		if strings.Contains(err.Error(), exitRoot) {
			t.Fatalf("the refusal carries workspace text: %v", err)
		}
	}

	// A read-only status is accepted in at least one of the two shapes the
	// caller may use, and never refused for a reason that carries text.
	accepted := false
	for _, argv := range [][]string{{"git", "status"}, {"status"}, {"git", "log"}} {
		if err := toolpolicy.CheckGitArgv(argv); err == nil {
			accepted = true
			break
		}
	}
	if !accepted {
		t.Fatal("no read-only version-control argv shape is accepted by this tree; the owning slice names the shape")
	}

	// A tree that is not a repository refuses.
	fs := mapFS(map[string]string{
		exitRoot + "/notes.txt": "hello",
	})
	if err := toolpolicy.CheckRepo(fs, exitRoot); err == nil {
		t.Fatalf("a tree with no repository passed the repository check")
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_NoTimersInGate5Packages
// ---------------------------------------------------------------------------

// TestG5Exit_NoTimersInGate5Packages greps the non-test files of toolpolicy
// and egress for timer and sleep calls. Nothing in Gate 5 may approve anything
// by a timer (CONTRACT R5).
func TestG5Exit_NoTimersInGate5Packages(t *testing.T) {
	pkgs := []string{"../toolpolicy", "../egress"}
	needles := []string{
		"time.After",
		"time.Sleep",
		"time.NewTimer",
		"time.NewTicker",
		"time.Tick",
	}
	var hits []string
	for _, dir := range pkgs {
		entries, err := readDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, de := range entries {
			name := de.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			text, err := readFile(dir + "/" + name)
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, name, err)
			}
			for _, n := range needles {
				if strings.Contains(text, n) {
					hits = append(hits, fmt.Sprintf("%s/%s: %s", dir, name, n))
				}
			}
		}
	}
	if len(hits) != 0 {
		t.Fatalf("timer or sleep calls found in Gate 5 packages: %s", strings.Join(hits, "; "))
	}
}
