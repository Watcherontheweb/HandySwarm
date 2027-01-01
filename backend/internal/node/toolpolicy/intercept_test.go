// G5-20: the tests G5-04 landed without. They cover every rule of Decide, the
// RootLock, and a source guard that keeps the package free of any clock or
// timer (CONTRACT R5). Every refusal rule has its own negative test, and no
// test reads the wall clock, sleeps or waits (CONTRACT 4).
//
// Every identifier is prefixed ip (intercept policy) so this file cannot
// collide with the helpers the G5-01 and G5-02 test files already declare.
package toolpolicy

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Synthetic fixtures only (CONTRACT 6, 11): member ids like agent-1, a room
// like room-1, and a relative workspace root like "ws". No absolute home or
// workspace path, no real hostname, no secret.
const (
	ipTestRoot  = "ws"
	ipTestAgent = "agent-1"
	ipTestRoom  = "room-1"
)

// ipTrusted is the policy context a caller builds for a trusted, clean,
// untainted turn. Decide keeps whatever the caller put in Context and only
// fills Root and Tools, so a test that wants a low or a medium answer must say
// so here.
func ipTrusted() Context {
	return Context{WorkspaceTrusted: true, WorkspaceClean: true, ContextTainted: false}
}

// ipEnumFlag is one declared enum flag, the simplest shape that lets a call
// carry no positional path at all.
func ipEnumFlag(name string, values ...string) FlagSpec {
	return FlagSpec{Name: name, Kind: FlagKindEnum, Values: values}
}

// ipSetFor builds one room whose agents each hold the same tools.
func ipSetFor(tools map[string]ToolEntry, agents ...string) ToolSet {
	ts := ToolSet{Room: ipTestRoom, ByAgent: map[string]map[string]ToolEntry{}}
	for _, a := range agents {
		ts.ByAgent[a] = tools
	}
	return ts
}

// ipEntry is one tool of an agent's set.
func ipEntry(name string, allowed bool, schema ToolSchema) ToolEntry {
	schema.Name = name
	return ToolEntry{Spec: ToolSpec{Allowed: allowed}, Schema: schema}
}

// ipReadTool is a read primitive: not an interpreter, not a build tool, not a
// VCS tool and not on the execution allowlist, so with no writes it is low.
func ipReadTool() ToolEntry {
	return ipEntry("stat", true, ToolSchema{Name: "stat", Flags: []FlagSpec{ipEnumFlag("--mode", "fast", "slow")}})
}

// ipWriteTool writes one file under the root, which the classifier rates medium.
func ipWriteTool() ToolEntry {
	return ipEntry("writefile", true, ToolSchema{Name: "writefile"})
}

// ipExecTool is on the fixed execution allowlist, so it is medium on its own.
func ipExecTool() ToolEntry {
	return ipEntry("ls", true, ToolSchema{Name: "ls", Flags: []FlagSpec{ipEnumFlag("--all", "yes", "no")}})
}

// ipInterpTool is always high.
func ipInterpTool() ToolEntry {
	return ipEntry("python", true, ToolSchema{Name: "python", Flags: []FlagSpec{ipEnumFlag("--mode", "fast", "slow")}})
}

// ipVCSTool is high unless its argv is one of the neutralised pinned forms.
func ipVCSTool() ToolEntry {
	return ipEntry("git", true, ToolSchema{Name: "git", Flags: []FlagSpec{ipEnumFlag("--mode", "fast", "slow")}})
}

// ipShellTool is refused outright by canonicalisation.
func ipShellTool() ToolEntry {
	return ipEntry("sh", true, ToolSchema{Name: "sh", Shell: true})
}

// ipSameReasons compares reason lists without depending on nil versus empty.
func ipSameReasons(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// TestG5Intercept_DecideTable is the table: one case per rule, each refusal
// rule with its own negative.
func TestG5Intercept_DecideTable(t *testing.T) {
	both := map[string]ToolEntry{
		"stat":      ipReadTool(),
		"writefile": ipWriteTool(),
		"ls":        ipExecTool(),
		"python":    ipInterpTool(),
		"git":       ipVCSTool(),
		"sh":        ipShellTool(),
	}
	// A live grant for agent-1 over exactly one call shape.
	live := Grant{Tool: "writefile", Argv: []string{"--", "notes.txt"}, Agent: ipTestAgent, Root: ipTestRoot, Live: true}

	cases := []struct {
		name   string
		in     Request
		set    ToolSet
		grants []Grant
		want   Outcome
	}{
		{
			name: "not fresh refuses before anything else",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: false},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonStaleSession}},
		},
		{
			name: "a tool no agent holds is refused",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ToolSet{Room: ipTestRoom, ByAgent: map[string]map[string]ToolEntry{}},
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonToolNotInEffectiveSet}},
		},
		{
			name: "a tool another agent holds is not this agent's tool",
			in:   Request{Tool: "stat", Agent: "agent-2", Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonToolNotInEffectiveSet}},
		},
		{
			name: "a tool held with Allowed false is refused by the classifier",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set: ipSetFor(map[string]ToolEntry{"stat": ipEntry("stat", false,
				ToolSchema{Name: "stat", Flags: []FlagSpec{ipEnumFlag("--mode", "fast")}})}, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonToolNotAllowed}},
		},
		{
			name: "a tool marked shell is refused by canonicalisation",
			in:   Request{Tool: "sh", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonShellTool}},
		},
		{
			name: "an empty argv is refused",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: nil, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonEmptyArgv}},
		},
		{
			name: "one space separated string is not an argv",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonNotArgv}},
		},
		{
			name: "an undeclared flag is refused",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--nope", "x"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonUnknownFlag}},
		},
		{
			name: "a repeated single use flag is refused",
			in: Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Fresh: true, Context: ipTrusted(),
				Raw: []string{"--once", "a", "--once", "b"}},
			set: ipSetFor(map[string]ToolEntry{"stat": ipEntry("stat", true, ToolSchema{Name: "stat",
				Flags: []FlagSpec{{Name: "--once", Kind: FlagKindEnum, Values: []string{"a", "b"}, SingleUse: true}}})}, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonDuplicateFlag}},
		},
		{
			name: "a flag with no value is refused",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonMissingFlagVal}},
		},
		{
			name: "an enum value the schema does not declare is refused",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "nope"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonBadFlagValue}},
		},
		{
			name: "an int value outside the declared range is refused",
			in: Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Fresh: true, Context: ipTrusted(),
				Raw: []string{"--depth", "9"}},
			set: ipSetFor(map[string]ToolEntry{"stat": ipEntry("stat", true, ToolSchema{Name: "stat",
				Flags: []FlagSpec{{Name: "--depth", Kind: FlagKindInt, Min: 1, Max: 3}}})}, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonBadFlagValue}},
		},
		{
			name: "an empty path is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{""}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonEmptyPath}},
		},
		{
			name: "a path that escapes the root is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"../outside"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonPathEscape}},
		},
		{
			name: "an absolute path outside the root is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"/etc/hosts"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonPathEscape}},
		},
		{
			name: "a URL is not a path",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"http://node-a.example/x"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonPathURL}},
		},
		{
			name: "a pipeline is not accepted",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"a", "|", "b"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonPipeline}},
		},
		{
			name: "an embedded NUL byte is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"a\x00b"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonNULByte}},
		},
		{
			name: "an argument over the cap is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{strings.Repeat("a", MaxArgBytes+1)}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonTooLongArg}},
		},
		{
			name: "more arguments than the cap is refused",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: make([]string, MaxArgs+1), Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonTooManyArgs}},
		},
		{
			name: "a low call is allowed",
			in:   Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictAllow, Class: "low", Reasons: []string{ReasonReadInsideRoot}},
		},
		{
			name: "a medium call with no grant is a card",
			in:   Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot}},
		},
		{
			name:   "a medium call with a live matching grant is allowed",
			in:     Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{live},
			want:   Outcome{Verdict: VerdictAllow, Class: "medium", Reasons: []string{ReasonWriteInsideRoot, ReasonLiveGrant}},
		},
		{
			name:   "a grant that is not live does not match",
			in:     Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{{Tool: "writefile", Argv: []string{"--", "notes.txt"}, Agent: ipTestAgent, Root: ipTestRoot, Live: false}},
			want:   Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot}},
		},
		{
			name:   "a grant for another root does not match",
			in:     Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{{Tool: "writefile", Argv: []string{"--", "notes.txt"}, Agent: ipTestAgent, Root: "other", Live: true}},
			want:   Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot}},
		},
		{
			name:   "a grant for another argv does not match",
			in:     Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{{Tool: "writefile", Argv: []string{"--", "other.txt"}, Agent: ipTestAgent, Root: ipTestRoot, Live: true}},
			want:   Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot}},
		},
		{
			name:   "a grant for another tool does not match",
			in:     Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{{Tool: "ls", Argv: []string{"--", "notes.txt"}, Agent: ipTestAgent, Root: ipTestRoot, Live: true}},
			want:   Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot}},
		},
		{
			name: "a high call is always a card",
			in:   Request{Tool: "python", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictCard, Class: "high", Reasons: []string{ReasonInterpreterOrBuild}},
		},
		{
			name: "an unpinned version control call is a card",
			in:   Request{Tool: "git", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictCard, Class: "high", Reasons: []string{ReasonVCSToolNotPinned}},
		},
		{
			name:   "a live grant never lifts a high call",
			in:     Request{Tool: "python", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true, Context: ipTrusted()},
			set:    ipSetFor(both, ipTestAgent),
			grants: []Grant{{Tool: "python", Argv: []string{"--mode", "fast"}, Agent: ipTestAgent, Root: ipTestRoot, Live: true}},
			want:   Outcome{Verdict: VerdictCard, Class: "high", Reasons: []string{ReasonInterpreterOrBuild}},
		},
		{
			name: "an untrusted or tainted context makes every call high",
			in: Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "fast"}, Fresh: true,
				Context: Context{WorkspaceTrusted: false, WorkspaceClean: true}},
			set:  ipSetFor(both, ipTestAgent),
			want: Outcome{Verdict: VerdictCard, Class: "high", Reasons: []string{ReasonProcessUnsafeContext}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.in, tc.set, tc.grants)
			if got.Verdict != tc.want.Verdict {
				t.Fatalf("verdict = %q, want %q (reasons %v)", got.Verdict, tc.want.Verdict, got.Reasons)
			}
			if got.Class != tc.want.Class {
				t.Fatalf("class = %q, want %q (reasons %v)", got.Class, tc.want.Class, got.Reasons)
			}
			if !ipSameReasons(got.Reasons, tc.want.Reasons) {
				t.Fatalf("reasons = %v, want %v", got.Reasons, tc.want.Reasons)
			}
		})
	}
}

// TestG5Intercept_GrantForAgentANeverCoversAgentB is the project owner's ruling D121: many
// agents, each its own member. A grant held by agent-1 covers nothing agent-2
// may call, and nothing a person's own turn may call.
func TestG5Intercept_GrantForAgentANeverCoversAgentB(t *testing.T) {
	tools := map[string]ToolEntry{"writefile": ipWriteTool()}
	set := ToolSet{Room: ipTestRoom, ByAgent: map[string]map[string]ToolEntry{
		ipTestAgent: tools,
		"agent-2":   tools,
		"":          tools,
	}}
	grant := Grant{Tool: "writefile", Argv: []string{"--", "notes.txt"}, Agent: ipTestAgent, Root: ipTestRoot, Live: true}
	in := Request{Tool: "writefile", Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()}

	for _, agent := range []string{"agent-2", ""} {
		call := in
		call.Agent = agent
		got := Decide(call, set, []Grant{grant})
		if got.Verdict != VerdictCard {
			t.Fatalf("agent %q: verdict = %q, want %q: a grant for agent-1 must not cover another member", agent, got.Verdict, VerdictCard)
		}
		for _, r := range got.Reasons {
			if r == ReasonLiveGrant {
				t.Fatalf("agent %q: a grant for agent-1 lifted another member's call", agent)
			}
		}
	}
	// The holder itself is still covered, so the rule is about the agent id and
	// not about grants never matching.
	own := in
	own.Agent = ipTestAgent
	if got := Decide(own, set, []Grant{grant}); got.Verdict != VerdictAllow {
		t.Fatalf("the grant holder's own call: verdict = %q, want %q", got.Verdict, VerdictAllow)
	}
}

// TestG5Intercept_ReasonsCarryNoArgumentText is CONTRACT 6: a refusal never
// echoes the argument, the flag, the path or the agent that produced it.
func TestG5Intercept_ReasonsCarryNoArgumentText(t *testing.T) {
	tools := map[string]ToolEntry{"writefile": ipWriteTool(), "stat": ipReadTool()}
	set := ipSetFor(tools, ipTestAgent)
	cases := []struct {
		name string
		in   Request
		leak []string
	}{
		{"unknown flag", Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--secret-flag", "x"}, Fresh: true, Context: ipTrusted()},
			[]string{"secret-flag", "x"}},
		{"path escape", Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"../outside"}, Fresh: true, Context: ipTrusted()},
			[]string{"outside"}},
		{"bad enum value", Request{Tool: "stat", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"--mode", "not-a-value"}, Fresh: true, Context: ipTrusted()},
			[]string{"not-a-value"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.in, set, nil)
			if got.Verdict != VerdictRefuse {
				t.Fatalf("verdict = %q, want %q", got.Verdict, VerdictRefuse)
			}
			for _, r := range got.Reasons {
				for _, bad := range tc.leak {
					if strings.Contains(r, bad) {
						t.Fatalf("reason %q carries argument text %q", r, bad)
					}
				}
			}
		})
	}
}

// TestG5Intercept_DecideIsPure records that the same input always gives the
// same outcome and that Decide holds no state of its own.
func TestG5Intercept_DecideIsPure(t *testing.T) {
	set := ipSetFor(map[string]ToolEntry{"writefile": ipWriteTool()}, ipTestAgent)
	in := Request{Tool: "writefile", Agent: ipTestAgent, Root: ipTestRoot, Raw: []string{"notes.txt"}, Fresh: true, Context: ipTrusted()}
	first := Decide(in, set, nil)
	for i := 0; i < 3; i++ {
		if got := Decide(in, set, nil); !reflect.DeepEqual(got, first) {
			t.Fatalf("call %d: outcome %v differs from the first %v", i, got, first)
		}
	}
	// An empty tool set is the default deny.
	if got := Decide(in, ToolSet{}, nil); got.Verdict != VerdictRefuse {
		t.Fatalf("empty tool set: verdict = %q, want %q", got.Verdict, VerdictRefuse)
	}
}

// TestG5Intercept_RootLockBusy is the RootLock rule: a second Acquire for the
// same root refuses with ErrRootBusy until the holder releases it. There is no
// timer and no clock, so a root stays busy for exactly as long as it is held.
func TestG5Intercept_RootLockBusy(t *testing.T) {
	l := NewRootLock()
	if l.Held(ipTestRoot) {
		t.Fatal("a fresh lock holds a root")
	}
	if err := l.Acquire(ipTestRoot); err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if !l.Held(ipTestRoot) {
		t.Fatal("a held root is not reported as held")
	}
	err := l.Acquire(ipTestRoot)
	if !errors.Is(err, ErrRootBusy) {
		t.Fatalf("second Acquire: err = %v, want ErrRootBusy", err)
	}
	// A different root is a different lock: one task per root, not per node.
	if err := l.Acquire("other"); err != nil {
		t.Fatalf("Acquire of another root: %v", err)
	}
	if err := l.Release(ipTestRoot); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if l.Held(ipTestRoot) {
		t.Fatal("a released root is still held")
	}
	if err := l.Acquire(ipTestRoot); err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	// Releasing a root that is not held only ever moves toward free.
	if err := l.Release("never-held"); err != nil {
		t.Fatalf("Release of an unheld root: %v", err)
	}
	if err := l.Release(ipTestRoot); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if l.Held(ipTestRoot) {
		t.Fatal("a released root is still held")
	}
}

// TestG5Intercept_RootLockNil covers the zero value: a nil lock refuses rather
// than pretending a root is free.
func TestG5Intercept_RootLockNil(t *testing.T) {
	var l *RootLock
	if err := l.Acquire(ipTestRoot); !errors.Is(err, ErrRootBusy) {
		t.Fatalf("Acquire on a nil lock: err = %v, want ErrRootBusy", err)
	}
	if err := l.Release(ipTestRoot); err != nil {
		t.Fatalf("Release on a nil lock: %v", err)
	}
	if l.Held(ipTestRoot) {
		t.Fatal("a nil lock holds a root")
	}
}

// TestG5Intercept_RootLockConcurrent runs the lock from several goroutines so
// the race detector sees it: exactly one holder per root, and no lost release.
func TestG5Intercept_RootLockConcurrent(t *testing.T) {
	l := NewRootLock()
	const workers = 8
	got := make([]int, workers)
	done := make(chan struct{})
	for i := 0; i < workers; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				if err := l.Acquire(ipTestRoot); err == nil {
					got[n]++
					_ = l.Release(ipTestRoot)
				}
			}
		}(i)
	}
	for i := 0; i < workers; i++ {
		<-done
	}
	total := 0
	for _, n := range got {
		total += n
	}
	if total == 0 {
		t.Fatal("no worker ever took the root")
	}
	if l.Held(ipTestRoot) {
		t.Fatal("the root is still held after every worker released it")
	}
}

// TestG5Intercept_NoClockOrTimerInPackage is CONTRACT R5: nothing in this
// package reads a clock, starts a timer or sleeps. The guard reads the package
// source with go/parser and refuses any import of "time" and any use of a
// time.* identifier.
func TestG5Intercept_NoClockOrTimerInPackage(t *testing.T) {
	dir := "."
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read the package directory: %v", err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		seen++
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, im := range f.Imports {
			path, err := strconv.Unquote(im.Path.Value)
			if err != nil {
				t.Fatalf("read the import of %s: %v", name, err)
			}
			if path == "time" {
				t.Errorf("%s imports time: a clock or a timer is not allowed in this package", name)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no source file was guarded")
	}
	// A second pass over the whole syntax tree catches a qualified time.X use in
	// a file that reaches the package through an alias.
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
				t.Errorf("%s uses time.%s: a clock or a timer is not allowed in this package", name, sel.Sel.Name)
			}
			return true
		})
	}
}
