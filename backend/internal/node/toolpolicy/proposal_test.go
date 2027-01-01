package toolpolicy

// G5-05 tests. Every rule of plan 6.3 has its own test and every refusal rule
// has its own negative test. No test reads the wall clock, sleeps or starts a
// timer (CONTRACT R5): NewProposal is pure, so the same inputs always give the
// same card. Synthetic member ids and repo-relative paths only (CONTRACT 6,
// 11). Every helper is prefixed so it cannot collide with a helper another
// slice owns in this package.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// proposalCleanContext is a trusted, clean, untainted context: the only context
// in which the wider option set may be offered.
func proposalCleanContext() Context {
	return Context{WorkspaceTrusted: true, WorkspaceClean: true}
}

func proposalRequest(tool, agent, root string, raw []string, ctx Context) Request {
	return Request{Raw: raw, Tool: tool, Agent: agent, Root: root, Context: ctx, Fresh: true}
}

func proposalOutcome() Outcome {
	return Outcome{Verdict: VerdictCard, Class: "high", Reasons: []string{ReasonNetworkUse}}
}

func proposalHasOption(opts []string, want string) bool {
	for _, o := range opts {
		if o == want {
			return true
		}
	}
	return false
}

func proposalSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestG5Proposal_DiffAgainstLastApproved(t *testing.T) {
	last := &Approved{Agent: "agent-1", Tool: "git", Argv: []string{"git", "commit", "-m", "first"}}
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", "second", "--allow"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git commit the change", last)
	want := []DiffItem{
		{Index: 3, Kind: DiffChanged, Before: "first", After: "second"},
		{Index: 4, Kind: DiffAdded, After: "--allow"},
	}
	if len(p.Diff) != len(want) {
		t.Fatalf("diff = %v, want %v", p.Diff, want)
	}
	for i := range want {
		if p.Diff[i] != want[i] {
			t.Fatalf("diff[%d] = %+v, want %+v", i, p.Diff[i], want[i])
		}
	}
}

func TestG5Proposal_DiffRemovedItem(t *testing.T) {
	last := &Approved{Agent: "agent-1", Tool: "git", Argv: []string{"git", "push", "origin", "main"}}
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "push"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git push", last)
	want := []DiffItem{
		{Index: 2, Kind: DiffRemoved, Before: "origin"},
		{Index: 3, Kind: DiffRemoved, Before: "main"},
	}
	if len(p.Diff) != len(want) {
		t.Fatalf("diff = %v, want %v", p.Diff, want)
	}
	for i := range want {
		if p.Diff[i] != want[i] {
			t.Fatalf("diff[%d] = %+v, want %+v", i, p.Diff[i], want[i])
		}
	}
}

func TestG5Proposal_NoDiffWhenNoLastApproved(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git status", nil)
	if len(p.Diff) != 0 {
		t.Fatalf("diff = %v, want none", p.Diff)
	}
}

func TestG5Proposal_NoDiffWhenArgvUnchanged(t *testing.T) {
	argv := []string{"git", "status", "--porcelain"}
	last := &Approved{Agent: "agent-1", Tool: "git", Argv: append([]string(nil), argv...)}
	req := proposalRequest("git", "agent-1", "ws", argv, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git status", last)
	if len(p.Diff) != 0 {
		t.Fatalf("diff = %v, want none for an unchanged argv", p.Diff)
	}
}

func TestG5Proposal_PerAgentHistoryIsolation(t *testing.T) {
	argv := []string{"git", "commit", "-m", "second"}
	shared := &Approved{Agent: "agent-1", Tool: "git", Argv: []string{"git", "commit", "-m", "first"}}

	// agent-1 sees its own history.
	own := NewProposal(proposalOutcome(), proposalRequest("git", "agent-1", "ws", argv, proposalCleanContext()), "git commit it", shared)
	if len(own.Diff) != 1 || own.Diff[0].Kind != DiffChanged {
		t.Fatalf("agent-1 diff = %v, want one changed item", own.Diff)
	}

	// agent-2 never sees agent-1's history, even for the same tool.
	other := NewProposal(proposalOutcome(), proposalRequest("git", "agent-2", "ws", argv, proposalCleanContext()), "git commit it", shared)
	if len(other.Diff) != 0 {
		t.Fatalf("agent-2 diff = %v, want none: agent-1's history is not shared", other.Diff)
	}

	// A person's own turn never sees an agent's history either.
	person := NewProposal(proposalOutcome(), proposalRequest("git", "", "ws", argv, proposalCleanContext()), "git commit it", shared)
	if len(person.Diff) != 0 {
		t.Fatalf("person diff = %v, want none", person.Diff)
	}
}

func TestG5Proposal_OtherToolHistoryIgnored(t *testing.T) {
	last := &Approved{Agent: "agent-1", Tool: "hg", Argv: []string{"hg", "commit", "-m", "first"}}
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", "first"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git commit it", last)
	if len(p.Diff) != 0 {
		t.Fatalf("diff = %v, want none: the history is for another tool", p.Diff)
	}
}

func TestG5Proposal_RedMarksForArgsNotInMessage(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", "secret-note"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git commit the change", nil)
	if len(p.Marks) != 4 {
		t.Fatalf("marks = %v, want one per argument", p.Marks)
	}
	for _, m := range p.Marks {
		switch m.Arg {
		case "git", "commit":
			if m.Red {
				t.Fatalf("mark %+v: an argument the human asked for must not be red", m)
			}
		case "-m", "secret-note":
			if !m.Red {
				t.Fatalf("mark %+v: an argument the human did not ask for must be red", m)
			}
		default:
			t.Fatalf("unexpected mark %+v", m)
		}
	}
	if p.Marks[0].Index != 0 || p.Marks[3].Index != 3 {
		t.Fatalf("marks carry the wrong index: %v", p.Marks)
	}
}

func TestG5Proposal_EmptyArgumentIsRed(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", ""}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git commit -m", nil)
	if len(p.Marks) != 4 {
		t.Fatalf("marks = %v, want one per argument", p.Marks)
	}
	if !p.Marks[3].Red {
		t.Fatalf("mark %+v: an empty argument is red by default deny", p.Marks[3])
	}
	if p.Marks[1].Red {
		t.Fatalf("mark %+v: an argument the human asked for must not be red", p.Marks[1])
	}
}

func TestG5Proposal_TaintedContextGivesOnceAndDeny(t *testing.T) {
	ctx := proposalCleanContext()
	ctx.ContextTainted = true
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, ctx)
	p := NewProposal(proposalOutcome(), req, "git status", nil, true)
	want := []string{OptionOnce, OptionDeny}
	if !proposalSameStrings(p.Options, want) {
		t.Fatalf("options = %v, want %v", p.Options, want)
	}
}

func TestG5Proposal_UntrustedWorkspaceGivesOnceAndDeny(t *testing.T) {
	ctx := proposalCleanContext()
	ctx.WorkspaceTrusted = false
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, ctx)
	p := NewProposal(proposalOutcome(), req, "git status", nil, true)
	want := []string{OptionOnce, OptionDeny}
	if !proposalSameStrings(p.Options, want) {
		t.Fatalf("options = %v, want %v", p.Options, want)
	}
}

func TestG5Proposal_DirtyWorkspaceGivesOnceAndDeny(t *testing.T) {
	ctx := proposalCleanContext()
	ctx.WorkspaceClean = false
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, ctx)
	p := NewProposal(proposalOutcome(), req, "git status", nil, true)
	want := []string{OptionOnce, OptionDeny}
	if !proposalSameStrings(p.Options, want) {
		t.Fatalf("options = %v, want %v", p.Options, want)
	}
}

func TestG5Proposal_StandingDisabledHidesAlwaysAndModified(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git status", nil, false)
	want := []string{OptionOnce, OptionTime, OptionDeny}
	if !proposalSameStrings(p.Options, want) {
		t.Fatalf("options = %v, want %v", p.Options, want)
	}
	if proposalHasOption(p.Options, OptionAlways) || proposalHasOption(p.Options, OptionModified) {
		t.Fatalf("options %v must not offer always or modified without the standing flag", p.Options)
	}
}

func TestG5Proposal_StandingEnabledOffersAlwaysAndModified(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git status", nil, true)
	want := []string{OptionOnce, OptionTime, OptionAlways, OptionModified, OptionDeny}
	if !proposalSameStrings(p.Options, want) {
		t.Fatalf("options = %v, want %v", p.Options, want)
	}
}

func TestG5Proposal_StandingFlagDefaultsToFalse(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git status", nil)
	if proposalHasOption(p.Options, OptionAlways) || proposalHasOption(p.Options, OptionModified) {
		t.Fatalf("options %v: the standing flag defaults to false", p.Options)
	}
	if !proposalHasOption(p.Options, OptionDeny) {
		t.Fatalf("options %v: deny is always offered", p.Options)
	}
}

func TestG5Proposal_DenyNeedsNoPasskey(t *testing.T) {
	if NeedsPasskey(OptionDeny) {
		t.Fatal("deny must not need a passkey")
	}
	for _, o := range []string{OptionOnce, OptionTime, OptionAlways, OptionModified, "", "unknown"} {
		if !NeedsPasskey(o) {
			t.Fatalf("option %q must need a passkey", o)
		}
	}
}

func TestG5Proposal_IDBindsCallAgentAndRoot(t *testing.T) {
	base := NewProposal(proposalOutcome(), proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext()), "git status", nil)
	again := NewProposal(proposalOutcome(), proposalRequest("git", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext()), "git status", nil)
	if base.ID != again.ID || base.ID == "" {
		t.Fatalf("the same call must give the same id: %q vs %q", base.ID, again.ID)
	}
	otherAgent := NewProposal(proposalOutcome(), proposalRequest("git", "agent-2", "ws", []string{"git", "status"}, proposalCleanContext()), "git status", nil)
	if otherAgent.ID == base.ID {
		t.Fatal("a different agent must give a different id")
	}
	otherRoot := NewProposal(proposalOutcome(), proposalRequest("git", "agent-1", "ws2", []string{"git", "status"}, proposalCleanContext()), "git status", nil)
	if otherRoot.ID == base.ID {
		t.Fatal("a different root must give a different id")
	}
	otherArgv := NewProposal(proposalOutcome(), proposalRequest("git", "agent-1", "ws", []string{"git", "status", "--porcelain"}, proposalCleanContext()), "git status", nil)
	if otherArgv.ID == base.ID {
		t.Fatal("a different argv must give a different id")
	}
	otherTool := NewProposal(proposalOutcome(), proposalRequest("hg", "agent-1", "ws", []string{"git", "status"}, proposalCleanContext()), "git status", nil)
	if otherTool.ID == base.ID {
		t.Fatal("a different tool must give a different id")
	}
}

func TestG5Proposal_SummaryCarriesNoArgumentText(t *testing.T) {
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", "secret-note"}, proposalCleanContext())
	p := NewProposal(proposalOutcome(), req, "git commit it", nil)
	if !strings.Contains(p.Summary, "agent-1") || !strings.Contains(p.Summary, "git") {
		t.Fatalf("summary %q must name the agent and the tool", p.Summary)
	}
	if !strings.Contains(p.Summary, ReasonNetworkUse) {
		t.Fatalf("summary %q must carry the fixed reason codes", p.Summary)
	}
	for _, secret := range []string{"secret-note", "-m", "commit"} {
		if strings.Contains(p.Summary, secret) {
			t.Fatalf("summary %q must carry no argument text", p.Summary)
		}
	}
}

func TestG5Proposal_CardFieldsComeFromTheOutcomeAndRequest(t *testing.T) {
	out := Outcome{Verdict: VerdictCard, Class: "medium", Reasons: []string{ReasonWriteInsideRoot, ReasonAllowlistedExecution}}
	req := proposalRequest("ls", "agent-1", "ws", []string{"ls", "notes"}, proposalCleanContext())
	p := NewProposal(out, req, "ls notes", nil)
	if p.Tool != "ls" || p.Agent != "agent-1" {
		t.Fatalf("card = %+v", p)
	}
	if p.Class != "medium" || !proposalSameStrings(p.Reasons, out.Reasons) {
		t.Fatalf("card = %+v, want the outcome's class and reasons", p)
	}
	if !proposalSameStrings(p.Argv, []string{"ls", "notes"}) {
		t.Fatalf("argv = %v", p.Argv)
	}
}

func TestG5Proposal_IsPureWithoutAClock(t *testing.T) {
	last := &Approved{Agent: "agent-1", Tool: "git", Argv: []string{"git", "commit", "-m", "first"}}
	req := proposalRequest("git", "agent-1", "ws", []string{"git", "commit", "-m", "second"}, proposalCleanContext())
	first := NewProposal(proposalOutcome(), req, "git commit it", last, true)
	for i := 0; i < 8; i++ {
		again := NewProposal(proposalOutcome(), req, "git commit it", last, true)
		if again.ID != first.ID || again.Summary != first.Summary {
			t.Fatalf("proposal %d differs: %+v vs %+v", i, again, first)
		}
		if !proposalSameStrings(again.Argv, first.Argv) || !proposalSameStrings(again.Options, first.Options) {
			t.Fatalf("proposal %d differs: %+v vs %+v", i, again, first)
		}
		if len(again.Diff) != len(first.Diff) || len(again.Marks) != len(first.Marks) {
			t.Fatalf("proposal %d differs: %+v vs %+v", i, again, first)
		}
	}
}

// TestG5Proposal_SourceReadsNoClock is the negative test for CONTRACT R5 on
// this file. It reads proposal.go as text and as a syntax tree and refuses any
// import of the standard time package, any selector on it and any clock or
// sleep call. The word "time" on its own is not refused: the card option of
// plan 6.3 is spelled "time" and is a plain string constant, not a clock.
func TestG5Proposal_SourceReadsNoClock(t *testing.T) {
	raw, err := os.ReadFile("proposal.go")
	if err != nil {
		t.Fatalf("read proposal.go: %v", err)
	}
	src := string(raw)
	for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", "time.NewTicker", "time.Since"} {
		if strings.Contains(src, bad) {
			t.Fatalf("proposal.go must not read the clock or sleep: found %q", bad)
		}
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "proposal.go", raw, parser.AllErrors)
	if err != nil {
		t.Fatalf("parse proposal.go: %v", err)
	}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("import path %s: %v", imp.Path.Value, err)
		}
		if p == "time" {
			t.Fatal("proposal.go must not import the time package")
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
			t.Fatalf("proposal.go must not use the time package: %s.%s", id.Name, sel.Sel.Name)
		}
		return true
	})
}
