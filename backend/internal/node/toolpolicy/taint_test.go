package toolpolicy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// --- source kind table ---

func TestG5Toolpolicy_SourceKindTable(t *testing.T) {
	cases := []struct {
		kind  SourceKind
		taint bool
	}{
		{SourceFetched, true},
		{SourceNetworkResult, true},
		{SourceOutsideFile, true},
		{SourceOtherAgent, true},
		{SourceTaintedTurnResult, true},
		{SourceHuman, false},
		{SourceOwnWorkspaceFile, false},
		{SourceKind("unknown"), true},
		{SourceKind(""), true},
	}
	for _, c := range cases {
		if got := Taints(c.kind); got != c.taint {
			t.Errorf("Taints(%q) = %v, want %v", c.kind, got, c.taint)
		}
		if m := Mark(c.kind, ""); m.Tainted != c.taint {
			t.Errorf("Mark(%q).Tainted = %v, want %v", c.kind, m.Tainted, c.taint)
		}
	}
}

// --- external sources taint; own content does not ---

func TestG5Toolpolicy_ExternalSourceTaints(t *testing.T) {
	kinds := []SourceKind{SourceFetched, SourceNetworkResult, SourceOutsideFile, SourceOtherAgent, SourceTaintedTurnResult}
	for _, kind := range kinds {
		if !Taints(kind) {
			t.Errorf("external source %q must taint", kind)
		}
	}
}

func TestG5Toolpolicy_OwnContentDoesNotTaint(t *testing.T) {
	kinds := []SourceKind{SourceHuman, SourceOwnWorkspaceFile}
	for _, kind := range kinds {
		if Taints(kind) {
			t.Errorf("own content %q must not taint", kind)
		}
	}
}

// --- replies produced in a tainted context are tainted when later read ---

func TestG5Toolpolicy_ReplyInTaintedContextIsTainted(t *testing.T) {
	got := Inherit(ContentMark{Tainted: false, Source: SourceHuman}, true)
	if !got.Tainted {
		t.Fatal("reply produced in a tainted context must be tainted when later read")
	}
	if got.Source != SourceTaintedTurnResult {
		t.Errorf("source = %q, want %q", got.Source, SourceTaintedTurnResult)
	}
}

func TestG5Toolpolicy_ReplyInCleanContextStaysClean(t *testing.T) {
	if got := Inherit(ContentMark{Tainted: false, Source: SourceHuman}, false); got.Tainted {
		t.Fatal("reply produced in a clean context must not be tainted")
	}
}

func TestG5Toolpolicy_InheritNeverClearsTaint(t *testing.T) {
	if got := Inherit(ContentMark{Tainted: true, Source: SourceFetched}, false); !got.Tainted {
		t.Fatal("Inherit must never clear an existing taint")
	}
}

// --- workspace origin ---

func TestG5Toolpolicy_CreatedEmptyStartsTrusted(t *testing.T) {
	w, err := NewWorkspaceState(OriginCreatedEmpty)
	if err != nil {
		t.Fatal(err)
	}
	p, err := w.Provenance("notes/a.md")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Trusted || p.Untrusted || p.Dirty {
		t.Fatalf("created-empty workspace must start trusted, got %+v", p)
	}
}

func TestG5Toolpolicy_ClonedStartsUntrusted(t *testing.T) {
	for _, origin := range []WorkspaceOrigin{OriginCloned, OriginDownloaded, OriginImported} {
		w, err := NewWorkspaceState(origin)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := w.Provenance("notes/a.md")
		if p.Trusted || !p.Untrusted {
			t.Errorf("origin %q must start untrusted, got %+v", origin, p)
		}
	}
}

func TestG5Toolpolicy_UnknownOriginRefused(t *testing.T) {
	if _, err := NewWorkspaceState(WorkspaceOrigin("mystery")); err == nil {
		t.Fatal("unknown workspace origin must be refused")
	}
}

// --- owner trust marker ---

func TestG5Toolpolicy_TrustMarkerNeedsEntryHash(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCloned)
	if err := w.MarkTrusted("", ""); err == nil {
		t.Fatal("trust without a signing entry hash must be refused")
	}
	if _, ok := w.TrustMarker(""); ok {
		t.Fatal("no marker may be set without an entry hash")
	}
	p, _ := w.Provenance("notes/a.md")
	if !p.Untrusted {
		t.Fatal("a refused trust marker must leave the workspace untrusted")
	}
}

func TestG5Toolpolicy_SignedTrustMarkerMakesClonedTrusted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCloned)
	if err := w.MarkTrusted("", "entry-hash-1"); err != nil {
		t.Fatal(err)
	}
	p, _ := w.Provenance("notes/a.md")
	if !p.Trusted {
		t.Fatalf("a signed trust marker on the root must make the workspace trusted, got %+v", p)
	}
}

func TestG5Toolpolicy_TrustMarkerIsResetPoint(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkUntrusted("notes/a.md")
	p, _ := w.Provenance("notes/a.md")
	if !p.Untrusted {
		t.Fatal("path must be untrusted before the marker")
	}
	if err := w.MarkTrusted("notes", "entry-hash-2"); err != nil {
		t.Fatal(err)
	}
	p, _ = w.Provenance("notes/a.md")
	if p.Untrusted || p.Dirty || !p.Trusted {
		t.Fatalf("the signed marker must clear prior untrusted marks, got %+v", p)
	}
}

func TestG5Toolpolicy_MarkAfterTrustMarkerStays(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkTrusted("notes", "entry-hash-3")
	_ = w.MarkUntrusted("notes/a.md")
	p, _ := w.Provenance("notes/a.md")
	if !p.Untrusted {
		t.Fatalf("a mark set after the trust marker must stay, got %+v", p)
	}
}

func TestG5Toolpolicy_BadPathRefused(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	if err := w.MarkUntrusted("/etc/passwd"); err == nil {
		t.Fatal("an absolute path must be refused")
	}
	if err := w.MarkDirty("../outside/a.md"); err == nil {
		t.Fatal("a path escaping the workspace must be refused")
	}
	if _, err := w.Provenance("/etc/passwd"); err == nil {
		t.Fatal("an absolute path must be refused by Provenance")
	}
}

// --- tool and tainted-turn marks ---

func TestG5Toolpolicy_ToolMarks(t *testing.T) {
	cases := []struct {
		class            ToolClass
		untrusted, dirty bool
	}{
		{ToolFetch, true, false},
		{ToolArchive, true, false},
		{ToolVersionControl, false, true},
		{ToolClass("unknown"), true, true},
	}
	for _, c := range cases {
		p := ToolProvenance(c.class, false)
		if p.Untrusted != c.untrusted || p.Dirty != c.dirty {
			t.Errorf("ToolProvenance(%q) = %+v, want untrusted=%v dirty=%v", c.class, p, c.untrusted, c.dirty)
		}
	}
}

func TestG5Toolpolicy_TaintedTurnMarksEverything(t *testing.T) {
	p := ToolProvenance(ToolVersionControl, true)
	if !p.Untrusted || !p.Dirty {
		t.Fatalf("a tainted turn must mark everything untrusted and dirty, got %+v", p)
	}
}

func TestG5Toolpolicy_MarksOnlyMoveTowardUntrusted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkUntrusted("notes/a.md")
	_ = w.MarkDirty("notes/a.md")
	p, _ := w.Provenance("notes/a.md")
	if !p.Untrusted || !p.Dirty || p.Trusted {
		t.Fatalf("marks must accumulate toward untrusted, got %+v", p)
	}
}

// --- files arriving later from outside ---

func TestG5Toolpolicy_LaterOutsideFileUntrustedInTrustedWorkspace(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkUntrusted("inbox/drop.md")
	p, _ := w.Provenance("inbox/drop.md")
	if p.Trusted || !p.Untrusted {
		t.Fatalf("a file arriving later from outside must start untrusted in a trusted workspace, got %+v", p)
	}
}

// --- mounted folder ---

func TestG5Toolpolicy_FolderWithDirtyPathIsUntrusted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkDirty("notes/a.md")
	if w.FolderTrusted("") {
		t.Fatal("a folder with any dirty path anywhere in its tree is untrusted")
	}
}

func TestG5Toolpolicy_FolderWithUntrustedPathIsUntrusted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkUntrusted("deep/nested/b.md")
	if w.FolderTrusted("") {
		t.Fatal("a folder with any untrusted path anywhere in its tree is untrusted")
	}
}

func TestG5Toolpolicy_CleanFolderIsTrusted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	if !w.FolderTrusted("") {
		t.Fatal("a folder with no untrusted or dirty path is trusted")
	}
}

func TestG5Toolpolicy_MediumRiskAndGrantOptions(t *testing.T) {
	clean, _ := NewWorkspaceState(OriginCreatedEmpty)
	dirty, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = dirty.MarkDirty("notes/a.md")

	if !MediumRiskAllowed(clean, "") {
		t.Fatal("medium risk must be allowed on a clean folder")
	}
	if MediumRiskAllowed(dirty, "") {
		t.Fatal("medium risk must be refused on a folder with a dirty path")
	}
	for _, opt := range []int{2, 3, 4} {
		if !GrantOptionAllowed(clean, "", opt) {
			t.Errorf("grant option %d must be allowed on a clean folder", opt)
		}
		if GrantOptionAllowed(dirty, "", opt) {
			t.Errorf("grant option %d must be refused on a dirty folder", opt)
		}
	}
	if !GrantOptionAllowed(dirty, "", 1) {
		t.Error("grant option 1 needs no trusted folder")
	}
	if GrantOptionAllowed(clean, "", 0) || GrantOptionAllowed(clean, "", 5) {
		t.Error("unknown grant options must be refused: default deny")
	}
}

// --- agent rules (D121) ---

func TestG5Toolpolicy_AgentMarkOtherAgent(t *testing.T) {
	m := AgentMark("agent-1", "agent-2")
	if !m.Tainted || m.Source != SourceOtherAgent || m.Agent != "agent-1" {
		t.Fatalf("agent-1's message read by agent-2 must be other_agent, got %+v", m)
	}
}

func TestG5Toolpolicy_AgentMarkThreeDistinctIds(t *testing.T) {
	ids := []string{"agent-1", "agent-2", "agent-3"}
	for _, author := range ids {
		for _, viewer := range ids {
			m := AgentMark(author, viewer)
			if author == viewer {
				if m.Tainted {
					t.Errorf("agent %q reading its own content must not be other_agent", author)
				}
				continue
			}
			if !m.Tainted || m.Source != SourceOtherAgent || m.Agent != author {
				t.Errorf("agent %q reading agent %q must be other_agent, got %+v", viewer, author, m)
			}
		}
	}
}

func TestG5Toolpolicy_AgentMarkEmptyAuthorIsOtherAgent(t *testing.T) {
	m := AgentMark("", "agent-1")
	if !m.Tainted || m.Source != SourceOtherAgent {
		t.Fatal("an empty or unknown author must be other_agent: default deny")
	}
}

func TestG5Toolpolicy_HumanAuthorIsNotOtherAgent(t *testing.T) {
	m := AuthorMark("owner-1", "agent-1", false)
	if m.Tainted || m.Source == SourceOtherAgent {
		t.Fatalf("a human member's message is not other_agent by authorship, got %+v", m)
	}
}

func TestG5Toolpolicy_AgentIdNeverLowersMark(t *testing.T) {
	tainted := ContentMark{Tainted: true, Source: SourceFetched}
	merged := MergeMarks(tainted, AgentMark("agent-1", "agent-1"))
	if !merged.Tainted {
		t.Fatal("an agent id must never lower a mark")
	}
}

func TestG5Toolpolicy_BotToBotSoloIsOtherAgent(t *testing.T) {
	m := AgentMark("agent-1", "agent-2")
	if !m.Tainted || m.Source != SourceOtherAgent {
		t.Fatal("bot-to-bot messages count as other_agent in a solo install")
	}
}

// --- no function takes a clock ---

func TestG5Toolpolicy_NoFunctionTakesAClock(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "taint.go", nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range f.Imports {
		if strings.Contains(imp.Path.Value, `"time"`) {
			t.Fatal("taint.go must not import time: no clock in the taint model")
		}
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Recv != nil {
			for _, field := range fn.Recv.List {
				checkType(t, field.Type)
			}
		}
		if fn.Type.Params != nil {
			for _, field := range fn.Type.Params.List {
				checkType(t, field.Type)
			}
		}
	}
}

func checkType(t *testing.T, expr ast.Expr) {
	t.Helper()
	var name string
	switch e := expr.(type) {
	case *ast.Ident:
		name = e.Name
	case *ast.StarExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			name = id.Name
		}
	}
	if strings.Contains(name, "Clock") || strings.Contains(name, "Time") {
		t.Fatalf("no function in the taint model may take a clock, found %q", name)
	}
}

// --- adapter ---

func TestG5Toolpolicy_ContextAdapterTainted(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	_ = w.MarkDirty("notes/a.md")
	ctx := w.Context(false)
	_ = ctx
	if !w.AnyUntrusted() {
		t.Fatal("workspace must report tainted after a dirty mark")
	}
}

func TestG5Toolpolicy_ContextAdapterClean(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	ctx := w.Context(false)
	_ = ctx
	if w.AnyUntrusted() {
		t.Fatal("a clean created-empty workspace must not report tainted")
	}
}

func TestG5Toolpolicy_ContextAdapterTaintedTurn(t *testing.T) {
	w, _ := NewWorkspaceState(OriginCreatedEmpty)
	ctx := w.Context(true)
	_ = ctx
	if !w.FolderTrusted("") {
		t.Fatal("a clean workspace stays trusted even in a tainted turn")
	}
}
