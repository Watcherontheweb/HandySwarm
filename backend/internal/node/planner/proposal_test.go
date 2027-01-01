package planner

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testProfiles() map[string]string {
	return map[string]string{
		"agent-1": "model-a",
		"agent-2": "model-b",
	}
}

func approvedCatalog(model string) bool {
	return model == "model-a" || model == "model-b" || model == "model-c"
}

func TestG8Planner_ValidProposal(t *testing.T) {
	p, err := Propose(testProfiles(), "agent-1", "model-c", "faster replies", approvedCatalog)
	if err != nil {
		t.Fatalf("Propose refused a valid change: %v", err)
	}
	if p.Agent != "agent-1" || p.From != "model-a" || p.To != "model-c" {
		t.Fatalf("unexpected proposal fields: %+v", p)
	}
	if p.Reason != "faster replies" {
		t.Fatalf("reason not carried: %q", p.Reason)
	}
	if len(p.ProfileEdit) != 1 || p.ProfileEdit["model"] != "model-c" {
		t.Fatalf("ProfileEdit must hold only the model field change, got %v", p.ProfileEdit)
	}
}

func TestG8Planner_UnknownAgent(t *testing.T) {
	_, err := Propose(testProfiles(), "agent-9", "model-c", "no such agent", approvedCatalog)
	if !errors.Is(err, ErrUnknownAgent) {
		t.Fatalf("want ErrUnknownAgent, got %v", err)
	}
}

func TestG8Planner_SameModel(t *testing.T) {
	_, err := Propose(testProfiles(), "agent-1", "model-a", "no change at all", approvedCatalog)
	if !errors.Is(err, ErrSameModel) {
		t.Fatalf("want ErrSameModel, got %v", err)
	}
}

func TestG8Planner_NotApproved(t *testing.T) {
	_, err := Propose(testProfiles(), "agent-1", "model-zed", "unlisted model", approvedCatalog)
	if !errors.Is(err, ErrNotApproved) {
		t.Fatalf("want ErrNotApproved, got %v", err)
	}
}

func TestG8Planner_NoCatalogCheck(t *testing.T) {
	_, err := Propose(testProfiles(), "agent-1", "model-c", "no catalog at all", nil)
	if !errors.Is(err, ErrNotApproved) {
		t.Fatalf("want ErrNotApproved when the catalog check is missing, got %v", err)
	}
}

func TestG8Planner_EmptyReason(t *testing.T) {
	for _, reason := range []string{"", "   ", "\t"} {
		_, err := Propose(testProfiles(), "agent-1", "model-c", reason, approvedCatalog)
		if !errors.Is(err, ErrEmptyReason) {
			t.Fatalf("want ErrEmptyReason for reason %q, got %v", reason, err)
		}
	}
}

func TestG8Planner_EndsApproveAlwaysAlwaysTrue(t *testing.T) {
	cases := []struct{ agent, to string }{
		{"agent-1", "model-c"},
		{"agent-2", "model-a"},
	}
	for _, c := range cases {
		p, err := Propose(testProfiles(), c.agent, c.to, "switching models", approvedCatalog)
		if err != nil {
			t.Fatalf("Propose refused a valid change: %v", err)
		}
		if !p.EndsApproveAlways {
			t.Fatalf("EndsApproveAlways must always be true for %s", c.agent)
		}
	}
}

func TestG8Planner_TextStatesApproveAlwaysEnds(t *testing.T) {
	p, err := Propose(testProfiles(), "agent-1", "model-c", "faster replies", approvedCatalog)
	if err != nil {
		t.Fatalf("Propose refused a valid change: %v", err)
	}
	text := p.Text()
	for _, want := range []string{"agent-1", "model-a", "model-c", "faster replies", "approve-always"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Text() %q does not mention %q", text, want)
		}
	}
	if !strings.Contains(text, "ends agent agent-1's approve-always rules") {
		t.Fatalf("Text() does not state that applying it ends approve-always rules: %q", text)
	}
}

// TestG8Planner_NoApplyFunction shows the package exposes no write path: no
// exported function or method named Apply, Write, Set or Commit.
func TestG8Planner_NoApplyFunction(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	dir := filepath.Dir(thisFile)
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, nil, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	bad := map[string]bool{"apply": true, "write": true, "set": true, "commit": true, "save": true, "store": true}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				name := strings.ToLower(fn.Name.Name)
				if bad[name] {
					t.Fatalf("package planner exposes a write path: %s in %s", fn.Name.Name, fset.Position(fn.Pos()))
				}
			}
		}
	}
}
