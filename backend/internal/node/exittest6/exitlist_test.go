package exittest6

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// exitList is every Gate 6 exit test. Each must exist in this package and none
// may skip.
var exitList = []string{
	"TestG6Exit_ManifestSignedByNode",
	"TestG6Exit_AgeBackupToSheetRecipient",
	"TestG6Exit_ReleasePolicyTwoOfThree",
	"TestG6Exit_VersionFloorRules",
	"TestG6Exit_TargetParsingAndWarning",
	"TestG6Exit_BackupCheckWithoutSheet",
	"TestG6Exit_StagedInstallAndRollback",
	"TestG6Exit_SystemdUnitsHardening",
	"TestG6Exit_IncrementalExport",
	"TestG6Exit_BackupAndRestoreFreshTree",
}

func TestG6Exit_ListCompleteAndNoSkips(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || !strings.HasPrefix(fd.Name.Name, "TestG6Exit_") {
				continue
			}
			found[fd.Name.Name] = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow") {
					t.Errorf("%s skips", fd.Name.Name)
				}
				return true
			})
		}
	}
	for _, name := range exitList {
		if !found[name] {
			t.Errorf("exit test %s is missing", name)
		}
	}
}
