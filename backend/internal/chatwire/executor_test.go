package chatwire

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/chattools"
)

func testExecutor(t *testing.T) (*Executor, string) {
	t.Helper()
	state := t.TempDir()
	m, err := chattools.NewManager(state)
	if err != nil {
		t.Fatal(err)
	}
	return NewExecutor(m, nil), filepath.Join(m.BaseDir(), "bot-1")
}

// TestAdapterRefusesWithoutMatchingLoopApproval: a write or command that
// does not carry a loop authorization for the same bot, tool and exact
// arguments never reaches the file tools or the command runner.
func TestAdapterRefusesWithoutMatchingLoopApproval(t *testing.T) {
	e, wsDir := testExecutor(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		call chatloop.Call
		auth chatloop.Authorization
	}{
		{"write zero auth", chatloop.Call{Tool: chatloop.ToolWriteFile, BotID: "bot-1", Arguments: `{"content":"x","path":"a.txt"}`}, chatloop.Authorization{}},
		{"command zero auth", chatloop.Call{Tool: chatloop.ToolRunCommand, BotID: "bot-1", Arguments: `{"argv":["echo","hi"]}`}, chatloop.Authorization{}},
	} {
		if _, err := e.Run(ctx, c.call, c.auth); err != ErrNotAuthorized {
			t.Errorf("%s: err=%v, want not authorized", c.name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(wsDir, "a.txt")); err == nil {
			t.Fatal("write happened without authorization")
		}
}

// TestChatToolsAuthorizationDerivedOnlyInAdapter proves that the chattools
// write/command authorizations and the Windows sandbox authorization
// (Approved: true) are built only inside this adapter, and only in the
// functions that first check the loop authorization.
func TestChatToolsAuthorizationDerivedOnlyInAdapter(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := map[string]map[string]bool{
		"AuthorizeWriteFile":   {"internal/chatwire/executor.go:Run": true},
		"AuthorizeRunCommand":  {"internal/chatwire/executor.go:Run": true, "internal/chatwire/command_auth.go:verifyCommandAuth": true},
		"windowsAuthorization": {"internal/chatwire/windows_runner.go:RunCommand": true},
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/node/chattools/") {
			return nil // the file tools package defines them
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					name := ""
					switch fun := x.Fun.(type) {
					case *ast.SelectorExpr:
						name = fun.Sel.Name
					case *ast.Ident:
						name = fun.Name
					}
					if ok, known := allowed[name]; known && !ok[rel+":"+fn.Name.Name] {
						t.Errorf("%s: %s called from %s", rel, name, fn.Name.Name)
					}
				case *ast.CompositeLit:
					sel, ok := x.Type.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Authorization" {
						return true
					}
					if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "winsandbox" {
						return true
					}
					if rel != "internal/chatwire/windows_runner.go" || fn.Name.Name != "windowsAuthorization" {
						t.Errorf("%s: winsandbox.Authorization built in %s", rel, fn.Name.Name)
					}
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Approved" && (rel != "internal/chatwire/windows_runner.go" || fn.Name.Name != "windowsAuthorization") {
								t.Errorf("%s: winsandbox Approved set in %s", rel, fn.Name.Name)
							}
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTidyPathOnlyRemovesHarmlessSpellings(t *testing.T) {
	for in, want := range map[string]string{"./notes.txt": "notes.txt", "./": ".", "././a/b": "a/b", "docs/": "docs", "notes.txt": "notes.txt",
		"../x": "../x", "/etc": "/etc", "a/../b": "a/../b", "..": ".."} {
		if got := tidyPath(in); got != want {
			t.Errorf("tidyPath(%q) = %q, want %q", in, got, want)
		}
	}
}
