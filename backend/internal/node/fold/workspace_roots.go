package fold

import (
	"fmt"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// Workspace roots (G5-26, D127): a workspace root is trusted for tool calls
// only by a signed workspace_root.set from an adult admin. Trusting raises
// power, so in multi mode it waits as a pending change; clearing only takes
// power away and applies at once.
const (
	KindWorkspaceRootSet   = "workspace_root.set"
	KindWorkspaceRootClear = "workspace_root.clear"

	maxWorkspaceRootBytes = 4096
)

// WorkspaceRootSetBody is the body of workspace_root.set.
type WorkspaceRootSetBody struct {
	Root    string `json:"root"`
	Trusted bool   `json:"trusted"`
}

// WorkspaceRootClearBody is the body of workspace_root.clear.
type WorkspaceRootClearBody struct {
	Root string `json:"root"`
}

func init() {
	registerKind(KindWorkspaceRootSet, applyWorkspaceRootSet)
	registerKind(KindWorkspaceRootClear, applyWorkspaceRootClear)
}

// validWorkspaceRoot: absolute, already clean, no "..", bounded.
func validWorkspaceRoot(root string) bool {
	if root == "" || len(root) > maxWorkspaceRootBytes || !filepath.IsAbs(root) {
		return false
	}
	if filepath.Clean(root) != root {
		return false
	}
	for _, part := range strings.Split(root, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

func (tb *SetBTables) workspaceRoots() map[string]map[string]string {
	if tb.WorkspaceRoots == nil {
		tb.WorkspaceRoots = map[string]map[string]string{}
	}
	return tb.WorkspaceRoots
}

func applyWorkspaceRootSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b WorkspaceRootSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !validWorkspaceRoot(b.Root) {
		return nil, fmt.Errorf("%w: an absolute, clean workspace root is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, b.Trusted, "workspace-root:"+b.Root, func() error {
		trusted := "false"
		if b.Trusted {
			trusted = "true"
		}
		tb.workspaceRoots()[b.Root] = map[string]string{"root": b.Root, "trusted": trusted, "set_in": hash}
		return nil
	})
}

func applyWorkspaceRootClear(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b WorkspaceRootClearBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !validWorkspaceRoot(b.Root) {
		return nil, fmt.Errorf("%w: an absolute, clean workspace root is required", ErrInvalidBody)
	}
	author, err := setBAuthor(st, e)
	if err != nil {
		return nil, err
	}
	tb := st.setBTables()
	return setBCommit(st, e, hash, author, false, "workspace-root:"+b.Root, func() error {
		if _, ok := tb.workspaceRoots()[b.Root]; !ok {
			return fmt.Errorf("%w: unknown workspace root", ErrConflict)
		}
		delete(tb.workspaceRoots(), b.Root)
		return nil
	})
}

// WorkspaceRootTrusted reports whether root was marked trusted by a signed
// entry that applied. Anything else, including a root never set, is untrusted.
func WorkspaceRootTrusted(st *State, root string) bool {
	if st == nil || st.SetB == nil || !validWorkspaceRoot(root) {
		return false
	}
	row := st.SetB.WorkspaceRoots[root]
	return row != nil && row["trusted"] == "true"
}
