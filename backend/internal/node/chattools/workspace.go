package chattools

import (
	"os"
	"path/filepath"
	"strings"
)

const workspacesSubdir = "bot-workspaces"

// Manager creates and opens isolated per-bot workspaces under a node state
// directory: <stateDir>/bot-workspaces/<botID>/.
type Manager struct {
	baseDir string
}

// NewManager initializes a workspace Manager rooted under stateDir.
// It creates <stateDir>/bot-workspaces with owner-only permissions (0700 on
// Unix, protected owner-only DACL on Windows) and refuses symlinks.
func NewManager(stateDir string) (*Manager, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, refuse(CodeWorkspaceError, "state directory is required")
	}
	absState, err := filepath.Abs(filepath.Clean(stateDir))
	if err != nil {
		return nil, refuse(CodeWorkspaceError, "cannot resolve state directory")
	}
	st, err := os.Lstat(absState)
	if err != nil {
		return nil, refuse(CodeWorkspaceError, "state directory is not accessible")
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, refuse(CodeSymlinkForbidden, "state directory cannot be a symlink")
	}
	if !st.IsDir() {
		return nil, refuse(CodeWorkspaceError, "state path is not a directory")
	}

	baseDir := filepath.Join(absState, workspacesSubdir)
	if err := ensurePrivateDir(baseDir); err != nil {
		return nil, err
	}
	return &Manager{baseDir: baseDir}, nil
}

// BaseDir returns the parent directory containing all bot workspaces.
func (m *Manager) BaseDir() string {
	return m.baseDir
}

// Workspace is an open, os.Root-confined per-bot workspace.
// Callers must call Close when done.
type Workspace struct {
	botID string
	dir   string
	root  *os.Root
}

// Open ensures the bot's private workspace directory exists with owner-only
// permissions and opens an os.Root handle confined to it.
func (m *Manager) Open(botID string) (*Workspace, error) {
	if err := ValidateBotID(botID); err != nil {
		return nil, err
	}
	// Re-verify baseDir has not been swapped for a symlink.
	baseInfo, err := os.Lstat(m.baseDir)
	if err != nil {
		return nil, refuse(CodeWorkspaceError, "workspaces directory is not accessible")
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return nil, refuse(CodeSymlinkForbidden, "workspaces directory is invalid")
	}

	dir := filepath.Join(m.baseDir, botID)
	// Belt-and-suspenders check that dir is a direct child of baseDir.
	if filepath.Dir(dir) != m.baseDir {
		return nil, refuse(CodePathEscape, "workspace path escapes base directory")
	}

	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, refuse(CodeWorkspaceError, "cannot open confined workspace root")
	}

	// Post-open verification: ensure dir is still a real directory, not a symlink.
	postInfo, err := os.Lstat(dir)
	if err != nil || postInfo.Mode()&os.ModeSymlink != 0 || !postInfo.IsDir() {
		_ = root.Close()
		return nil, refuse(CodeSymlinkForbidden, "workspace directory changed during open")
	}

	return &Workspace{
		botID: botID,
		dir:   dir,
		root:  root,
	}, nil
}

// BotID returns the validated bot identifier for this workspace.
func (w *Workspace) BotID() string {
	if w == nil {
		return ""
	}
	return w.botID
}

// Dir returns the host path of this workspace directory.
func (w *Workspace) Dir() string {
	if w == nil {
		return ""
	}
	return w.dir
}

// Close releases the underlying os.Root handle.
func (w *Workspace) Close() error {
	if w == nil || w.root == nil {
		return nil
	}
	return w.root.Close()
}

func (w *Workspace) checkOpen() error {
	if w == nil || w.root == nil {
		return refuse(CodeWorkspaceError, "workspace is not open")
	}
	return nil
}

// ensureNoSymlinkParents walks each parent segment via root.Lstat to reject
// symlinks before any operation.
func ensureNoSymlinkParents(root *os.Root, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		info, err := root.Lstat(prefix)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return mapPathErr(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return refuse(CodeSymlinkForbidden, "symbolic links are forbidden inside the workspace")
		}
	}
	return nil
}
