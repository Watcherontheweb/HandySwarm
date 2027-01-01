// G5-08: pinning and grant voiding. A Pin is the deterministic fingerprint of a
// workspace tree plus the fixed list of workspace config files. It is stored in
// a grant's scope when the call is an interpreter or build tool in pinned form.
// Verify is called before each dispatch; any change voids the grant and the
// caller answers the card again.
//
// Rules (plan 6.5):
//   - the tree hash is deterministic: sorted paths, mode bits, file bytes;
//   - symlinks are refused;
//   - special files (sockets, devices, pipes) are refused;
//   - .pyc and .pyo anywhere in the pinned tree are refused;
//   - the pinned config files are the fixed list below;
//   - a config change voids the grant even when the config is outside the tree.
//
// Nothing here approves anything and nothing here runs a tool: TreeHash,
// ConfigHashes, NewPin and Verify are pure functions over an fs.FS. The next
// slice (G5-09 dispatch) calls Verify before every dispatch of a pinned call
// and voids the grant on any error, after which the caller answers the card
// again.
//
// No timers, sleeps or wall-clock reads (CONTRACT R5). No secret, plaintext or
// absolute path in any error string (CONTRACT 6, 11).
package toolpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

// Refusals of the pinning rules. Each is a named sentinel so a caller can tell
// them apart without matching text.
var (
	// ErrPinSymlink refuses a symlink anywhere in the pinned tree.
	ErrPinSymlink = errors.New("toolpolicy: symlink in the pinned tree")
	// ErrPinSpecial refuses a special file (socket, device, pipe) in the tree.
	ErrPinSpecial = errors.New("toolpolicy: special file in the pinned tree")
	// ErrPinBytecode refuses a .pyc or .pyo file anywhere in the tree.
	ErrPinBytecode = errors.New("toolpolicy: compiled bytecode in the pinned tree")
	// ErrPinChanged voids a grant whose tree no longer matches its pin.
	ErrPinChanged = errors.New("toolpolicy: the pinned tree changed; the grant is void")
	// ErrPinConfigChanged voids a grant whose config files no longer match.
	ErrPinConfigChanged = errors.New("toolpolicy: a pinned config changed; the grant is void")
)

// pinnedConfigFiles is the fixed list of workspace config files that are hashed
// alongside the tree: build files, lockfiles and interpreter config.
var pinnedConfigFiles = []string{
	"pyproject.toml",
	"package.json",
	"Makefile",
	".npmrc",
	"pip.conf",
	"package-lock.json",
	"yarn.lock",
	"pnpm-lock.yaml",
	"poetry.lock",
	"Pipfile.lock",
	"requirements.txt",
	"go.sum",
	"Cargo.lock",
	"composer.lock",
	"Gemfile.lock",
}

// pinnedTools is the fixed list of interpreters and build tools that run in
// pinned form, so a grant for one of them carries a Pin in its scope.
var pinnedTools = map[string]bool{
	"python":  true,
	"python3": true,
	"pip":     true,
	"pip3":    true,
	"pytest":  true,
	"node":    true,
	"npm":     true,
	"yarn":    true,
	"pnpm":    true,
	"make":    true,
	"go":      true,
	"cargo":   true,
}

// PinnedForm reports whether tool is an interpreter or a build tool that runs
// in pinned form. Only such a call stores a Pin in its grant scope.
func PinnedForm(tool string) bool { return pinnedTools[tool] }

// Pin is the pinned form of a workspace: the tree hash and the config hashes.
// It is stored in a grant's scope when the call is an interpreter or build tool
// in pinned form.
type Pin struct {
	// Tree is the deterministic hash of the pinned directory.
	Tree string `json:"tree"`
	// Configs maps each pinned config file name to its content hash.
	Configs map[string]string `json:"configs"`
}

// TreeHash returns the deterministic hash of the directory dir under fsys. The
// hash covers sorted paths, mode bits and file bytes. Symlinks, special files
// and .pyc/.pyo files are refused.
func TreeHash(fsys fs.FS, dir string) (string, error) {
	h := sha256.New()
	if err := hashTree(fsys, dir, h); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashTree walks dir and feeds sorted paths, mode bits and file bytes to h.
// fs.WalkDir visits entries in lexical order, so the same tree always gives the
// same bytes and therefore the same hash.
func hashTree(fsys fs.FS, dir string, h io.Writer) error {
	dir = path.Clean(dir)
	return fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrPinSymlink, p)
		}
		if d.IsDir() {
			fmt.Fprintf(h, "d\x00%s\x00%s\x00", p, mode)
			return nil
		}
		if !mode.IsRegular() {
			return fmt.Errorf("%w: %s", ErrPinSpecial, p)
		}
		if isBytecodePath(p) {
			return fmt.Errorf("%w: %s", ErrPinBytecode, p)
		}
		fmt.Fprintf(h, "f\x00%s\x00%s\x00", p, mode)
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		io.WriteString(h, "\x00")
		return nil
	})
}

// ConfigHashes returns the content hash of each pinned config file under root.
// Files that do not exist are omitted, so an absent config is not a change.
func ConfigHashes(fsys fs.FS, root string) map[string]string {
	m, _ := configHashes(fsys, root)
	return m
}

// configHashes is ConfigHashes with the read error, for callers that must
// refuse rather than carry a partial pin.
func configHashes(fsys fs.FS, root string) (map[string]string, error) {
	out := map[string]string{}
	base := path.Clean(root)
	for _, name := range pinnedConfigFiles {
		p := path.Join(base, name)
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return out, err
		}
		sum := sha256.Sum256(b)
		out[name] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// NewPin builds a Pin from the tree at treeDir and the configs at root. The
// two may differ: a config outside the pinned tree still voids the grant when
// it changes.
func NewPin(fsys fs.FS, treeDir, root string) (Pin, error) {
	t, err := TreeHash(fsys, treeDir)
	if err != nil {
		return Pin{}, err
	}
	c, err := configHashes(fsys, root)
	if err != nil {
		return Pin{}, err
	}
	return Pin{Tree: t, Configs: c}, nil
}

// Verify checks a Pin against the current state of fsys. It is called before
// each dispatch of a pinned call. Any change voids the grant: the caller then
// answers the card again. A config change voids the grant even when the config
// is outside the tree.
func Verify(pin Pin, fsys fs.FS, treeDir, root string) error {
	t, err := TreeHash(fsys, treeDir)
	if err != nil {
		return err
	}
	if t != pin.Tree {
		return ErrPinChanged
	}
	c, err := configHashes(fsys, root)
	if err != nil {
		return err
	}
	if !sameHashes(pin.Configs, c) {
		return ErrPinConfigChanged
	}
	return nil
}

// isBytecodePath reports whether p ends in .pyc or .pyo (case-insensitive).
func isBytecodePath(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".pyc") || strings.HasSuffix(l, ".pyo")
}

// sameHashes reports whether two config-hash maps are equal.
func sameHashes(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
