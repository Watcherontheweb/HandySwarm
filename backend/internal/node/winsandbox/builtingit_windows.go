//go:build windows

package winsandbox

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// builtinGitEnabled turns on the built-in git for direct "git ..." commands on
// Windows. Set it to false to refuse git again. git run through cmd or
// PowerShell stays refused either way.
var builtinGitEnabled = true

// BuiltInGitFile is the name the built-in git is written under, inside the
// bot workspace, before a git command runs.
const BuiltInGitFile = ".hs-botgit.exe"

//go:embed botgitbin/botgit-windows-amd64.exe.gz
var builtinGitGz []byte

// builtinGitExe is the built-in git, unpacked once from its compressed copy.
var builtinGitExe = unpackBuiltinGit()

func unpackBuiltinGit() []byte {
	zr, err := gzip.NewReader(bytes.NewReader(builtinGitGz))
	if err != nil {
		panic("built-in git is unreadable")
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		panic("built-in git is unreadable")
	}
	return b
}

// isDirectGit reports whether argv runs git directly (not through a shell).
func isDirectGit(argv []string) bool {
	return len(argv) > 0 && isGitName(argv[0])
}

// builtinGitProblem is a clear refusal when the built-in git file cannot be
// prepared safely.
func builtinGitProblem(details string) error {
	return refuse(ReasonCommandUnavailable, ErrCommandUnavailable, details)
}

// installBuiltinGit makes sure the workspace holds exactly the built-in git
// under .hs-botgit.exe, then opens it with sharing that allows reading only.
// While that handle is open, nothing can write, replace, rename, or delete the
// file, so the program that starts is the built-in git. The caller closes the
// handle after the command finishes. It runs in the host process, before the
// sandboxed process starts.
func installBuiltinGit(workspace string) (string, windows.Handle, error) {
	dst := filepath.Join(workspace, BuiltInGitFile)
	if err := ensureBuiltinGitFile(dst); err != nil {
		return "", 0, err
	}
	h, err := openLockedRead(dst)
	if err != nil {
		return "", 0, builtinGitProblem("builtin_git_file_locked")
	}
	if !handleIsBuiltinGit(h) {
		windows.CloseHandle(h)
		return "", 0, builtinGitProblem("builtin_git_file_changed")
	}
	excludeBuiltinGit(workspace)
	return dst, h, nil
}

func ensureBuiltinGitFile(dst string) error {
	st, err := os.Lstat(dst)
	if err == nil {
		if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return builtinGitProblem("builtin_git_file_not_regular")
		}
		if p, err := windows.UTF16PtrFromString(dst); err == nil {
			if attrs, err := windows.GetFileAttributes(p); err == nil && attrs&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_READONLY) != 0 {
				if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
					return builtinGitProblem("builtin_git_file_link")
				}
				if attrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
					if same, _ := fileIsBuiltinGit(dst); !same {
						return builtinGitProblem("builtin_git_file_not_replaceable")
					}
				}
			}
		}
		if same, readable := fileIsBuiltinGit(dst); same {
			return nil
		} else if !readable {
			return builtinGitProblem("builtin_git_file_locked")
		}
		// Different content: replace it, unless it is read-only or locked.
		if err := os.Remove(dst); err != nil {
			return builtinGitProblem("builtin_git_file_not_replaceable")
		}
	} else if !os.IsNotExist(err) {
		return builtinGitProblem("builtin_git_file_unreadable")
	}
	if err := os.WriteFile(dst, builtinGitExe, 0o700); err != nil {
		return builtinGitProblem("builtin_git_file_not_writable")
	}
	return nil
}

func fileIsBuiltinGit(p string) (same bool, readable bool) {
	f, err := os.Open(p)
	if err != nil {
		return false, false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, false
	}
	return string(h.Sum(nil)) == string(sha256Sum(builtinGitExe)), true
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// openLockedRead opens a file for reading and allows others to read it, but
// not to write, rename, or delete it.
func openLockedRead(p string) (windows.Handle, error) {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(pp, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func handleIsBuiltinGit(h windows.Handle) bool {
	if _, err := windows.Seek(h, 0, 0); err != nil {
		return false
	}
	hash := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		if n > 0 {
			hash.Write(buf[:n])
		}
		if err != nil || n == 0 {
			break
		}
	}
	return string(hash.Sum(nil)) == string(sha256Sum(builtinGitExe))
}

// excludeBuiltinGit adds the built-in git file to .git/info/exclude, so real
// git does not show it as untracked. Only done when .git is a real folder.
func excludeBuiltinGit(workspace string) {
	gd := filepath.Join(workspace, ".git")
	st, err := os.Lstat(gd)
	if err != nil || !st.IsDir() {
		return
	}
	info := filepath.Join(gd, "info")
	if st, err := os.Lstat(info); err == nil && !st.IsDir() {
		return
	}
	p := filepath.Join(info, "exclude")
	if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() {
		return
	}
	b, _ := os.ReadFile(p)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "/"+BuiltInGitFile {
			return
		}
	}
	if err := os.MkdirAll(info, 0o755); err != nil {
		return
	}
	add := "/" + BuiltInGitFile + "\n"
	if len(b) > 0 && !strings.HasSuffix(string(b), "\n") {
		add = "\n" + add
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(add)
}

// BuiltinGitSHA256 returns the hash of the embedded built-in git.
func BuiltinGitSHA256() string {
	s := sha256.Sum256(builtinGitExe)
	return hex.EncodeToString(s[:])
}
