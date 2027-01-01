//go:build unix

package chattools

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

func ensurePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return refuse(CodeSymlinkForbidden, "workspace path cannot be a symlink")
		}
		if !info.IsDir() {
			return refuse(CodeWorkspaceError, "workspace path is not a directory")
		}
		if info.Mode().Perm() != 0o700 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return refuse(CodeWorkspaceError, "cannot enforce owner-only workspace permissions")
			}
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return refuse(CodeWorkspaceError, "cannot inspect workspace directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		if os.IsExist(err) {
			return ensurePrivateDir(dir)
		}
		if isDiskFullErr(err) {
			return refuse(CodeDiskFull, "insufficient disk space for workspace")
		}
		return refuse(CodeWorkspaceError, "cannot create workspace directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return refuse(CodeWorkspaceError, "cannot set owner-only workspace permissions")
	}
	return nil
}

// openRegularNoFollow atomically opens a regular file inside root without
// following symlinks (O_NOFOLLOW) and without blocking on FIFOs (O_NONBLOCK).
// It then validates on the open file descriptor that the file is regular and
// has link count == 1 (rejecting hard links and special files).
func openRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	if err := ensureNoSymlinkParents(root, rel); err != nil {
		return nil, nil, err
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, mapOpenErr(err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, refuse(CodeWorkspaceError, "cannot inspect open file")
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, nil, refuse(CodeIsDirectory, "path refers to a directory")
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, refuse(CodeSpecialFile, "special files are forbidden")
	}
	if nlink := fileLinkCount(info); nlink > 1 {
		_ = f.Close()
		return nil, nil, refuse(CodeHardlinkForbidden, "hard-linked files are forbidden")
	}
	return f, info, nil
}

// openDirNoFollow atomically opens a directory inside root without following
// symlinks or blocking on special files.
func openDirNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	if rel != "." {
		if err := ensureNoSymlinkParents(root, rel); err != nil {
			return nil, nil, err
		}
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, mapOpenErr(err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, refuse(CodeWorkspaceError, "cannot inspect directory")
	}
	if !info.IsDir() {
		_ = f.Close()
		return nil, nil, refuse(CodeNotDirectory, "path is not a directory")
	}
	return f, info, nil
}

// openTempForWrite creates an exclusive 0600 temporary file inside root without
// following symlinks.
func openTempForWrite(root *os.Root, rel string) (*os.File, error) {
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, mapOpenErr(err)
	}
	return f, nil
}

// checkExistingTargetBeforeWrite inspects an existing destination before atomic
// rename so symlinks, directories, special files, and hard links are refused.
func checkExistingTargetBeforeWrite(root *os.Root, rel string) error {
	info, err := root.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return mapPathErr(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
	}
	if info.IsDir() {
		return refuse(CodeIsDirectory, "cannot overwrite a directory")
	}
	if !info.Mode().IsRegular() {
		return refuse(CodeSpecialFile, "cannot write to a special file")
	}
	if fileLinkCount(info) > 1 {
		return refuse(CodeHardlinkForbidden, "cannot write to a hard-linked file")
	}
	return nil
}

func fileLinkCount(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Nlink)
	}
	return 1
}

func isDiskFullErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func mapOpenErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return refuse(CodeNotDirectory, "path component is not a directory")
	}
	if errors.Is(err, syscall.EISDIR) {
		return refuse(CodeIsDirectory, "path refers to a directory")
	}
	if errors.Is(err, syscall.ENXIO) || errors.Is(err, syscall.EWOULDBLOCK) {
		return refuse(CodeSpecialFile, "special files are forbidden")
	}
	if os.IsNotExist(err) {
		return refuse(CodeNotFound, "file or directory not found")
	}
	if isDiskFullErr(err) {
		return refuse(CodeDiskFull, "insufficient disk space")
	}
	return refuse(CodePathEscape, "path access refused")
}

func mapPathErr(err error) error {
	return mapOpenErr(err)
}
