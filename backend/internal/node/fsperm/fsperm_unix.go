//go:build !windows

// Package fsperm holds the platform-specific halves of the node's private-file
// checks: ownership by the current user, the expected permission bits, and
// flushing a directory after a rename.
package fsperm

import (
	"errors"
	"os"
	"syscall"
)

// OwnerIsCurrentUser reports whether path is owned by the current user.
func OwnerIsCurrentUser(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, errors.New("fsperm: owner unknown")
	}
	return int(st.Uid) == os.Getuid(), nil
}

// OwnerUID returns the numeric owner of path.
func OwnerUID(path string) (uint32, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("fsperm: owner unknown")
	}
	return st.Uid, nil
}

// ModeIs reports whether info carries exactly the Unix permission bits want.
// path is unused on Unix; Windows uses it to read the access-control list.
func ModeIs(path string, info os.FileInfo, want os.FileMode) bool {
	return info.Mode().Perm() == want.Perm()
}

// ModeIsOneOf reports whether info carries one of the Unix permission sets.
func ModeIsOneOf(path string, info os.FileInfo, wants ...os.FileMode) bool {
	for _, w := range wants {
		if info.Mode().Perm() == w.Perm() {
			return true
		}
	}
	return false
}

// SyncDir flushes dir so a rename or removal inside it is durable.
func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// CurrentSocketUID returns the local peer UID that represents this process on
// the node's Unix socket.
func CurrentSocketUID() uint32 {
	return uint32(os.Getuid())
}
