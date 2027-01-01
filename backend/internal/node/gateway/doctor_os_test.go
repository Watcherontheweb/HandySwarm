//go:build linux

package gateway

import (
	"io/fs"
	"syscall"
	"testing"
)

// The real file-system view must report the sticky bit the way the doctor tests it, or a socket under a
// sticky world-writable directory such as the temp directory is refused for the wrong reason.
func TestG4DoctorOS_SysModeKeepsSpecialBitsApart(t *testing.T) {
	m := sysMode(syscall.S_IFDIR | syscall.S_ISVTX | 0o777)
	if m&fs.ModeSticky == 0 || !m.IsDir() || m.Perm() != 0o777 {
		t.Fatalf("sticky directory: %v", m)
	}
	if m := sysMode(syscall.S_IFDIR | 0o755); m&fs.ModeSticky != 0 {
		t.Fatalf("plain directory reads as sticky: %v", m)
	}
	if m := sysMode(syscall.S_IFREG | syscall.S_ISGID | syscall.S_ISUID | 0o750); m&fs.ModeSetgid == 0 || m&fs.ModeSetuid == 0 || m.Perm() != 0o750 {
		t.Fatalf("setuid/setgid: %v", m)
	}
}
