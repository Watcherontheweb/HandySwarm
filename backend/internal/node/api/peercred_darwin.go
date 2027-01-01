//go:build darwin

package api

import (
	"errors"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Supported reports whether this build can read peer credentials. On macOS
// the kernel returns them through LOCAL_PEERCRED.
func Supported() bool { return true }

// peerCred reads LOCAL_PEERCRED from a Unix connection and returns the peer's
// uid and gid. macOS reports the peer pid separately (LOCAL_PEERPID); when
// that is unavailable the pid is 0.
func peerCred(c net.Conn) (uint32, uint32, int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, 0, 0, errors.New("api: not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, 0, err
	}
	var (
		cred  *unix.Xucred
		pid   int
		opErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, opErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if opErr != nil {
			return
		}
		if p, perr := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); perr == nil {
			pid = p
		}
	}); err != nil {
		return 0, 0, 0, err
	}
	if opErr != nil {
		return 0, 0, 0, opErr
	}
	if cred == nil {
		return 0, 0, 0, errors.New("api: no peer credentials")
	}
	var gid uint32
	if cred.Ngroups > 0 {
		// On macOS the first group of the peer credential is the effective gid.
		gid = cred.Groups[0]
	}
	return cred.Uid, gid, pid, nil
}

// fileOwnerUID returns the uid that owns path. It is used to decide whether a
// stale socket may be removed: only a socket owned by the service user is.
func fileOwnerUID(path string) (uint32, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("api: no owner information for path")
	}
	return st.Uid, nil
}
