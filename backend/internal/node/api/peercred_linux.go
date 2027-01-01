//go:build linux

package api

import (
	"errors"
	"net"
	"os"
	"syscall"
)

// Supported reports whether this build can read peer credentials.
func Supported() bool { return true }

// peerCred reads SO_PEERCRED from a Unix connection and returns the peer's
// uid, gid and pid.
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
		cred  *syscall.Ucred
		opErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, opErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, 0, err
	}
	if opErr != nil {
		return 0, 0, 0, opErr
	}
	if cred == nil {
		return 0, 0, 0, errors.New("api: no peer credentials")
	}
	return cred.Uid, cred.Gid, int(cred.Pid), nil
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
