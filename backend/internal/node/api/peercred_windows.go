//go:build windows

package api

import (
	"errors"
	"net"

	"skeinworks/shim/internal/node/fsperm"
)

// Supported reports whether this build can gate Unix-socket connections by
// peer identity. Windows has no SO_PEERCRED, so the gate is the socket's
// location instead: the socket lives in a directory whose ACL admits only the
// current user, SYSTEM and Administrators (checked in Start).
func Supported() bool { return true }

// windowsUID is the uid every local Windows caller is admitted as. Pass
// -allow-uid 0 to admit local callers on Windows.
const windowsUID = 0

// peerCred accepts a Unix connection on Windows and reports windowsUID as the
// peer. Only local processes that can open the private socket directory can
// connect.
func peerCred(c net.Conn) (uint32, uint32, int, error) {
	if _, ok := c.(*net.UnixConn); !ok {
		return 0, 0, 0, errors.New("api: not a unix connection")
	}
	return windowsUID, 0, 0, nil
}

// fileOwnerUID returns 0 when path is owned by the current user and 1 otherwise.
func fileOwnerUID(path string) (uint32, error) {
	ok, err := fsperm.OwnerIsCurrentUser(path)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 1, nil
	}
	return windowsUID, nil
}
