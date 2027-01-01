//go:build !linux && !windows && !darwin

package api

import (
	"errors"
	"net"
)

// Supported reports whether this build can read peer credentials. It is false
// everywhere except linux, so the node refuses to start on those builds.
func Supported() bool { return false }

// peerCred is never available on non-linux builds.
func peerCred(c net.Conn) (uint32, uint32, int, error) {
	return 0, 0, 0, errors.New("api: peer credentials require linux")
}

// fileOwnerUID is never available on non-linux builds.
func fileOwnerUID(path string) (uint32, error) {
	return 0, errors.New("api: peer credentials require linux")
}
