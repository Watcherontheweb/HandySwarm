// G4-09: the doctor's model gateway checks. The doctor reads the file system only:
// it never dials the gateway and never joins anything (as doctorRun already says).
//
// A missing gateway socket is a warning, not a failure (slice flag 1, default warn):
// a node with no model is a valid chat-less node. A socket that is present but wrong
// (a symlink, not a socket, or under a world-writable ancestor) is a failure, and so
// is a socket whose directory holds no model.
package main

import (
	"os"
	"path/filepath"
)

// gatewayModelName is the file the gateway loads its model from, next to its socket.
const gatewayModelName = "model.skein"

// checkGateway reports the model gateway's state for socket. An empty or missing
// socket warns (turns are off); a present socket must be a real unix socket whose
// ancestors are not world-writable and whose directory holds a model.
func checkGateway(socket string) []doctorCheck {
	if socket == "" {
		return []doctorCheck{warnCheck("no model gateway socket configured; turns are off")}
	}
	fi, err := os.Lstat(socket)
	switch {
	case err != nil && os.IsNotExist(err):
		return []doctorCheck{warnCheck("model gateway socket is not present; turns are off")}
	case err != nil:
		return []doctorCheck{failCheck("model gateway socket cannot be inspected")}
	case fi.Mode()&os.ModeSymlink != 0:
		return []doctorCheck{failCheck("model gateway socket is a symlink")}
	case fi.Mode()&os.ModeSocket == 0:
		return []doctorCheck{failCheck("model gateway socket is not a socket")}
	}
	if c, bad := checkGatewayAncestors(filepath.Dir(socket)); bad {
		return []doctorCheck{c}
	}
	if c, bad := checkGatewayModel(filepath.Dir(socket)); bad {
		return []doctorCheck{c}
	}
	return []doctorCheck{okCheck("model gateway socket is present")}
}

// checkGatewayAncestors walks up from dir and fails on the first world-writable one.
// The returned bool is true when a check failed.
func checkGatewayAncestors(dir string) (doctorCheck, bool) {
	first := true
	for {
		fi, err := os.Lstat(dir)
		if err != nil {
			return failCheck("model gateway directory cannot be inspected"), true
		}
		if !fi.IsDir() {
			return failCheck("model gateway directory is not a directory"), true
		}
		// The socket's own directory must never be world-writable. A higher
		// ancestor may be a sticky shared directory such as the system temp
		// directory: the sticky bit stops other users renaming or removing the
		// directories beneath it.
		if fi.Mode().Perm()&0o002 != 0 && (first || fi.Mode()&os.ModeSticky == 0) {
			return failCheck("model gateway directory is world-writable"), true
		}
		first = false
		parent := filepath.Dir(dir)
		if parent == dir {
			return doctorCheck{}, false
		}
		dir = parent
	}
}

// checkGatewayModel reports whether the gateway's directory holds a model.
func checkGatewayModel(dir string) (doctorCheck, bool) {
	fi, err := os.Lstat(filepath.Join(dir, gatewayModelName))
	switch {
	case err != nil && os.IsNotExist(err):
		return warnCheck("no model is present next to the gateway socket"), true
	case err != nil:
		return failCheck("the model next to the gateway socket cannot be inspected"), true
	case !fi.Mode().IsRegular():
		return failCheck("the model next to the gateway socket is not a regular file"), true
	}
	return doctorCheck{}, false
}
