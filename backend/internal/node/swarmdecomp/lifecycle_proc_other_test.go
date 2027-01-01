//go:build !unix

package swarmdecomp

import (
	"os"
)

// processGone reports whether no process with pid exists any more. Windows has
// no signal 0 probe, so ask the OS for the process instead: os.FindProcess
// fails there once the pid is gone.
func processGone(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	_ = p.Release()
	return false
}
