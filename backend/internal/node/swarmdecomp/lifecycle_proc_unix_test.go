//go:build unix

package swarmdecomp

import (
	"errors"
	"syscall"
)

// processGone reports whether no process with pid exists any more.
func processGone(pid int) bool {
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}
