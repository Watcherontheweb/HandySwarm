//go:build !windows

package lifecycle

import (
	"errors"
	"syscall"
)

// processAlive reports whether pid still exists. The child is reaped by the
// supervisor's Wait, so a zombie does not linger.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
