//go:build darwin

package term

import (
	"os"

	"golang.org/x/sys/unix"
)

// isTerminal is the TIOCGETA ioctl: it succeeds only on a terminal. A file, a pipe and a character device such as
// /dev/null fail it with ENOTTY. The file descriptor is used inside SyscallConn().Control so the file stays
// non-blocking and cannot be closed under the call.
func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	if err := rc.Control(func(fd uintptr) {
		_, terr := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
		ok = terr == nil
	}); err != nil {
		return false
	}
	return ok
}
