package term

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal is the TCGETS ioctl: it succeeds only on a terminal. A file, a pipe and a character device such as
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
	var termios syscall.Termios
	if err := rc.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)))
		ok = errno == 0
	}); err != nil {
		return false
	}
	return ok
}
