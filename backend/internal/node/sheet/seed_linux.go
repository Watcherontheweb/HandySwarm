//go:build linux

package sheet

import "syscall"

// prSetDumpable is the prctl option that clears the dumpable flag.
const prSetDumpable = 4

// lockMemory is a best-effort hardening step on Linux: it mlocks the seed
// array and marks the process non-dumpable. Failure is not fatal; Locked
// reports whether the mlock succeeded.
func (s *Seed) lockMemory() {
	if s == nil {
		return
	}
	if err := syscall.Mlock(s.b); err == nil {
		s.locked = true
	}
	// Best effort: the result of prctl is ignored.
	_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, uintptr(prSetDumpable), 0, 0)
}
