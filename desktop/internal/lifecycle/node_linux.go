//go:build linux

package lifecycle

import "syscall"

// setParentDeathSignal makes the kernel send SIGTERM to skein-node if the
// desktop shell dies unexpectedly, so no orphan node is left behind.
func setParentDeathSignal(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGTERM }
