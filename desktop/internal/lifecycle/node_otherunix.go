//go:build !linux && !windows

package lifecycle

import "syscall"

func setParentDeathSignal(a *syscall.SysProcAttr) {}
