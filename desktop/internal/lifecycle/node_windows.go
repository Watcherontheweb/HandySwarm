//go:build windows

package lifecycle

import (
	"os/exec"
	"strconv"
	"syscall"
)

func setChildAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP, HideWindow: true}
}

// afterStart puts the child in a kill-on-close job object so Windows ends
// skein-node if the desktop shell dies unexpectedly.
func afterStart(cmd *exec.Cmd) { assignKillOnCloseJob(cmd) }

// terminateChild ends the child. Windows cannot deliver SIGTERM to a
// console-less child, so this is a hard stop; skein-node's state is crash-safe.
func terminateChild(cmd *exec.Cmd) { killChild(cmd) }

func killChild(cmd *exec.Cmd) {
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	_ = cmd.Process.Kill()
}
