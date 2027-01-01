//go:build !unix

package swarmdecomp

import (
	"os"
	"os/exec"
)

func setProcessGroup(_ *exec.Cmd) {}

func signalProcessGroup(pid int, force bool) error {
	if pid <= 0 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return nil
	}
	if force {
		return p.Kill()
	}
	return p.Signal(os.Interrupt)
}

func isExecutableFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
