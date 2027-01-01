//go:build !windows

package imagegen

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
