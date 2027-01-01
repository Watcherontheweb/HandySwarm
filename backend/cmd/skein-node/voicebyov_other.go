//go:build !windows

package main

import "os/exec"

func hideBYOVWindow(cmd *exec.Cmd) {}
