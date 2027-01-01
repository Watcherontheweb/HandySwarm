//go:build !windows

package server

import "os/exec"

func hideSupportCommand(cmd *exec.Cmd) {}
func supportKnownFolders() []string    { return nil }
