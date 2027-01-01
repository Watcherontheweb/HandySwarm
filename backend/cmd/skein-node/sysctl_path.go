package main

import (
	"os"
	"os/exec"
)

// sysctlPath finds sysctl on PATH, then falls back to /usr/sbin/sysctl on macOS
// when a minimal PATH does not include /usr/sbin.
func sysctlPath() (string, error) {
	if p, err := exec.LookPath("sysctl"); err == nil {
		return p, nil
	}
	if _, err := os.Stat("/usr/sbin/sysctl"); err == nil {
		return "/usr/sbin/sysctl", nil
	}
	return "", exec.ErrNotFound
}
