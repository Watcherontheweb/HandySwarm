//go:build windows

package main

import (
	"fmt"
	"os"
)

func iePidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// No signal-0 equivalent on Windows; existence via FindProcess
	// is best-effort. Callers also check ProcessState == nil.
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	_ = p.Release()
	return true
}

func ieFindEnginePids(st *ieLaunchState) []int { return nil }

// startImageEngineLinux is only called when runtime.GOOS == "linux";
// this stub exists solely so Windows builds compile. It must never
// be invoked on Windows.
func startImageEngineLinux(path, exe string, args []string, endpoint, dir string) (string, error) {
	return "", fmt.Errorf("Linux image engine launch is not available on Windows: %s", path)
}

// ieStopLinux is only called when runtime.GOOS == "linux";
// this stub exists solely so Windows builds compile. It must never
// be invoked on Windows. The Linux implementation (including its
// SIGTERM/SIGKILL process-group and /proc cleanup) is unchanged.
func ieStopLinux(path string, st *ieLaunchState) error {
	return fmt.Errorf("Linux image engine stop is not available on Windows: %s", path)
}
