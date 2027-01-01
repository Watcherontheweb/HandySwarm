//go:build darwin

package main

import (
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// systemMemGB returns installed memory in GiB, rounded up. macOS has no
// /proc/meminfo, so read hw.memsize instead.
func systemMemGB() int {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil || n == 0 {
		if path, lookErr := sysctlPath(); lookErr == nil {
			if out, cmdErr := exec.Command(path, "-n", "hw.memsize").Output(); cmdErr == nil {
				if v, parseErr := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); parseErr == nil && v > 0 {
					n = v
				}
			}
		}
	}
	if n == 0 {
		return readLinuxMemGB()
	}
	const gib = uint64(1) << 30
	return int((n + gib - 1) / gib)
}
