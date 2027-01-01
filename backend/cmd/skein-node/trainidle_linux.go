//go:build linux

package main

import (
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// userIdleSeconds asks the login manager how long the active session has been idle.
func userIdleSeconds() (float64, bool) {
	out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		return 0, false
	}
	best := -1.0
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		info, err := exec.Command("loginctl", "show-session", f[0], "-p", "Active", "-p", "IdleHint", "-p", "IdleSinceHint").Output()
		if err != nil {
			continue
		}
		vals := map[string]string{}
		for _, l := range strings.Split(string(info), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				vals[k] = v
			}
		}
		if vals["Active"] != "yes" {
			continue
		}
		if vals["IdleHint"] != "yes" {
			return 0, true
		}
		usec, err := strconv.ParseInt(vals["IdleSinceHint"], 10, 64)
		if err != nil || usec == 0 {
			continue
		}
		sec := time.Since(time.UnixMicro(usec)).Seconds()
		if best < 0 || sec < best {
			best = sec
		}
	}
	if best < 0 {
		return 0, false
	}
	return best, true
}
