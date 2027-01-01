//go:build darwin

package main

import (
	"context"
	"os"
	"strconv"
	"syscall"
	"time"
)

// desktopParentEnv names the desktop app process that started this node.
const desktopParentEnv = "HANDYSWARM_DESKTOP_PID"

// watchDesktopParent stops the node when the desktop app that started it is
// gone. macOS has no parent-death signal, so a crashed desktop app would
// otherwise leave skein-node running. The desktop app sets
// HANDYSWARM_DESKTOP_PID; without it nothing is watched.
func watchDesktopParent(ctx context.Context, stop context.CancelFunc) {
	pid, err := strconv.Atoi(os.Getenv(desktopParentEnv))
	if err != nil || pid <= 1 {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				if os.Getppid() != pid || syscall.Kill(pid, 0) == syscall.ESRCH {
					stop()
					return
				}
			}
		}
	}()
}
