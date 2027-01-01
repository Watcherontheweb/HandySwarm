//go:build darwin

package lifecycle

import (
	"os"
	"os/exec"
	"strconv"
)

// setDesktopParentEnv tells skein-node which desktop process started it, so
// the node can stop itself if that app dies unexpectedly. macOS has no
// parent-death signal.
func setDesktopParentEnv(cmd *exec.Cmd) {
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = append(env, "HANDYSWARM_DESKTOP_PID="+strconv.Itoa(os.Getpid()))
}
