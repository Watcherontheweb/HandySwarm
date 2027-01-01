//go:build !darwin

package lifecycle

import "os/exec"

// setDesktopParentEnv does nothing here: other systems clean up the node
// through a parent-death signal or a job object.
func setDesktopParentEnv(*exec.Cmd) {}
