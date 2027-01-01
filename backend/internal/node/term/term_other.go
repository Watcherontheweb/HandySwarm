//go:build !linux && !darwin

package term

import "os"

// isTerminal is always false here: without the Linux ioctl the check cannot be made, so the words are refused.
func isTerminal(*os.File) bool { return false }
