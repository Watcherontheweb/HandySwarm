//go:build !darwin

package main

import "context"

// watchDesktopParent does nothing here: Linux uses the parent-death signal and
// Windows uses a kill-on-close job object.
func watchDesktopParent(context.Context, context.CancelFunc) {}
