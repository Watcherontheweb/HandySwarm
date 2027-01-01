//go:build !linux && !windows

package main

func userIdleSeconds() (float64, bool) { return 0, false }
