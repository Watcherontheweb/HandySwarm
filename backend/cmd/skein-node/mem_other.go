//go:build !darwin && !windows

package main

// systemMemGB returns installed memory in GiB from /proc/meminfo.
func systemMemGB() int { return readLinuxMemGB() }
