//go:build !windows

package main

func readWindowsRAMUsedPct() (float64, bool) { return 0, false }
func readWindowsLoadPct() (float64, bool)    { return 0, false }
func readWindowsCPUTempC() (float64, bool)   { return 0, false }
func localCPUModelWindows() string           { return "" }
