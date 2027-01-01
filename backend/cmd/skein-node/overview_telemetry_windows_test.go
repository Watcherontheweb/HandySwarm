//go:build windows

package main

import (
	"runtime"
	"testing"
)

func TestWindowsHardwareReadingsLive(t *testing.T) {
	total, avail, _, ok := readWindowsMemoryStatus()
	if !ok || total == 0 {
		t.Fatalf("GlobalMemoryStatusEx failed: total=%d avail=%d ok=%v", total, avail, ok)
	}
	if avail > total {
		t.Fatalf("avail (%d) > total (%d)", avail, total)
	}
	gb := systemMemGB()
	if gb <= 0 {
		t.Fatalf("systemMemGB() = %d, want > 0", gb)
	}
	ramPct, ok := readWindowsRAMUsedPct()
	if !ok || ramPct < 0 || ramPct > 100 {
		t.Fatalf("readWindowsRAMUsedPct() = (%v, %v), want 0..100", ramPct, ok)
	}
	loadPct, ok := readWindowsLoadPct()
	if !ok || loadPct < 0 || loadPct > 100 {
		t.Fatalf("readWindowsLoadPct() = (%v, %v), want 0..100", loadPct, ok)
	}
	if runtimeNumCPU() != runtime.NumCPU() || runtimeNumCPU() < 1 {
		t.Fatalf("runtimeNumCPU() = %d, want %d", runtimeNumCPU(), runtime.NumCPU())
	}
	if model := localCPUModelWindows(); model == "" {
		t.Log("localCPUModelWindows returned empty string")
	}
}
