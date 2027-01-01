package main

import "testing"

func TestWinTotalMemGB(t *testing.T) {
	if got := winTotalMemGB(0); got != 0 {
		t.Fatalf("winTotalMemGB(0) = %d, want 0", got)
	}
	const gib = uint64(1) << 30
	if got := winTotalMemGB(32 * gib); got != 32 {
		t.Fatalf("winTotalMemGB(32 GiB) = %d, want 32", got)
	}
	if got := winTotalMemGB(31*gib + 700*(1<<20)); got != 32 {
		t.Fatalf("winTotalMemGB(31.7 GiB) = %d, want 32", got)
	}
}

func TestWinRAMUsedPct(t *testing.T) {
	const gib = uint64(1) << 30
	got, ok := winRAMUsedPct(32*gib, 20*gib, 37)
	if !ok {
		t.Fatal("expected ok")
	}
	if got < 37.4 || got > 37.6 {
		t.Fatalf("winRAMUsedPct = %v, want 37.5", got)
	}
	if _, ok := winRAMUsedPct(0, 0, 0); ok {
		t.Fatal("expected unavailable when all zero")
	}
	got, ok = winRAMUsedPct(0, 0, 42)
	if !ok || got != 42 {
		t.Fatalf("fallback memLoad = (%v, %v), want (42, true)", got, ok)
	}
}

func TestWinCPUBusyPct(t *testing.T) {
	got, ok := winCPUBusyPct(1000, 2000, 500, 1600, 2800, 700)
	if !ok {
		t.Fatal("expected ok")
	}
	if got < 39.9 || got > 40.1 {
		t.Fatalf("winCPUBusyPct = %v, want 40", got)
	}
	if _, ok := winCPUBusyPct(100, 100, 100, 100, 100, 100); ok {
		t.Fatal("expected false on zero delta")
	}
	if _, ok := winCPUBusyPct(200, 200, 200, 100, 200, 200); ok {
		t.Fatal("expected false on counter regression")
	}
}

func TestClassifyHardwareTierUnknown(t *testing.T) {
	if got := classifyHardwareTier(0, 0, 0); got != "unknown" {
		t.Fatalf("classifyHardwareTier(0,0,0) = %q, want unknown", got)
	}
	if got := classifyHardwareTier(0, 32, 0); got != "cpu_high_ram" {
		t.Fatalf("classifyHardwareTier(0,32,0) = %q, want cpu_high_ram", got)
	}
	if got := classifyHardwareTier(8, 0, 1); got != "entry_8gb" {
		t.Fatalf("classifyHardwareTier(8,0,1) = %q, want entry_8gb", got)
	}
}
