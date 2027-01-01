package main

import "testing"

func TestParseDarwinVMStatRAMPercent(t *testing.T) {
	text := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               1000.
Pages active:                             4000.
Pages inactive:                           2000.
Pages speculative:                         500.
Pages wired down:                         1500.
Pages occupied by compressor:              800.
`
	mem := uint64(16384 * 10000)
	got, ok := parseDarwinVMStat(text, mem)
	if !ok {
		t.Fatal("expected ram percent")
	}
	// available = free 1000 + speculative 500 + inactive 2000 = 3500 of 10000 pages
	want := 65.0
	if got < want-0.01 || got > want+0.01 {
		t.Fatalf("ram used pct = %v, want %v", got, want)
	}
}

func TestParseDarwinLoadAvg(t *testing.T) {
	got, ok := parseDarwinLoadAvg("{ 2.50 1.25 1.00 }")
	if !ok || got != 2.5 {
		t.Fatalf("load = %v ok=%v, want 2.5", got, ok)
	}
}
