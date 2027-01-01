//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type winMemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var (
	winKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = winKernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = winKernel32.NewProc("GetSystemTimes")
)

func readWindowsMemoryStatus() (totalPhys, availPhys uint64, memLoad uint32, ok bool) {
	var st winMemoryStatusEx
	st.Length = uint32(unsafe.Sizeof(st))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		return 0, 0, 0, false
	}
	return st.TotalPhys, st.AvailPhys, st.MemoryLoad, true
}

// systemMemGB returns installed physical memory in GiB, rounded up,
// via kernel32 GlobalMemoryStatusEx. Returns 0 when unavailable.
func systemMemGB() int {
	total, _, _, ok := readWindowsMemoryStatus()
	if !ok {
		return 0
	}
	return winTotalMemGB(total)
}

func readWindowsRAMUsedPct() (float64, bool) {
	total, avail, load, ok := readWindowsMemoryStatus()
	if !ok {
		return 0, false
	}
	return winRAMUsedPct(total, avail, load)
}
