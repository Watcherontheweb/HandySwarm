//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	user32dll       = syscall.NewLazyDLL("user32.dll")
	kernel32dll     = syscall.NewLazyDLL("kernel32.dll")
	procLastInput   = user32dll.NewProc("GetLastInputInfo")
	procTickCount64 = kernel32dll.NewProc("GetTickCount64")
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// userIdleSeconds uses Windows' time since the last keyboard or mouse input.
func userIdleSeconds() (float64, bool) {
	info := lastInputInfo{}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, _ := procLastInput.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0, false
	}
	ticks, _, _ := procTickCount64.Call()
	now := uint32(ticks)
	idleMs := now - info.dwTime
	return float64(idleMs) / 1000, true
}
