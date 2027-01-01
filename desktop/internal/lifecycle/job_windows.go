//go:build windows

package lifecycle

import (
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	childJob    windows.Handle
	jobCreated  bool
	kernel32    = windows.NewLazySystemDLL("kernel32.dll")
	procAssign  = kernel32.NewProc("AssignProcessToJobObject")
	procSetInfo = kernel32.NewProc("SetInformationJobObject")
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x2000
)

type basicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type extendedLimitInformation struct {
	BasicLimitInformation basicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func assignKillOnCloseJob(cmd *exec.Cmd) {
	if !jobCreated {
		jobCreated = true
		h, err := windows.CreateJobObject(nil, nil)
		if err == nil {
			info := extendedLimitInformation{}
			info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
			procSetInfo.Call(uintptr(h), jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
			childJob = h
		}
	}
	if childJob == 0 {
		return
	}
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(p)
	procAssign.Call(uintptr(childJob), uintptr(p))
}
