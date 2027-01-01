//go:build windows

package winsandbox

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	jobObjectUILimitHandles          uint32 = 0x00000001
	jobObjectUILimitReadClipboard    uint32 = 0x00000002
	jobObjectUILimitWriteClipboard   uint32 = 0x00000004
	jobObjectUILimitSystemParameters uint32 = 0x00000008
	jobObjectUILimitDisplaySettings  uint32 = 0x00000010
	jobObjectUILimitGlobalAtoms      uint32 = 0x00000020
	jobObjectUILimitDesktop          uint32 = 0x00000040
	jobObjectUILimitExitWindows      uint32 = 0x00000080

	jobObjectUILimitAll uint32 = jobObjectUILimitHandles |
		jobObjectUILimitReadClipboard |
		jobObjectUILimitWriteClipboard |
		jobObjectUILimitSystemParameters |
		jobObjectUILimitDisplaySettings |
		jobObjectUILimitGlobalAtoms |
		jobObjectUILimitDesktop |
		jobObjectUILimitExitWindows
)

type jobObjectBasicUIRestrictions struct {
	UIRestrictionsClass uint32
}

// createSandboxJob creates a non-inheritable Job Object enforcing:
//   - KILL_ON_JOB_CLOSE (no child can outlive the command or parent)
//   - ACTIVE_PROCESS limit (stops process floods)
//   - JOB_MEMORY and PROCESS_MEMORY limits (stops memory hogs)
//   - JOB_TIME limit (caps total user-mode CPU time)
//   - DIE_ON_UNHANDLED_EXCEPTION (no WER dialogs)
//   - NO breakaway flags (CREATE_BREAKAWAY_FROM_JOB is denied)
//   - Full UI restrictions (blocks clipboard, outside window handles, desktop
//     switches, display settings, system parameters, global atoms, exit windows)
func createSandboxJob(limits Limits) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}

	var ext windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	ext.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
		windows.JOB_OBJECT_LIMIT_JOB_MEMORY |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_JOB_TIME |
		windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	ext.BasicLimitInformation.ActiveProcessLimit = limits.MaxProcesses
	ext.BasicLimitInformation.PerJobUserTimeLimit = int64(limits.MaxCPUTime / 100) // 100ns ticks
	ext.ProcessMemoryLimit = limits.MaxMemoryBytes
	ext.JobMemoryLimit = limits.MaxMemoryBytes

	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&ext)),
		uint32(unsafe.Sizeof(ext)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}

	ui := jobObjectBasicUIRestrictions{UIRestrictionsClass: jobObjectUILimitAll}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectBasicUIRestrictions,
		uintptr(unsafe.Pointer(&ui)),
		uint32(unsafe.Sizeof(ui)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}

	return job, nil
}
