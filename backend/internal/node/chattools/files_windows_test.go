//go:build windows

package chattools

import (
	"testing"

	"golang.org/x/sys/windows"
)

func simulatedDiskFullErr() error {
	return windows.ERROR_DISK_FULL
}

func TestS2_WindowsWorkspaceOwnerOnlyDACL(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-winacl")

	sd, err := windows.GetNamedSecurityInfo(
		ws.Dir(),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected (non-inheriting) DACL on workspace dir")
	}
}
