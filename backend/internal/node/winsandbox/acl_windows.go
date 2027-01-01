//go:build windows

package winsandbox

import (
	"runtime"

	"golang.org/x/sys/windows"
)

// verifyRealDirectory verifies that path exists, is a directory, and is NOT a
// reparse point (symlink or NTFS directory junction).
func verifyRealDirectory(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "utf16_error")
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "missing_directory")
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "not_a_directory")
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return refuse(ReasonPathEscape, ErrPathEscape, "reparse_point")
	}
	return nil
}

// ensureWorkspaceACL grants appContainerSid full access ONLY on workspaceDir
// (and files/subdirs inherited inside it). It never modifies permissions on
// any parent, user-root, or system folder.
func ensureWorkspaceACL(workspaceDir string, appContainerSid *windows.SID) error {
	if err := ValidateWorkspacePath(workspaceDir); err != nil {
		return err
	}
	if err := verifyRealDirectory(workspaceDir); err != nil {
		return err
	}

	sd, err := windows.GetNamedSecurityInfo(
		workspaceDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerACLFailed))
	}
	existingDACL, _, err := sd.DACL()
	if err != nil {
		return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerACLFailed))
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(appContainerSid),
			},
		},
	}

	newDACL, err := windows.ACLFromEntries(ea, existingDACL)
	if err != nil {
		return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerACLFailed))
	}
	if err := windows.SetNamedSecurityInfo(
		workspaceDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
		nil,
		nil,
		newDACL,
		nil,
	); err != nil {
		return refuse(ReasonSandboxUnavailable, ErrSandboxUnavailable, string(BlockerACLFailed))
	}
	return nil
}
