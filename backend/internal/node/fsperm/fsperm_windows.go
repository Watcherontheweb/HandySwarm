//go:build windows

// Package fsperm holds the platform-specific halves of the node's private-file
// checks: ownership by the current user, the expected permission bits, and
// flushing a directory after a rename.
//
// Windows has no Unix mode bits: Go reports 0777 for a writable directory and
// 0666 (0444 when read-only) for a file. Privacy there comes from the NTFS
// access-control list instead, so on Windows ModeIs checks that the ACL grants
// access only to the current user, SYSTEM, Administrators and Creator Owner.
package fsperm

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid, nil
}

func securityInfo(path string) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

// OwnerIsCurrentUser reports whether path is owned by the current user.
func OwnerIsCurrentUser(path string) (bool, error) {
	sd, err := securityInfo(path)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, errors.New("fsperm: owner unknown")
	}
	me, err := currentUserSID()
	if err != nil {
		return false, err
	}
	return owner.Equals(me), nil
}

// OwnerUID has no numeric meaning on Windows; callers compare owners with
// OwnerIsCurrentUser instead.
func OwnerUID(path string) (uint32, error) {
	ok, err := OwnerIsCurrentUser(path)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 1, nil
	}
	return 0, nil
}

func trustedSID(sid, me *windows.SID) bool {
	if sid.Equals(me) {
		return true
	}
	for _, wk := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid,
		windows.WinBuiltinAdministratorsSid,
		windows.WinCreatorOwnerSid,
	} {
		if sid.IsWellKnown(wk) {
			return true
		}
	}
	return false
}

// privateACL reports whether every access-allowed entry in path's DACL names a
// trusted principal. A missing (NULL) DACL grants everyone access.
func privateACL(path string) bool {
	sd, err := securityInfo(path)
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	me, err := currentUserSID()
	if err != nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !trustedSID(sid, me) {
				return false
			}
		case windows.ACCESS_DENIED_ACE_TYPE:
			// Deny entries only restrict access.
		default:
			// Unknown entry kinds (object/callback ACEs) are refused.
			return false
		}
	}
	return true
}

// ModeIs reports whether path is private to the current user. want is the
// Unix mode the caller expects and is not meaningful on Windows.
func ModeIs(path string, info os.FileInfo, want os.FileMode) bool {
	return privateACL(path)
}

// ModeIsOneOf is ModeIs on Windows.
func ModeIsOneOf(path string, info os.FileInfo, wants ...os.FileMode) bool {
	return privateACL(path)
}

// SyncDir is a no-op on Windows: directory handles cannot be flushed there,
// and NTFS journals the metadata change made by the rename itself.
func SyncDir(dir string) error { return nil }

// CurrentSocketUID returns the local peer UID (0) that peercred_windows.go
// assigns to local Unix-socket callers on Windows.
func CurrentSocketUID() uint32 { return 0 }
