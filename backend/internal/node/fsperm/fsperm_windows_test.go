//go:build windows

package fsperm

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Regression for the Windows startup failure "projection.db is mode 0666":
// Windows reports synthetic mode bits, so privacy is decided by the ACL.
func TestWindowsPrivateACLAcceptedAndBroadACLRefused(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "projection.db")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Lstat(f)
	if !ModeIs(f, info, 0o600) {
		t.Fatalf("file created in the user temp dir should be private; perm=%04o", info.Mode().Perm())
	}
	ok, err := OwnerIsCurrentUser(f)
	if err != nil || !ok {
		t.Fatalf("own file: %v %v", ok, err)
	}
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir on Windows must succeed: %v", err)
	}

	// Grant Everyone read access and expect refusal.
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := securityInfo(f)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, dacl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, merged, nil); err != nil {
		t.Skipf("cannot change DACL here: %v", err)
	}
	info, _ = os.Lstat(f)
	if ModeIs(f, info, 0o600) {
		t.Fatalf("file readable by Everyone must be refused")
	}
}
