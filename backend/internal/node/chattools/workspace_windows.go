//go:build windows

package chattools

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

func ensurePrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return refuse(CodeSymlinkForbidden, "workspace path cannot be a symlink")
		}
		if !info.IsDir() {
			return refuse(CodeWorkspaceError, "workspace path is not a directory")
		}
		if err := setOwnerOnlyDACL(dir); err != nil {
			return refuse(CodeWorkspaceError, "cannot enforce owner-only workspace ACL")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return refuse(CodeWorkspaceError, "cannot inspect workspace directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		if os.IsExist(err) {
			return ensurePrivateDir(dir)
		}
		if isDiskFullErr(err) {
			return refuse(CodeDiskFull, "insufficient disk space for workspace")
		}
		return refuse(CodeWorkspaceError, "cannot create workspace directory")
	}
	if err := setOwnerOnlyDACL(dir); err != nil {
		return refuse(CodeWorkspaceError, "cannot set owner-only workspace ACL")
	}
	return nil
}

// setOwnerOnlyDACL applies a protected (non-inheriting) DACL granting full
// access exclusively to the current process user SID — the Windows equivalent
// of Unix 0700.
func setOwnerOnlyDACL(dir string) error {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tu.User.Sid),
			},
		},
	}
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
}

func openRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	if err := ensureNoSymlinkParents(root, rel); err != nil {
		return nil, nil, err
	}
	linfo, err := root.Lstat(rel)
	if err != nil {
		return nil, nil, mapOpenErr(err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
	}
	if linfo.IsDir() {
		return nil, nil, refuse(CodeIsDirectory, "path refers to a directory")
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, refuse(CodeSpecialFile, "special files are forbidden")
	}

	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, mapOpenErr(err)
	}
	h := windows.Handle(f.Fd())
	ft, err := windows.GetFileType(h)
	if err != nil || ft != windows.FILE_TYPE_DISK {
		_ = f.Close()
		return nil, nil, refuse(CodeSpecialFile, "special files are forbidden")
	}
	var bh windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bh); err != nil {
		_ = f.Close()
		return nil, nil, refuse(CodeWorkspaceError, "cannot inspect open file")
	}
	if bh.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = f.Close()
		return nil, nil, refuse(CodeSymlinkForbidden, "symbolic links and reparse points are forbidden")
	}
	if bh.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = f.Close()
		return nil, nil, refuse(CodeIsDirectory, "path refers to a directory")
	}
	if bh.NumberOfLinks > 1 {
		_ = f.Close()
		return nil, nil, refuse(CodeHardlinkForbidden, "hard-linked files are forbidden")
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, refuse(CodeWorkspaceError, "cannot stat open file")
	}
	return f, info, nil
}

func openDirNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	if rel != "." {
		if err := ensureNoSymlinkParents(root, rel); err != nil {
			return nil, nil, err
		}
		linfo, err := root.Lstat(rel)
		if err != nil {
			return nil, nil, mapOpenErr(err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, nil, refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
		}
		if !linfo.IsDir() {
			return nil, nil, refuse(CodeNotDirectory, "path is not a directory")
		}
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, mapOpenErr(err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, refuse(CodeWorkspaceError, "cannot inspect directory")
	}
	if !info.IsDir() {
		_ = f.Close()
		return nil, nil, refuse(CodeNotDirectory, "path is not a directory")
	}
	return f, info, nil
}

func openTempForWrite(root *os.Root, rel string) (*os.File, error) {
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, mapOpenErr(err)
	}
	return f, nil
}

func checkExistingTargetBeforeWrite(root *os.Root, rel string) error {
	linfo, err := root.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return mapPathErr(err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
	}
	if linfo.IsDir() {
		return refuse(CodeIsDirectory, "cannot overwrite a directory")
	}
	if !linfo.Mode().IsRegular() {
		return refuse(CodeSpecialFile, "cannot write to a special file")
	}
	f, _, err := openRegularNoFollow(root, rel)
	if err != nil {
		return err
	}
	_ = f.Close()
	return nil
}

func isDiskFullErr(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}

func mapOpenErr(err error) error {
	if err == nil {
		return nil
	}
	if os.IsNotExist(err) {
		return refuse(CodeNotFound, "file or directory not found")
	}
	if isDiskFullErr(err) {
		return refuse(CodeDiskFull, "insufficient disk space")
	}
	return refuse(CodePathEscape, "path access refused")
}

func mapPathErr(err error) error {
	return mapOpenErr(err)
}
