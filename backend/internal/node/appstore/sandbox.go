package appstore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// appIDPattern is the only shape an app id may have: a lower-case start, then
// lower-case letters, digits, dots and dashes, at most 64 characters in total.
var appIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)

const (
	dirPerm  os.FileMode = 0o700
	filePerm os.FileMode = 0o600
)

var (
	// ErrBadAppID means the app id is not a plain sandbox directory name.
	ErrBadAppID = errors.New("appstore: app id is not allowed")
	// ErrBadQuota means the quota is not a usable byte count.
	ErrBadQuota = errors.New("appstore: quota is not a usable byte count")
	// ErrBadName means the file name is not a plain name inside the sandbox.
	ErrBadName = errors.New("appstore: file name is not allowed")
	// ErrQuota means the write would take total usage over the quota.
	ErrQuota = errors.New("appstore: write would take the app over its quota")
	// ErrSymlink means a path in the way is a symlink and was refused.
	ErrSymlink = errors.New("appstore: refusing a symlinked path")
	// ErrNotInRoot means the path resolves outside the sandbox root.
	ErrNotInRoot = errors.New("appstore: path resolves outside the sandbox root")
	// ErrNotDir means a path that must be a directory is not one.
	ErrNotDir = errors.New("appstore: sandbox path is not a directory")
	// ErrNoKeyAccess is the only answer an app ever gets for key material.
	ErrNoKeyAccess = errors.New("appstore: apps never get key material")
)

// Sandbox is one app's private directory and its byte budget. Usage is always
// measured from the directory itself, so restarting the node cannot reset it.
type Sandbox struct {
	// Root is the app's directory, baseDir/<appID>, mode 0700.
	Root string
	// QuotaBytes is the largest total size the directory may reach.
	QuotaBytes int64
}

// NewSandbox creates and returns the sandbox for appID under baseDir. It
// refuses app ids outside appIDPattern, a negative quota, and any directory in
// the way that is a symlink or is not a directory. An existing app directory is
// reused as it is, with its current usage left in place.
func NewSandbox(baseDir, appID string, quota int64) (*Sandbox, error) {
	if !appIDPattern.MatchString(appID) {
		return nil, ErrBadAppID
	}
	if quota < 0 {
		return nil, ErrBadQuota
	}
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, err
	}
	if err := checkPlainDir(base); err != nil {
		return nil, err
	}
	root := filepath.Join(base, appID)
	if err := checkPlainDir(root); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, dirPerm); err != nil {
		return nil, err
	}
	// MkdirAll and Mkdir are masked by the process umask, so set it outright.
	if err := os.Chmod(root, dirPerm); err != nil {
		return nil, err
	}
	return &Sandbox{Root: root, QuotaBytes: quota}, nil
}

// Write stores data under name, refusing names that are not plain, and refusing
// any write that would take total usage in the sandbox over QuotaBytes. Files
// are created and kept at mode 0600.
func (s *Sandbox) Write(name string, data []byte) error {
	path, err := s.resolve(name)
	if err != nil {
		return err
	}
	used, err := s.usage()
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().IsRegular() {
			used -= fi.Size()
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if used+int64(len(data)) > s.QuotaBytes {
		return ErrQuota
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return err
	}
	if err := f.Chmod(filePerm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

// Read returns the contents of a file in the sandbox.
func (s *Sandbox) Read(name string) ([]byte, error) {
	path, err := s.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// Delete removes a file from the sandbox, freeing its bytes against the quota.
// Deleting a name that is not there is not an error.
func (s *Sandbox) Delete(name string) error {
	path, err := s.resolve(name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return os.Remove(path)
}

// Open opens a file in the sandbox for reading and writing, creating it at mode
// 0600 if it is not there. Any name that is not a plain name inside Root is
// refused, so the sandbox has no path to the node's key store or anywhere else.
func (s *Sandbox) Open(name string) (*os.File, error) {
	path, err := s.resolve(name)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, filePerm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(filePerm); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// KeyAccess always refuses: an app never receives key material, and the sandbox
// never hands out a path to it.
func (s *Sandbox) KeyAccess() error { return ErrNoKeyAccess }

// Usage is the total size of the regular files in the sandbox right now.
func (s *Sandbox) Usage() (int64, error) { return s.usage() }

func (s *Sandbox) usage() (int64, error) {
	var total int64
	err := filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		total += fi.Size()
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// resolve turns a name into a path inside Root, refusing separators, "..",
// leading dots, absolute paths, symlinks and anything that lands outside Root.
func (s *Sandbox) resolve(name string) (string, error) {
	if name == "" {
		return "", ErrBadName
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') {
		return "", ErrBadName
	}
	if strings.Contains(name, "..") {
		return "", ErrBadName
	}
	if strings.HasPrefix(name, ".") {
		return "", ErrBadName
	}
	if strings.ContainsRune(name, 0) {
		return "", ErrBadName
	}
	if filepath.IsAbs(name) {
		return "", ErrBadName
	}
	root := filepath.Clean(s.Root)
	path := filepath.Join(root, name)
	if path != root && !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return "", ErrNotInRoot
	}
	fi, err := os.Lstat(path)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", ErrSymlink
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	return path, nil
}

func checkPlainDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !fi.IsDir() {
		return ErrNotDir
	}
	return nil
}
