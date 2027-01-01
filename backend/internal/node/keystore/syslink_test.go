package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSystemSymlinkAllowanceIsDarwinOnly(t *testing.T) {
	if runtime.GOOS != "darwin" {
		for _, p := range []string{"/tmp", "/var", "/etc"} {
			if allowedSystemSymlink(p) {
				t.Fatalf("%s allowed off macOS", p)
			}
		}
	}
}

func TestUserSymlinkAncestorStillRefused(t *testing.T) {
	base := newTestDir(t, "base")
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(real, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Open(filepath.Join(link, "state")); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("user symlink ancestor: err = %v, want ErrUnsafeDir", err)
	}
}

func TestDarwinTempSymlinkAccepted(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS system symlinks only")
	}
	if !allowedSystemSymlink("/tmp") {
		t.Fatal("/tmp should be accepted on macOS")
	}
	if allowedSystemSymlink("/usr") {
		t.Fatal("only the known macOS system symlinks are allowed")
	}
	dir, err := os.MkdirTemp("/tmp", "ks-syslink-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("state under /tmp on macOS: %v", err)
	}
}
