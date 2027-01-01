//go:build !windows

package fsperm

import (
	"os"
	"path/filepath"
	"testing"
)

// Regression: the platform helpers must keep the exact Unix behaviour the
// keystore, logs and projection relied on before they were introduced.
func TestUnixModeAndOwnerMatchLegacyChecks(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Lstat(f)
	if !ModeIs(f, info, 0o600) || ModeIs(f, info, 0o400) {
		t.Fatalf("ModeIs mismatch for 0600 file")
	}
	if err := os.Chmod(f, 0o644); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(f)
	if ModeIs(f, info, 0o600) {
		t.Fatalf("0644 file must not pass a 0600 check")
	}
	d := filepath.Join(dir, "d")
	if err := os.Mkdir(d, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(d)
	if !ModeIsOneOf(d, info, 0o700, 0o750) || ModeIsOneOf(d, info, 0o700) {
		t.Fatalf("ModeIsOneOf mismatch for 0750 dir")
	}
	ok, err := OwnerIsCurrentUser(f)
	if err != nil || !ok {
		t.Fatalf("own file: %v %v", ok, err)
	}
	if uid, err := OwnerUID(f); err != nil || int(uid) != os.Getuid() {
		t.Fatalf("OwnerUID: %d %v", uid, err)
	}
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
}
