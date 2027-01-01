package exittest6

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestG7Privacy_AuditClean runs tools/privacy-audit.py from the repository
// root and fails with the audit output unless it exits 0. A missing python3
// or a missing audit script is a failure, never a skip.
func TestG7Privacy_AuditClean(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := ""
	for {
		if st, err := os.Stat(filepath.Join(dir, "tools", "privacy-audit.py")); err == nil && !st.IsDir() {
			root = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("tools/privacy-audit.py not found above the test directory")
		}
		dir = parent
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 is not installed; the privacy audit cannot run")
	}
	cmd := exec.Command(python, filepath.Join(root, "tools", "privacy-audit.py"), "--root", root)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("privacy audit not clean: %v\n%s", err, out)
	}
}
