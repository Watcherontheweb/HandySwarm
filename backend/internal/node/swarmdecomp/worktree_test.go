package swarmdecomp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	run("config", "user.email", "ci@example.invalid")
	run("config", "user.name", "CI Bot")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	run("add", "main.go")
	run("commit", "-m", "initial commit")
	return dir
}

func TestWorktreeManager_RealGitRepoIsolationAndCleanup(t *testing.T) {
	repoDir := initTempGitRepo(t)
	wtRoot := filepath.Join(t.TempDir(), "worktrees")
	mgr, err := NewWorktreeManager(repoDir, wtRoot)
	if err != nil {
		t.Fatalf("NewWorktreeManager: %v", err)
	}

	ctx := context.Background()
	if err := mgr.VerifyCleanBaseline(ctx); err != nil {
		t.Fatalf("expected clean baseline, got %v", err)
	}

	spec1, err := BuildWorktreeSpec(wtRoot, "job-42", "unit-1", "HEAD")
	if err != nil {
		t.Fatalf("BuildWorktreeSpec unit-1: %v", err)
	}
	spec2, err := BuildWorktreeSpec(wtRoot, "job-42", "unit-2", "HEAD")
	if err != nil {
		t.Fatalf("BuildWorktreeSpec unit-2: %v", err)
	}

	if _, err := mgr.Create(ctx, spec1); err != nil {
		t.Fatalf("Create unit-1: %v", err)
	}
	if _, err := mgr.Create(ctx, spec2); err != nil {
		t.Fatalf("Create unit-2: %v", err)
	}

	if err := os.WriteFile(filepath.Join(spec1.WorktreePath, "main.go"), []byte("package main\n// unit-1\n"), 0o600); err != nil {
		t.Fatalf("write unit-1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(spec2.WorktreePath, "main.go"), []byte("package main\n// unit-2\n"), 0o600); err != nil {
		t.Fatalf("write unit-2: %v", err)
	}
	baseBytes, err := os.ReadFile(filepath.Join(repoDir, "main.go"))
	if err != nil || strings.Contains(string(baseBytes), "unit-1") || strings.Contains(string(baseBytes), "unit-2") {
		t.Fatalf("base repo was unexpectedly modified: %q", string(baseBytes))
	}

	entries, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 worktrees (base + 2 units), got %d: %+v", len(entries), entries)
	}

	if err := mgr.Cleanup(ctx, spec1, true); err != nil {
		t.Fatalf("Cleanup unit-1: %v", err)
	}
	if err := mgr.Cleanup(ctx, spec2, true); err != nil {
		t.Fatalf("Cleanup unit-2: %v", err)
	}
	entriesAfter, err := mgr.List(ctx)
	if err != nil || len(entriesAfter) != 1 {
		t.Fatalf("expected only base worktree after cleanup, got %d (%v)", len(entriesAfter), err)
	}

	if err := os.WriteFile(filepath.Join(repoDir, "dirty.txt"), []byte("uncommitted"), 0o600); err != nil {
		t.Fatalf("write dirty.txt: %v", err)
	}
	if err := mgr.VerifyCleanBaseline(ctx); err == nil {
		t.Fatalf("expected dirty baseline check to fail closed")
	}
}

func TestWorktreeManager_RejectsPathTraversalAndUnsafeBranchNames(t *testing.T) {
	wtRoot := filepath.Join(t.TempDir(), "wt")
	mgr, err := NewWorktreeManager(t.TempDir(), wtRoot)
	if err != nil {
		t.Fatalf("NewWorktreeManager: %v", err)
	}

	if _, err := BuildWorktreeSpec("/", "job", "unit-1", "HEAD"); err == nil {
		t.Fatalf("expected root '/' worktreeRoot to be rejected")
	}
	if _, err := BuildWorktreeSpec(wtRoot, "job", "unit-1", "--exec=bad"); err == nil {
		t.Fatalf("expected flag-like baseRef to be rejected")
	}

	escapeSpec := WorktreeSpec{
		UnitID:       "u1",
		BranchName:   "swarm/job/u1",
		WorktreePath: filepath.Join(wtRoot, "..", "escaped"),
		BaseRef:      "HEAD",
	}
	if _, err := mgr.Create(context.Background(), escapeSpec); err == nil || !strings.Contains(err.Error(), "path_traversal") {
		t.Fatalf("expected path_traversal error on Create, got %v", err)
	}
	if err := mgr.Cleanup(context.Background(), escapeSpec, false); err == nil || !strings.Contains(err.Error(), "path_traversal") {
		t.Fatalf("expected path_traversal error on Cleanup, got %v", err)
	}

	for _, bad := range []string{"", "../bad", "swarm/a..b/c", "swarm/a/b.lock", "-leading", "swarm/a@{1}/b"} {
		if err := ValidateBranchName(bad); err == nil {
			t.Fatalf("expected branch %q to be rejected", bad)
		}
	}
}
