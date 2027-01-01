package swarmdecomp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initApplyTempGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.name", "Test")
	run("config", "user.email", "test@example.invalid")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "init")
	return dir
}

func TestApplyJob_RefusesUnapprovedAndRefusesWhenRepoChanged(t *testing.T) {
	dir := initApplyTempGitRepo(t)
	baseOut, _ := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	baseSHA := strings.TrimSpace(string(baseOut))

	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("checkout", "-b", "swarm/j1/recombine")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello world\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "job change")
	run("checkout", "main")

	jr, err := NewJobRunner(JobRunnerConfig{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	jr.jobs["j1"] = &jobEntry{
		state: JobState{
			JobID:     "j1",
			Status:    JobStatusCompleted,
			RepoDir:   dir,
			BaseRef:   baseSHA,
			Recombine: RecombineState{Status: "completed", MergedBranch: "swarm/j1/recombine"},
			Checker:   CheckerReview{Status: "incomplete"},
		},
	}

	if _, err := jr.ApplyJob(context.Background(), "j1"); err == nil {
		t.Fatalf("expected ApplyJob to refuse unapproved job")
	}

	jr.jobs["j1"].state.Checker.Status = "approved"
	diffRes, err := jr.GetJobDiff(context.Background(), "j1")
	if err != nil || !diffRes.CanApply || len(diffRes.Files) != 1 || !strings.Contains(diffRes.Diff, "+hello world") {
		t.Fatalf("unexpected diffRes: %+v err=%v", diffRes, err)
	}

	if err := os.WriteFile(filepath.Join(dir, "dirty.txt"), []byte("dirty"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := jr.ApplyJob(context.Background(), "j1"); err == nil || !strings.Contains(err.Error(), "uncommitted") {
		t.Fatalf("expected dirty-tree refusal, got %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "dirty.txt"))

	applyRes, err := jr.ApplyJob(context.Background(), "j1")
	if err != nil || !applyRes.Applied {
		t.Fatalf("expected clean apply to succeed, got %+v err=%v", applyRes, err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "a.txt"))
	if strings.TrimSpace(string(got)) != "hello world" {
		t.Fatalf("expected applied content 'hello world', got %q", string(got))
	}
}
