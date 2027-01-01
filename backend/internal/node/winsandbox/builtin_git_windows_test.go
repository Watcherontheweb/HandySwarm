//go:build windows

package winsandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWindowsBuiltinGit runs everyday git commands through the normal sandbox
// Run path, which sends direct git commands to the built-in git.
func TestWindowsBuiltinGit(t *testing.T) {
	ctx := context.Background()
	sb, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runDir := qaBaseDir(t)
	ws := filepath.Join(runDir, "bot-git")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	auth := Authorization{BotID: "qa-bot-git", WorkspaceDir: ws, DecisionID: "qa-decision-git", Approved: true}
	id := []string{"git", "-c", "user.name=Bot", "-c", "user.email=bot@example.com"}
	run := func(label string, argv ...string) Result {
		res, err := sb.Run(ctx, Request{Auth: auth, Argv: argv, Limits: Limits{Timeout: 30 * time.Second}})
		out := strings.TrimSpace(string(res.Stdout) + string(res.Stderr))
		out = strings.ReplaceAll(strings.ReplaceAll(out, "\r", ""), "\n", " | ")
		if len(out) > 500 {
			out = out[:500]
		}
		status := "ok"
		if err != nil || res.ExitCode != 0 {
			status = "CHECK"
		}
		t.Logf("%s [%s] err=%v exit=%d :: %s", status, label, err, res.ExitCode, out)
		return res
	}
	w := func(name, content string) {
		os.WriteFile(filepath.Join(ws, name), []byte(content), 0o644)
	}
	steps := []struct {
		label string
		argv  []string
	}{
		{"init", []string{"git", "init", "-b", "main"}},
	}
	for _, s := range steps {
		run(s.label, s.argv...)
	}
	w("f.txt", "one\ntwo\nthree\n")
	run("status untracked", "git", "status", "--short")
	run("add", "git", "add", ".")
	run("commit", append(id, "commit", "-m", "first")...)
	run("log", "git", "log", "--oneline")
	w("f.txt", "one\nTWO\nthree\n")
	run("diff", "git", "diff")
	run("commit -am", append(id, "commit", "-am", "second")...)
	run("branch feature", "git", "branch", "feature")
	run("switch feature", "git", "switch", "feature")
	w("f.txt", "one\nTWO\nFEAT\n")
	run("commit feature", append(id, "commit", "-am", "feature")...)
	run("switch main", "git", "switch", "main")
	w("h.txt", "main only\n")
	run("add h", "git", "add", "h.txt")
	run("commit main", append(id, "commit", "-m", "main side")...)
	run("merge feature", append(id, "merge", "feature")...)
	run("log after merge", "git", "log", "--oneline")
	run("branch list", "git", "branch")
	w("f.txt", "junk\n")
	run("restore", "git", "restore", "f.txt")
	run("status final", "git", "status", "--short")
	run("outside path refused", "git", "add", "..\\x.txt")
	run("git via cmd still refused", "cmd.exe", "/c", "git", "status")
	t.Logf("built-in git sha256 %s", BuiltinGitSHA256())
	t.Logf("workspace %s", ws)
	for _, c := range [][]string{{"git", "status"}, {"git", "log"}, {"git", "diff"}, {"git", "branch"}, {"git", "commit", "-m", "x"}, {"git", "add", "."}, {"git", "switch", "main"}, {"git", "merge", "x"}, {"git", "restore", "f"}, {"git", "init"}} {
		t.Logf("read-only %-22q = %v", strings.Join(c, " "), GitCommandReadOnly(c))
	}
}
