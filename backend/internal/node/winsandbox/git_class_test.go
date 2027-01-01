package winsandbox

import "testing"

func TestGitCommandReadOnlyStrict(t *testing.T) {
	reads := [][]string{
		{"git", "status"},
		{"git", "status", "--short"},
		{"git.exe", "log", "--oneline", "-5"},
		{"git", "diff"},
		{"git", "diff", "--cached"},
		{"git", "show", "HEAD"},
		{"git", "rev-parse", "HEAD"},
		{"git", "branch"},
		{"git", "branch", "-a"},
		{"git", "--no-pager", "log"},
	}
	writes := [][]string{
		{"git"},
		{"git", "status", "--unknown"},
		{"git", "log", "--output=out.txt"},
		{"git", "diff", "--output", "x"},
		{"git", "show", "--output=x"},
		{"git", "branch", "new"},
		{"git", "branch", "-d", "x"},
		{"git", "branch", "-D", "x"},
		{"git", "-c", "user.name=x", "status"},
		{"git", "-c", "core.pager=calc", "log"},
		{"git", "commit", "-m", "x"},
		{"git", "add", "."},
		{"git", "switch", "main"},
		{"git", "merge", "x"},
		{"git", "restore", "f"},
		{"git", "init"},
		{"git", "log", "--ext-diff"},
		{"cmd.exe", "/c", "git", "status"},
		{"git", "status", "--porcelain=v2"},
	}
	for _, c := range reads {
		if !GitCommandReadOnly(c) {
			t.Errorf("%q should be a read", c)
		}
	}
	for _, c := range writes {
		if GitCommandReadOnly(c) {
			t.Errorf("%q must not be treated as a read", c)
		}
	}
}

func TestDefaultGitName(t *testing.T) {
	if got := defaultGitName(""); got != "Bot" {
		t.Errorf("empty display name: %q", got)
	}
	if got := defaultGitName("Helper <x>\n"); got != "Helper x" {
		t.Errorf("cleaned display name: %q", got)
	}
	env := withGitIdentity([]string{"A=b", "HS_BOTGIT_NAME=evil", "hs_botgit_email=e"}, "My Bot")
	want := map[string]bool{"A=b": true, "HS_BOTGIT_NAME=My Bot": true, "HS_BOTGIT_EMAIL=" + DefaultGitEmail: true}
	if len(env) != 3 {
		t.Fatalf("env %q", env)
	}
	for _, kv := range env {
		if !want[kv] {
			t.Errorf("unexpected env %q", kv)
		}
	}
}
