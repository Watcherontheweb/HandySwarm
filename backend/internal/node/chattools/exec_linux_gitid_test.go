//go:build linux

package chattools

import (
	"strings"
	"testing"
)

// A bot's commit identity comes from the app: its display name and a reserved address, never the host account.
func TestSandboxGitIdentityIsTheBots(t *testing.T) {
	argv := augmentBwrapArgv("/usr/bin/bwrap", []string{"bwrap", "--clearenv", "--", "git", "commit"}, "/host/ws", "/work", "Maple <x>\n")
	joined := strings.Join(argv, "\x00")
	for _, want := range []string{
		"--setenv\x00GIT_AUTHOR_NAME\x00Maple x",
		"--setenv\x00GIT_COMMITTER_NAME\x00Maple x",
		"--setenv\x00GIT_AUTHOR_EMAIL\x00bot@bots.invalid",
		"--setenv\x00GIT_COMMITTER_EMAIL\x00bot@bots.invalid",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, argv)
		}
	}
	if i := indexOf(argv, "--"); i < 0 || indexOf(argv, "GIT_AUTHOR_NAME") > i {
		t.Fatalf("identity must be set before the command: %q", argv)
	}
	if sandboxGitName("  ") != "Bot" {
		t.Fatalf("empty name not defaulted")
	}
}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}
