package botgit

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func bot(t *testing.T, dir string, env map[string]string, args ...string) (string, int) {
	t.Helper()
	var o, e bytes.Buffer
	code := Main(args, dir, dir, &o, &e, func(k string) string { return env[k] })
	return o.String() + e.String(), code
}

func TestIdentityDefaults(t *testing.T) {
	dir := t.TempDir()
	bot(t, dir, nil, "init", "-b", "main")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a\n"), 0o644)
	bot(t, dir, nil, "add", ".")
	env := map[string]string{"HS_BOTGIT_NAME": "Helper Bot", "HS_BOTGIT_EMAIL": "bot@bots.invalid"}
	if out, code := bot(t, dir, env, "commit", "-m", "one"); code != 0 {
		t.Fatalf("commit: %d %s", code, out)
	}
	got := gitRun(t, dir, "log", "-1", "--format=%an <%ae>|%cn <%ce>")
	if strings.TrimSpace(got) != "Helper Bot <bot@bots.invalid>|Helper Bot <bot@bots.invalid>" {
		t.Errorf("default identity: %q", got)
	}
	// explicit -c wins
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("b\n"), 0o644)
	bot(t, dir, env, "-c", "user.name=Chosen", "-c", "user.email=chosen@example.com", "commit", "-am", "two")
	got = gitRun(t, dir, "log", "-1", "--format=%an <%ae>")
	if strings.TrimSpace(got) != "Chosen <chosen@example.com>" {
		t.Errorf("-c identity: %q", got)
	}
	// repository setting wins over the app default
	gitRun(t, dir, "config", "user.name", "Repo Name")
	gitRun(t, dir, "config", "user.email", "repo@example.com")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("c\n"), 0o644)
	bot(t, dir, env, "commit", "-am", "three")
	got = gitRun(t, dir, "log", "-1", "--format=%an <%ae>")
	if strings.TrimSpace(got) != "Repo Name <repo@example.com>" {
		t.Errorf("repo identity: %q", got)
	}
	if out := gitRun(t, dir, "fsck", "--strict"); strings.Contains(out, "error") {
		t.Errorf("fsck: %s", out)
	}
}

func TestHostileContents(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside-secret\n"), 0o644)

	// .git is a file pointing elsewhere
	repo := filepath.Join(base, "gitfile")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, ".git"), []byte("gitdir: "+outside+"\n"), 0o644)
	if out, code := bot(t, repo, nil, "status"); code == 0 || !strings.Contains(out, "not a folder") {
		t.Errorf(".git file: code=%d out=%q", code, out)
	}

	// symlink leaving the repository
	repo2 := filepath.Join(base, "links")
	os.MkdirAll(repo2, 0o755)
	bot(t, repo2, nil, "init", "-b", "main")
	if err := os.Symlink(outside, filepath.Join(repo2, "linkdir")); err != nil {
		t.Skip("symlinks unavailable")
	}
	os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(repo2, "link.txt"))
	if out, code := bot(t, repo2, nil, "add", "linkdir/secret.txt"); code == 0 {
		t.Errorf("add through linked folder succeeded: %q", out)
	}
	bot(t, repo2, nil, "add", ".")
	if b, _ := os.ReadFile(filepath.Join(outside, "secret.txt")); string(b) != "outside-secret\n" {
		t.Errorf("outside file changed")
	}
	if out, code := bot(t, repo2, nil, "add", "../outside/secret.txt"); code == 0 {
		t.Errorf("add outside path succeeded: %q", out)
	}

	// odd ref names
	for _, n := range []string{"../escape", "a/../../b", "-d", "x.lock", "a b", "con", "NUL"} {
		if out, code := bot(t, repo2, nil, "branch", n); code == 0 && strings.Contains(n, "..") {
			t.Errorf("branch %q accepted: %s", n, out)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "escape")); err == nil {
		t.Errorf("ref name escaped .git")
	}
}
