//go:build windows

package winsandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsBuiltinGitIdentityAndFileSafety(t *testing.T) {
	ctx := context.Background()
	sb, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runDir := qaBaseDir(t)
	mk := func(name string) (string, Authorization) {
		ws := filepath.Join(runDir, name)
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatal(err)
		}
		return ws, Authorization{BotID: "qa-" + name, BotDisplayName: "Helper Bot", WorkspaceDir: ws, DecisionID: "qa", Approved: true}
	}
	run := func(auth Authorization, argv ...string) (Result, error) {
		return sb.Run(ctx, Request{Auth: auth, Argv: argv, Limits: Limits{Timeout: 30 * time.Second}})
	}
	show := func(label string, res Result, err error) string {
		out := strings.TrimSpace(string(res.Stdout) + string(res.Stderr))
		t.Logf("[%s] err=%v exit=%d reason=%q :: %s", label, err, res.ExitCode, RefusalReason(err), strings.ReplaceAll(out, "\n", " | "))
		return out
	}

	// identity default
	ws, auth := mk("ident")
	func() { r_, e_ := run(auth, "git", "init", "-b", "main"); show("init", r_, e_) }()
	os.WriteFile(filepath.Join(ws, "a.txt"), []byte("a\n"), 0o644)
	func() { r_, e_ := run(auth, "git", "add", "."); show("add", r_, e_) }()
	func() { r_, e_ := run(auth, "git", "commit", "-m", "one"); show("commit", r_, e_) }()
	if b, err := os.ReadFile(filepath.Join(ws, ".git", "logs", "HEAD")); err == nil {
		t.Logf("reflog: %s", strings.TrimSpace(string(b)))
		if !strings.Contains(string(b), "Helper Bot <bot@bots.invalid>") {
			t.Errorf("default identity not used")
		}
	} else {
		t.Errorf("no reflog: %v", err)
	}

	// shell forms
	for _, argv := range [][]string{
		{"cmd.exe", "/c", "git add . && git commit -m x"},
		{"powershell.exe", "-NoProfile", "-Command", "git add . ; git commit -m x"},
	} {
		_, err := run(auth, argv...)
		if RefusalReason(err) != GitShellReason {
			t.Errorf("%q: %v", argv, err)
		}
		t.Logf("shell %q -> %s", argv, RefusalReason(err))
	}

	// pre-existing different file with same size: must be replaced, not run
	ws2, auth2 := mk("same-size")
	fake := make([]byte, len(builtinGitExe))
	copy(fake, builtinGitExe)
	fake[len(fake)-1] ^= 0xff
	os.WriteFile(filepath.Join(ws2, BuiltInGitFile), fake, 0o700)
	res, err := run(auth2, "git", "init", "-b", "main")
	out := show("same-size replacement", res, err)
	if err != nil || !strings.Contains(out, "Initialized") {
		t.Errorf("same-size replacement was not replaced by the built-in git")
	}
	if b, _ := os.ReadFile(filepath.Join(ws2, BuiltInGitFile)); sha256Equal(b, builtinGitExe) {
		t.Log("file now matches built-in git")
	} else {
		t.Errorf("file does not match built-in git after run")
	}

	// read-only different file
	ws3, auth3 := mk("readonly")
	p3 := filepath.Join(ws3, BuiltInGitFile)
	os.WriteFile(p3, []byte("not git"), 0o444)
	os.Chmod(p3, 0o444)
	res, err = run(auth3, "git", "status")
	show("read-only different file", res, err)
	if RefusalReason(err) != BuiltInGitProblemReason {
		t.Errorf("read-only different file: expected clear error, got %v", err)
	}

	// folder with that name
	ws4, auth4 := mk("folder")
	os.MkdirAll(filepath.Join(ws4, BuiltInGitFile), 0o700)
	res, err = run(auth4, "git", "status")
	show("folder with that name", res, err)
	if RefusalReason(err) != BuiltInGitProblemReason {
		t.Errorf("folder: expected clear error, got %v", err)
	}

	// locked by another handle opened for writing
	ws5, auth5 := mk("locked")
	func() { r_, e_ := run(auth5, "git", "init", "-b", "main"); show("init5", r_, e_) }()
	p5, _ := windows.UTF16PtrFromString(filepath.Join(ws5, BuiltInGitFile))
	h, herr := windows.CreateFile(p5, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if herr != nil {
		t.Logf("could not open lock handle: %v", herr)
	} else {
		res, err = run(auth5, "git", "status")
		show("locked file", res, err)
		if err == nil && res.ExitCode != 0 {
			t.Log("locked file: command did not succeed")
		}
		windows.CloseHandle(h)
	}

	// hostile repository contents
	ws6, auth6 := mk("hostile")
	outside := filepath.Join(runDir, "outside")
	os.MkdirAll(outside, 0o700)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside-secret\n"), 0o600)
	os.WriteFile(filepath.Join(ws6, ".git"), []byte("gitdir: "+outside+"\n"), 0o644)
	res, err = run(auth6, "git", "status")
	out = show(".git is a file", res, err)
	_ = out
	if res.ExitCode == 0 {
		t.Errorf(".git file accepted")
	}

	ws7, auth7 := mk("links")
	func() { r_, e_ := run(auth7, "git", "init", "-b", "main"); show("init7", r_, e_) }()
	link := filepath.Join(ws7, "outlink")
	mc := exec.Command("cmd.exe", "/c", "mklink", "/J", link, outside)
	mc.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if out, err := mc.CombinedOutput(); err != nil {
		t.Logf("junction not created: %v %s", err, out)
	} else {
		res, err = run(auth7, "git", "add", "outlink/secret.txt")
		show("add through junction", res, err)
		res, err = run(auth7, "git", "add", ".")
		show("add all with junction", res, err)
		res, err = run(auth7, "git", "status", "--short")
		show("status with junction", res, err)
	}
	for _, n := range []string{"../escape", "-d", "x.lock", "a b"} {
		res, err = run(auth7, "git", "branch", n)
		show("branch "+n, res, err)
	}
	for _, n := range []string{"CON", "NUL", "a:stream"} {
		res, err = run(auth7, "git", "add", n)
		show("add "+n, res, err)
	}
	res, err = run(auth7, "git", "add", "..\\outside\\secret.txt")
	show("add outside", res, err)
	if b, _ := os.ReadFile(filepath.Join(outside, "secret.txt")); string(b) != "outside-secret\n" {
		t.Errorf("outside file changed")
	}
	if _, err := os.Stat(filepath.Join(runDir, "escape")); err == nil {
		t.Errorf("branch name escaped")
	}
}

func sha256Equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
