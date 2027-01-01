//go:build windows

package winsandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWindowsPowerShellStartupAndLimits is for the next Windows test session.
func TestWindowsPowerShellStartupAndLimits(t *testing.T) {
	ctx := context.Background()
	sb, err := New(ctx)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	codes := map[string]bool{}
	for _, l := range sb.Report().Limits {
		codes[l.Code] = true
		t.Logf("limit %s: %s", l.Code, l.Reason)
	}
	for _, c := range []string{LimitGitUnavailable, LimitCmdDirUnavailable, LimitPerUserProgramsMissing, LimitPowerShellCommandOnly} {
		if !codes[c] {
			t.Errorf("capability report missing limit %s", c)
		}
	}

	runDir := qaBaseDir(t)
	ps := filepath.Join(hostSystemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	names := []string{"plain", "bot's files", "a b $cash [x] {y}", "it's [1] $env"}
	for i, n := range names {
		ws := filepath.Join(runDir, "bot-"+string(rune('a'+i)), n)
		if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(ws, "hello.txt"), []byte("hi"), 0o600)
		auth := Authorization{BotID: "qa-ps-" + string(rune('a'+i)), WorkspaceDir: ws, DecisionID: "qa-ps", Approved: true}
		res, err := sb.Run(ctx, Request{Auth: auth, Argv: []string{ps, "-NoProfile", "-NonInteractive", "-Command", "'loc=' + (Get-Location).Path; 'gci=' + ((Get-ChildItem).Name -join ','); 'content=' + (Get-Content hello.txt); Set-Location ..; 'up=' + (Get-Location).Path"}, Limits: Limits{Timeout: 40 * time.Second}})
		out := strings.TrimSpace(string(res.Stdout))
		t.Logf("[powershell %q] err=%v exit=%d startup=%v\n%s\n%s", n, err, res.ExitCode, res.StartupStepAdded, out, strings.TrimSpace(string(res.Stderr)))
		if err != nil || !res.StartupStepAdded {
			t.Errorf("powershell %q: err=%v startup=%v", n, err, res.StartupStepAdded)
		}
		if !strings.Contains(out, "loc=Bot:\\") || !strings.Contains(out, "hello.txt") || !strings.Contains(out, "content=hi") || !strings.Contains(out, "up=Bot:\\") {
			t.Errorf("powershell %q: unexpected output %q", n, out)
		}

		// explicit workspace path still works and parent stays hidden
		res, err = sb.Run(ctx, Request{Auth: auth, Argv: []string{ps, "-NoProfile", "-NonInteractive", "-Command", "try { 'parent=' + ((Get-ChildItem -LiteralPath ..).Count) } catch { 'parent-err=' + $_.Exception.GetType().Name }"}, Limits: Limits{Timeout: 40 * time.Second}})
		t.Logf("[powershell parent %q] err=%v exit=%d out=%q stderr=%q", n, err, res.ExitCode, strings.TrimSpace(string(res.Stdout)), strings.TrimSpace(string(res.Stderr)))
	}

	ws := filepath.Join(runDir, "bot-a", names[0])
	auth := Authorization{BotID: "qa-ps-a", WorkspaceDir: ws, DecisionID: "qa-ps", Approved: true}
	for _, c := range []struct {
		label string
		argv  []string
		want  Reason
	}{
		{"encoded", []string{ps, "-NoProfile", "-EncodedCommand", "RwBlAHQALQBEAGEAdABlAA=="}, ReasonUnsupportedPowerShell},
		{"file", []string{ps, "-NoProfile", "-File", "x.ps1"}, ReasonUnsupportedPowerShell},
		{"interactive", []string{ps, "-NoProfile"}, ReasonUnsupportedPowerShell},
	} {
		res, err := sb.Run(ctx, Request{Auth: auth, Argv: c.argv, Limits: Limits{Timeout: 20 * time.Second}})
		var re *RefusalError
		ok := errors.As(err, &re) && re.Reason == c.want
		t.Logf("[%s] err=%v reason=%q refused=%v startup=%v", c.label, err, RefusalReason(err), ok, res.StartupStepAdded)
		if !ok {
			t.Errorf("%s: not refused as %s: %v", c.label, c.want, err)
		}
	}
	if gitPath, err := exec.LookPath("git.exe"); err == nil {
		res, err := sb.Run(ctx, Request{Auth: auth, Argv: []string{gitPath, "status"}, ExtraPathDirs: []string{filepath.Dir(gitPath)}})
		var re *RefusalError
		ok := errors.As(err, &re) && re.Reason == ReasonCommandUnavailable
		t.Logf("[git status] err=%v reason=%q refused=%v startup=%v", err, RefusalReason(err), ok, res.StartupStepAdded)
		if !ok {
			t.Errorf("git was not refused: %v", err)
		}
	}
	// non-PowerShell command does not get the start-up step
	res, err := sb.Run(ctx, Request{Auth: auth, Argv: []string{"cmd.exe", "/d", "/c", "echo", "cmd-ok"}})
	t.Logf("[cmd echo] err=%v out=%q startup=%v", err, strings.TrimSpace(string(res.Stdout)), res.StartupStepAdded)
	if res.StartupStepAdded {
		t.Errorf("startup step reported for cmd")
	}
}
