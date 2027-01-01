package winsandbox

import (
	"errors"
	"strings"
	"testing"
)

func TestPowerShellStartupQuoting(t *testing.T) {
	cases := map[string]string{
		`C:\ws`:                  `'C:\ws'`,
		`C:\bot's files`:         `'C:\bot''s files'`,
		`C:\a b\$cash [x] {y}`:   `'C:\a b\$cash [x] {y}'`,
		`C:\it's [1] $env:X 'q'`: `'C:\it''s [1] $env:X ''q'''`,
	}
	for ws, wantQuoted := range cases {
		step := PowerShellStartupStep(ws)
		if !strings.Contains(step, "-Root "+wantQuoted+" ") {
			t.Errorf("workspace %q: step %q lacks %s", ws, step, wantQuoted)
		}
		if !strings.HasPrefix(step, "New-PSDrive -Name Bot -PSProvider FileSystem -Root ") {
			t.Errorf("step is not the fixed constant: %q", step)
		}
		if !strings.HasSuffix(step, "Set-Location -LiteralPath 'Bot:\\'; ") {
			t.Errorf("step does not end by moving to Bot:\\: %q", step)
		}
	}
}

func TestPowerShellPlanKeepsBotCommand(t *testing.T) {
	ws := `C:\\bots\\x\bot's dir [1] $v`
	bot := "Get-ChildItem | Where-Object { $_.Length -gt 0 }; 'it''s'"
	plan, err := planPowerShell([]string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", bot}, ws)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.added {
		t.Fatal("startup not added")
	}
	got := plan.argv[4]
	if !strings.HasPrefix(got, PowerShellStartupStep(ws)) {
		t.Fatalf("startup step not first: %q", got)
	}
	if strings.TrimPrefix(got, PowerShellStartupStep(ws)) != bot {
		t.Fatalf("bot command changed: %q", got)
	}
	if plan.argv[1] != "-NoProfile" || plan.argv[2] != "-NonInteractive" || plan.argv[3] != "-Command" {
		t.Fatalf("other args changed: %q", plan.argv)
	}
	// inline form
	plan, err = planPowerShell([]string{"pwsh", "-Command:" + bot}, ws)
	if err != nil {
		t.Fatal(err)
	}
	if plan.argv[1] != "-Command:"+PowerShellStartupStep(ws)+bot {
		t.Fatalf("inline form wrong: %q", plan.argv[1])
	}
	// extra args after the command text are kept
	plan, err = planPowerShell([]string{"powershell", "-Command", "Write-Output", "a b"}, ws)
	if err != nil {
		t.Fatal(err)
	}
	if plan.argv[2] != PowerShellStartupStep(ws)+"Write-Output" || plan.argv[3] != "a b" {
		t.Fatalf("extra args changed: %q", plan.argv)
	}
}

func TestPowerShellUnsupportedModes(t *testing.T) {
	cases := []struct {
		argv   []string
		detail string
		reason string
	}{
		{[]string{"powershell.exe", "-EncodedCommand", "RwBlAHQA"}, "powershell_encoded", PowerShellEncodedReason},
		{[]string{"powershell.exe", "-enc", "RwBlAHQA"}, "powershell_encoded", PowerShellEncodedReason},
		{[]string{"powershell.exe", "-e", "RwBlAHQA"}, "powershell_encoded", PowerShellEncodedReason},
		{[]string{"powershell.exe", "-File", "a.ps1"}, "powershell_file", PowerShellFileReason},
		{[]string{"powershell.exe", "-f", "a.ps1"}, "powershell_file", PowerShellFileReason},
		{[]string{"powershell.exe"}, "powershell_interactive", PowerShellInteractiveReason},
		{[]string{"powershell.exe", "-NoProfile"}, "powershell_interactive", PowerShellInteractiveReason},
		{[]string{"powershell.exe", "-NoProfile", "-Command"}, "powershell_command_missing", PowerShellInteractiveReason},
		{[]string{"powershell.exe", "-Command", "Get-Date", "-EncodedCommand", "x"}, "powershell_encoded", PowerShellEncodedReason},
	}
	for _, c := range cases {
		err := CheckCommand(c.argv)
		var re *RefusalError
		if !errors.As(err, &re) || re.Details != c.detail || re.Reason != ReasonUnsupportedPowerShell {
			t.Errorf("%q: got %v", c.argv, err)
			continue
		}
		if RefusalReason(err) != c.reason {
			t.Errorf("%q: reason %q", c.argv, RefusalReason(err))
		}
	}
	if err := CheckCommand([]string{"powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "Get-Date"}); err != nil {
		t.Errorf("-Command with -ExecutionPolicy refused: %v", err)
	}
}

func TestGitRefusedBeforeApproval(t *testing.T) {
	for _, argv := range [][]string{
		{"cmd.exe", "/c", "git", "status"},
		{"cmd", "/c", "git status"},
		{"cmd.exe", "/d", "/c", "echo hi && git log"},
		{"powershell.exe", "-Command", "git status"},
		{"powershell.exe", "-NoProfile", "-Command", "Get-Date; git log"},
	} {
		err := CheckCommand(argv)
		var re *RefusalError
		if !errors.As(err, &re) || re.Reason != ReasonCommandUnavailable || re.Details != "git_via_shell" {
			t.Errorf("%q: got %v", argv, err)
			continue
		}
		if RefusalReason(err) != GitShellReason {
			t.Errorf("%q: reason %q", argv, RefusalReason(err))
		}
	}
	for _, argv := range [][]string{
		{"cmd.exe", "/c", "echo git"},
		{"powershell.exe", "-Command", "Write-Output github"},
		{"cmd.exe", "/c", "type digit.txt"},
		{"where.exe", "git"},
	} {
		if err := CheckCommand(argv); err != nil {
			t.Errorf("%q: wrongly refused: %v", argv, err)
		}
	}
}

func TestDirectGitRefusalFollowsSwitch(t *testing.T) {
	for _, argv := range [][]string{
		{"git", "status"},
		{"git.exe", "init"},
		{`C:\Program Files\Git\cmd\git.exe`, "log"},
		{"GIT.EXE", "--version"},
	} {
		err := CheckCommand(argv)
		if builtinGitAllowed() {
			if err != nil {
				t.Errorf("%q: direct git refused: %v", argv, err)
			}
			continue
		}
		if RefusalReason(err) != GitUnavailableReason {
			t.Errorf("%q: got %v", argv, err)
		}
	}
}

func TestGitShellFormsGetDirectGitAdvice(t *testing.T) {
	for _, argv := range [][]string{
		{"cmd.exe", "/c", "git add . && git commit -m msg"},
		{"cmd.exe", "/c", `git add . && git commit -m "msg"`},
		{"cmd.exe", "/c", "git status || git init"},
		{"cmd.exe", "/c", "echo hi & git log"},
		{"cmd.exe", "/c", "git status | findstr x"},
		{"cmd.exe", "/c", "call git status"},
		{"cmd.exe", "/c", `"C:\Program Files\Git\cmd\git.exe" status`},
		{"cmd.exe", "/c", "(git status)"},
		{"powershell.exe", "-Command", "git add . ; git commit -m msg"},
		{"powershell.exe", "-Command", "git add . && git commit -m msg"},
		{"pwsh.exe", "-NoProfile", "-Command", "& git status"},
		{"powershell.exe", "-Command", "if ($true) { git status }"},
		{"powershell.exe", "-Command", "Get-ChildItem | ForEach-Object { git status }"},
	} {
		err := CheckCommand(argv)
		if RefusalReason(err) != GitShellReason {
			t.Errorf("%q: got %v (%q)", argv, err, RefusalReason(err))
		}
	}
	if !strings.Contains(GitShellReason, "direct git command") || !strings.Contains(GitShellReason, "one git command at a time") {
		t.Errorf("shell reason does not tell the bot what to do: %q", GitShellReason)
	}
}

func TestCommandLimits(t *testing.T) {
	got := map[string]bool{}
	for _, l := range CommandLimits() {
		if l.Code == "" || l.Reason == "" {
			t.Errorf("empty limit: %+v", l)
		}
		got[l.Code] = true
	}
	for _, c := range []string{LimitGitUnavailable, LimitCmdDirUnavailable, LimitPerUserProgramsMissing} {
		if !got[c] {
			t.Errorf("missing limit %s", c)
		}
	}
}
