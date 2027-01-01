package winsandbox

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestQuoteArgs(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"simple", []string{"git", "status"}, "git status"},
		{"spaces", []string{"echo", "hello world"}, "echo \"hello world\""},
		{"empty_arg", []string{"prog", "", "x"}, "prog \"\" x"},
		{"embedded_quote", []string{"prog", "a\"b"}, "prog \"a\\\"b\""},
		{"trailing_backslash_with_space", []string{"prog", "C:\\my dir\\"}, "prog \"C:\\my dir\\\\\""},
		{"backslashes_before_quote", []string{"prog", "a\\\\\"b"}, "prog \"a\\\\\\\\\\\"b\""},
		{"tab", []string{"prog", "a\tb"}, "prog \"a\tb\""},
		{"no_quote_backslash", []string{"prog", "C:\\dir\\file.txt"}, "prog C:\\dir\\file.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := QuoteArgs(tc.argv)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("QuoteArgs(%q) = %q, want %q", tc.argv, got, tc.want)
			}
		})
	}

	if _, err := QuoteArgs(nil); !errors.Is(err, ErrEmptyArgv) {
		t.Fatalf("expected ErrEmptyArgv, got %v", err)
	}
	if _, err := QuoteArgs([]string{"prog", "a\x00b"}); !errors.Is(err, ErrUnsafeArgument) {
		t.Fatalf("expected ErrUnsafeArgument for NUL byte, got %v", err)
	}
}

func TestValidateArgvRefusals(t *testing.T) {
	refused := []struct {
		name string
		argv []string
		want error
	}{
		{"empty", nil, ErrEmptyArgv},
		{"blank", []string{"   "}, ErrEmptyArgv},
		{"bat", []string{"C:\\tools\\run.bat"}, ErrUnsafeExecutable},
		{"cmd_script", []string{"C:\\tools\\run.CMD"}, ErrUnsafeExecutable},
		{"bat_trailing_dot_space", []string{"C:\\tools\\run.bat. "}, ErrUnsafeExecutable},
		{"vbs", []string{"C:\\tools\\a.vbs"}, ErrUnsafeExecutable},
		{"unc", []string{"\\\\192.0.2.10\\share\\prog.exe"}, ErrUnsafePath},
		{"device_dot", []string{"\\\\.\\PhysicalDrive0"}, ErrUnsafePath},
		{"device_q", []string{"\\\\?\\C:\\Windows\\System32\\cmd.exe"}, ErrUnsafePath},
		{"dos_con", []string{"CON"}, ErrUnsafePath},
		{"dos_nul_ext", []string{"C:\\dir\\NUL.exe"}, ErrUnsafePath},
		{"ads", []string{"C:\\dir\\file.exe:stream"}, ErrUnsafePath},
		{"cmd_newline", []string{"cmd.exe", "/c", "echo a\ncalc"}, ErrUnsafeArgument},
		{"nul_arg", []string{"cmd.exe", "/c", "echo\x00bad"}, ErrUnsafeArgument},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateArgv(tc.argv)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateArgv(%q) = %v, want %v", tc.argv, err, tc.want)
			}
			if len(tc.argv) > 0 && len(tc.argv[0]) > 4 && strings.Contains(err.Error(), tc.argv[0]) {
				t.Fatalf("error leaked argv[0]: %q", err.Error())
			}
		})
	}
}

func TestResolveExecutableNoCWDSearch(t *testing.T) {
	files := map[string]bool{
		"C:\\Windows\\System32\\cmd.exe": true,
		"C:\\bot\\work\\evil.exe":        true,
		"C:\\bot\\work\\run.bat":         true,
	}
	exists := func(p string) bool { return files[p] }
	safePath := []string{"C:\\Windows\\System32", "C:\\Windows"}

	got, err := ResolveExecutableWith("cmd", safePath, exists)
	if err != nil || got != "C:\\Windows\\System32\\cmd.exe" {
		t.Fatalf("ResolveExecutableWith(cmd) = %q, %v", got, err)
	}
	if _, err := ResolveExecutableWith("evil", safePath, exists); !errors.Is(err, ErrCommandNotFound) {
		t.Fatalf("expected ErrCommandNotFound for CWD binary, got %v", err)
	}
	if _, err := ResolveExecutableWith(".\\evil.exe", safePath, exists); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for relative path, got %v", err)
	}
	if _, err := ResolveExecutableWith("C:\\bot\\work\\run.bat", safePath, exists); !errors.Is(err, ErrUnsafeExecutable) {
		t.Fatalf("expected ErrUnsafeExecutable for .bat, got %v", err)
	}
}

func TestValidateWorkspaceAndCwd(t *testing.T) {
	badWS := []string{
		"",
		"C:\\",
		"C:\\Windows",
		"C:\\Windows\\System32",
		"C:\\Program Files\\App",
		"C:\\Users\\alice",
		"\\\\192.0.2.10\\share\\ws",
		"\\\\.\\C:\\data\\ws",
		"C:\\data\\..\\ws",
		"C:\\data\\CON\\ws",
	}
	for _, ws := range badWS {
		if err := ValidateWorkspacePath(ws); !errors.Is(err, ErrInvalidWorkspace) {
			t.Fatalf("ValidateWorkspacePath(%q) = %v, want ErrInvalidWorkspace", ws, err)
		}
	}
	if err := ValidateWorkspacePath("C:\\Users\\alice\\hs-qa\\bot1"); err != nil {
		t.Fatalf("expected valid workspace, got %v", err)
	}

	badCwd := []string{
		"..",
		"sub\\..\\..\\escape",
		"C:\\Windows",
		"\\Windows",
		"C:relative",
		"\\\\192.0.2.10\\share",
		"sub\\NUL",
	}
	for _, c := range badCwd {
		if err := ValidateRelativeCwd(c); err == nil {
			t.Fatalf("ValidateRelativeCwd(%q) unexpectedly succeeded", c)
		}
	}
	if err := ValidateRelativeCwd("subdir\\nested"); err != nil {
		t.Fatalf("expected valid relative cwd, got %v", err)
	}
}

func TestBuildCleanEnv(t *testing.T) {
	env, err := BuildCleanEnv(
		"C:\\Windows",
		"C:",
		"C:\\Users\\alice\\hs-qa\\bot1",
		nil,
		map[string]string{
			"PATH":            "C:\\evil",
			"GIT_SSH_COMMAND": "evil",
			"PYTHONPATH":      "C:\\evil",
			"SECRET_HOST_VAR": "leaked",
			"SAFE_FLAG":       "1",
		},
		[]string{"PATH", "GIT_SSH_COMMAND", "SAFE_FLAG"},
	)
	if err != nil {
		t.Fatalf("BuildCleanEnv error: %v", err)
	}
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "C:\\evil") || strings.Contains(joined, "GIT_SSH_COMMAND") || strings.Contains(joined, "SECRET_HOST_VAR") {
		t.Fatalf("clean env leaked denied or non-allowlisted vars:\n%s", joined)
	}
	if !strings.Contains(joined, "SAFE_FLAG=1") {
		t.Fatalf("clean env missing allowlisted SAFE_FLAG=1:\n%s", joined)
	}
	if !strings.Contains(joined, "PATHEXT=.EXE;.COM") {
		t.Fatalf("clean env missing safe PATHEXT:\n%s", joined)
	}
}

func TestAuthorizationValidate(t *testing.T) {
	var zero Authorization
	if err := zero.Validate(); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("zero Authorization must fail with ErrUnauthorized, got %v", err)
	}
	ok := Authorization{
		BotID:        "bot-1",
		WorkspaceDir: "C:\\Users\\alice\\hs-qa\\bot1",
		DecisionID:   "grant-123",
		Approved:     true,
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid Authorization failed: %v", err)
	}
}

func TestContainerNameDeterministic(t *testing.T) {
	a := ContainerName("bot-alpha")
	b := ContainerName("bot-alpha")
	c := ContainerName("bot-beta")
	if a != b {
		t.Fatalf("ContainerName not deterministic: %q != %q", a, b)
	}
	if a == c {
		t.Fatalf("ContainerName collision: %q == %q", a, c)
	}
	if len(a) > 64 {
		t.Fatalf("ContainerName exceeds 64 chars: %d", len(a))
	}
}

func TestNonWindowsFailClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-windows test")
	}
	rep, err := Probe(context.Background())
	if !errors.Is(err, ErrSandboxUnavailable) || !rep.Blocked() {
		t.Fatalf("expected non-Windows Probe to fail closed, got rep=%+v err=%v", rep, err)
	}
	var s *Sandbox
	if _, err := s.Run(context.Background(), Request{}); !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("expected non-Windows Run to fail closed, got %v", err)
	}
}
