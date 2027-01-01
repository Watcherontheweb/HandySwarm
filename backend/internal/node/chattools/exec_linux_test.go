//go:build linux

package chattools

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"skeinworks/shim/internal/node/runner"
)

func mustRunAuthorized(t *testing.T, ex *Executor, ctx context.Context, ws *Workspace, req RunCommandRequest) (RunCommandResult, error) {
	t.Helper()
	auth, err := AuthorizeRunCommand(ws.BotID(), req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand: %v", err)
	}
	return ex.RunCommand(ctx, ws, req, auth)
}

func TestS3_AuthorizationAndValidation(t *testing.T) {
	mgr, wsA, _ := mustOpenWorkspace(t, "bot-cmd-a")
	wsB, err := mgr.Open("bot-cmd-b")
	if err != nil {
		t.Fatalf("Open bot-cmd-b: %v", err)
	}
	defer wsB.Close()

	req := RunCommandRequest{Argv: []string{"/bin/echo", "hi"}}

	// 1. Zero-value Authorization must refuse.
	if _, err := RunCommand(context.Background(), wsA, req, Authorization{}); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for zero auth, got %v", err)
	}

	// 2. Wrong bot ID must refuse.
	authB, err := AuthorizeRunCommand("bot-cmd-b", req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand bot-b: %v", err)
	}
	if _, err := RunCommand(context.Background(), wsA, req, authB); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for wrong bot, got %v", err)
	}

	// 3. Wrong tool (write_file auth) must refuse.
	wAuth, err := AuthorizeWriteFile("bot-cmd-a", WriteFileRequest{Path: "a.txt", Content: "x", Mode: WriteModeOverwrite})
	if err != nil {
		t.Fatalf("AuthorizeWriteFile: %v", err)
	}
	if _, err := RunCommand(context.Background(), wsA, req, wAuth); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for wrong tool, got %v", err)
	}

	// 4. Mutated argv or cwd must refuse.
	authA, err := AuthorizeRunCommand("bot-cmd-a", req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand bot-a: %v", err)
	}
	mutArgv := RunCommandRequest{Argv: []string{"/bin/echo", "tampered"}}
	if _, err := RunCommand(context.Background(), wsA, mutArgv, authA); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for mutated argv, got %v", err)
	}
	mutCwd := RunCommandRequest{Argv: []string{"/bin/echo", "hi"}, Cwd: "sub"}
	if _, err := RunCommand(context.Background(), wsA, mutCwd, authA); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for mutated cwd, got %v", err)
	}

	// 5. Empty argv / NUL byte / escaping cwd must refuse at authorization time.
	if _, err := AuthorizeRunCommand("bot-cmd-a", RunCommandRequest{}); !IsCode(err, CodeInvalidArgument) {
		t.Fatalf("expected CodeInvalidArgument for empty argv, got %v", err)
	}
	if _, err := AuthorizeRunCommand("bot-cmd-a", RunCommandRequest{Argv: []string{"/bin/echo", "a\x00b"}}); !IsCode(err, CodeInvalidArgument) {
		t.Fatalf("expected CodeInvalidArgument for NUL in argv, got %v", err)
	}
	if _, err := AuthorizeRunCommand("bot-cmd-a", RunCommandRequest{Argv: []string{"/bin/echo"}, Cwd: "../bot-cmd-b"}); !IsCode(err, CodePathEscape) {
		t.Fatalf("expected CodePathEscape for ../ cwd, got %v", err)
	}
}

func TestS3_ProbeBlockersFailClosed(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-probe")
	req := RunCommandRequest{Argv: []string{"/bin/echo", "should-not-run"}}
	auth, err := AuthorizeRunCommand(ws.BotID(), req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand: %v", err)
	}

	okLook := func(string) (string, error) { return "/usr/bin/bwrap", nil }
	failLook := func(string) (string, error) { return "", errors.New("not found") }

	cases := []struct {
		name string
		fsys fstest.MapFS
		look func(string) (string, error)
	}{
		{
			name: "userns_off",
			fsys: fstest.MapFS{
				"proc/sys/kernel/unprivileged_userns_clone": {Data: []byte("0\n")},
				"sys/kernel/security/lsm":                   {Data: []byte("landlock\n")},
			},
			look: okLook,
		},
		{
			name: "apparmor_restricts_userns",
			fsys: fstest.MapFS{
				"proc/sys/kernel/apparmor_restrict_unprivileged_userns": {Data: []byte("1\n")},
				"sys/kernel/security/lsm":                               {Data: []byte("landlock\n")},
			},
			look: okLook,
		},
		{
			name: "no_landlock",
			fsys: fstest.MapFS{
				"sys/kernel/security/lsm": {Data: []byte("capability,apparmor\n")},
			},
			look: okLook,
		},
		{
			name: "no_bwrap",
			fsys: fstest.MapFS{
				"sys/kernel/security/lsm": {Data: []byte("landlock\n")},
			},
			look: failLook,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := newExecutorWithProbe(tc.fsys, tc.look)
			if _, err := ex.RunCommand(context.Background(), ws, req, auth); !IsCode(err, CodeSandboxUnavailable) {
				t.Fatalf("probe blocker %s: got %v, want CodeSandboxUnavailable", tc.name, err)
			}
		})
	}
}

func TestS3_RealSandboxNormalAndConfinement(t *testing.T) {
	caps := CommandCapabilities()
	if !caps.Available {
		t.Skipf("Linux bwrap sandbox unavailable on this host: %v", caps.Blockers)
	}

	_, ws, stateDir := mustOpenWorkspace(t, "bot-exec-ok")
	ex := NewExecutor()

	// 1. Normal command + cwd check (/work).
	res, err := mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/bin/pwd"},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunCommand pwd: %v (stderr=%q)", err, res.Stderr)
	}
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "/work" {
		t.Fatalf("unexpected pwd result: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !res.LimitsEnforced {
		t.Fatalf("expected prlimit resource caps to be enforced on this host")
	}

	// 2. Writing inside /work succeeds and is visible in workspace.
	res, err = mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/bin/sh", "-c", "echo sandbox-wrote > /work/created.txt"},
		Timeout: 10 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("write inside /work failed: err=%v exit=%d stderr=%q", err, res.ExitCode, res.Stderr)
	}
	readBack, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "created.txt"})
	if err != nil || strings.TrimSpace(readBack.Content) != "sandbox-wrote" {
		t.Fatalf("ReadFile after sandbox write: %+v err=%v", readBack, err)
	}

	// 3. Escape test: reading host home directory and node state dir must fail.
	nodeStateSecret := filepath.Join(stateDir, "node-state-secret.txt")
	if err := os.WriteFile(nodeStateSecret, []byte("NODE_STATE_SECRET_VALUE"), 0o600); err != nil {
		t.Fatalf("write node state secret: %v", err)
	}
	homeDir, _ := os.UserHomeDir()
	for _, target := range []string{nodeStateSecret, homeDir} {
		if target == "" {
			continue
		}
		res, err := mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
			Argv:    []string{"/bin/ls", "-la", target},
			Timeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("RunCommand ls outside: %v", err)
		}
		if res.ExitCode == 0 || strings.Contains(res.Stdout, "NODE_STATE_SECRET_VALUE") {
			t.Fatalf("ESCAPE: sandbox could access %q! exit=%d stdout=%q", target, res.ExitCode, res.Stdout)
		}
	}

	// 4. Escape test: system directories are read-only.
	res, err = mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/bin/sh", "-c", "echo pwn > /usr/hs-ro-test 2>&1"},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunCommand ro check: %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("ESCAPE: wrote to read-only /usr!")
	}

	// 5. Cleared environment: parent secret env var must not leak into sandbox.
	t.Setenv("HS_SECRET_PARENT_ENV", "TOP_SECRET_VALUE_999")
	res, err = mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/usr/bin/env"},
		Timeout: 10 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("RunCommand env: err=%v exit=%d", err, res.ExitCode)
	}
	if strings.Contains(res.Stdout, "HS_SECRET_PARENT_ENV") || strings.Contains(res.Stdout, "TOP_SECRET_VALUE_999") {
		t.Fatalf("ESCAPE: parent environment leaked into sandbox: %q", res.Stdout)
	}
}

func TestS3_EscapeNetworkBlocked(t *testing.T) {
	if !CommandCapabilities().Available {
		t.Skip("bwrap unavailable")
	}
	_, ws, _ := mustOpenWorkspace(t, "bot-net")
	ex := NewExecutor()

	// Start a real TCP listener on host loopback to prove --unshare-net isolates loopback too.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	pyScript := "import socket, sys\n" +
		"s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n" +
		"s.settimeout(1.0)\n" +
		"try:\n" +
		"    s.connect(('" + strings.Split(addr, ":")[0] + "', " + strings.Split(addr, ":")[1] + "))\n" +
		"    print('CONNECTED_LOOPBACK')\n" +
		"    sys.exit(0)\n" +
		"except Exception as e:\n" +
		"    print('BLOCKED:' + type(e).__name__)\n" +
		"    sys.exit(42)\n"

	res, err := mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/usr/bin/python3", "-c", pyScript},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunCommand network test: %v", err)
	}
	if res.ExitCode != 42 || strings.Contains(res.Stdout, "CONNECTED_LOOPBACK") {
		t.Fatalf("ESCAPE: sandbox reached host loopback! exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestS3_EscapeBackgroundChildAndCancelNoLeftovers(t *testing.T) {
	if !CommandCapabilities().Available {
		t.Skip("bwrap unavailable")
	}
	_, ws, _ := mustOpenWorkspace(t, "bot-bg")
	ex := NewExecutor()

	// 1. Background child trying to outlive parent command.
	marker := "hs_bg_marker_29s"
	start := time.Now()
	res, err := mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/bin/sh", "-c", "exec -a " + marker + " /bin/sleep 29 >/dev/null 2>&1 & /bin/sleep 28 >/dev/null 2>&1 & echo parent-done"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunCommand bg child: %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("background child held command open: took %v", time.Since(start))
	}
	if !strings.Contains(res.Stdout, "parent-done") {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
	time.Sleep(150 * time.Millisecond)
	if countProcWithMarker(marker) > 0 {
		t.Fatalf("ESCAPE: background child survived command exit!")
	}

	// 2. Context cancellation kills entire process group promptly.
	cancelMarker := "hs_cancel_marker_27s"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	cStart := time.Now()
	_, err = mustRunAuthorized(t, ex, ctx, ws, RunCommandRequest{
		Argv:    []string{"/bin/sh", "-c", "/bin/sleep 27 # " + cancelMarker},
		Timeout: 10 * time.Second,
	})
	if !IsCode(err, CodeTimeout) {
		t.Fatalf("expected CodeTimeout on cancel, got %v", err)
	}
	if time.Since(cStart) > 4*time.Second {
		t.Fatalf("cancel took too long: %v", time.Since(cStart))
	}
	time.Sleep(150 * time.Millisecond)
	if countProcWithMarker(cancelMarker) > 0 {
		t.Fatalf("ESCAPE: canceled child survived!")
	}
}

func TestS3_EscapeForkBombMemoryBombAndOutputFlood(t *testing.T) {
	if !CommandCapabilities().Available {
		t.Skip("bwrap unavailable")
	}
	_, ws, _ := mustOpenWorkspace(t, "bot-dos")
	ex := NewExecutor()

	// 1. Tightly capped fork bomb (MaxProcs=16, Timeout=3s).
	forkMarker := "hs_fork_bomb_marker"
	res, err := mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv: []string{"/bin/sh", "-c",
			"for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do /bin/sleep 2 # " + forkMarker + "\n & done; wait"},
		Timeout: 3 * time.Second,
		Limits: &ExecLimits{
			MaxProcs:    16,
			MaxMemBytes: 128 * 1024 * 1024,
		},
	})
	// Either prlimit causes sh to exit non-zero ("Cannot fork") or wall timeout kills it.
	if err == nil && res.ExitCode == 0 {
		t.Fatalf("expected fork bomb to hit nproc limit (non-zero exit or timeout), got exit=0 stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	time.Sleep(150 * time.Millisecond)
	if countProcWithMarker(forkMarker) > 0 {
		t.Fatalf("ESCAPE: fork bomb children survived!")
	}

	// 2. Tightly capped memory bomb (MaxMemBytes=128 MiB, tries to allocate 256 MiB).
	res, err = mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/usr/bin/python3", "-c", "x = bytearray(256 * 1024 * 1024); print('ALLOC_OK')"},
		Timeout: 3 * time.Second,
		Limits: &ExecLimits{
			MaxProcs:    16,
			MaxMemBytes: 128 * 1024 * 1024,
		},
	})
	if err == nil && (res.ExitCode == 0 || strings.Contains(res.Stdout, "ALLOC_OK")) {
		t.Fatalf("ESCAPE: memory bomb allocated 256 MiB under 128 MiB cap! exit=%d stdout=%q", res.ExitCode, res.Stdout)
	}

	// 3. Output flood (tightly capped: 16 KiB output, 2s timeout).
	res, err = mustRunAuthorized(t, ex, context.Background(), ws, RunCommandRequest{
		Argv:    []string{"/bin/sh", "-c", "while true; do echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; done"},
		Timeout: 2 * time.Second,
		Limits: &ExecLimits{
			MaxOutputBytes: 16 * 1024,
			MaxProcs:       16,
			MaxMemBytes:    128 * 1024 * 1024,
		},
	})
	if !IsCode(err, CodeTimeout) || !res.TimedOut {
		t.Fatalf("expected CodeTimeout on infinite flood, got err=%v timedOut=%v", err, res.TimedOut)
	}
	if !res.Truncated || len(res.Stdout)+len(res.Stderr) > 16*1024 || res.DroppedBytes == 0 {
		t.Fatalf("output flood not capped properly: len=%d truncated=%v dropped=%d", len(res.Stdout)+len(res.Stderr), res.Truncated, res.DroppedBytes)
	}
}

func countProcWithMarker(marker string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) == 0 || e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(data), marker) {
			count++
		}
	}
	return count
}

func TestS3_MissingPrlimitRefusesFailClosed(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-noprlimit")
	req := RunCommandRequest{Argv: []string{"/bin/echo", "must-not-run"}}
	auth, err := AuthorizeRunCommand(ws.BotID(), req)
	if err != nil {
		t.Fatalf("AuthorizeRunCommand: %v", err)
	}

	okFS := fstest.MapFS{
		"sys/kernel/security/lsm": {Data: []byte("landlock\n")},
	}
	okLook := func(string) (string, error) { return "/usr/bin/bwrap", nil }
	missingPrlimit := filepath.Join(t.TempDir(), "missing-prlimit")

	// 1. RunCommand must refuse with CodeResourceLimitsUnavailable instead of running uncapped.
	ex := newExecutorWithProbe(okFS, okLook)
	ex.prlimitAt = missingPrlimit
	if _, err := ex.RunCommand(context.Background(), ws, req, auth); !IsCode(err, CodeResourceLimitsUnavailable) {
		t.Fatalf("RunCommand without prlimit: got %v, want CodeResourceLimitsUnavailable", err)
	}

	// 2. CommandCapabilities must report Available=false, CodeResourceLimitsUnavailable, and BlockerNoPrlimit.
	caps := commandCapabilitiesWith(
		func() (runner.Report, error) { return runner.ProbeWith(okFS, okLook) },
		missingPrlimit,
	)
	if caps.Available || caps.Reason != CodeResourceLimitsUnavailable || caps.Detail == "" {
		t.Fatalf("unexpected capabilities when prlimit missing: %+v", caps)
	}
	foundBlocker := false
	for _, b := range caps.Blockers {
		if b == BlockerNoPrlimit {
			foundBlocker = true
		}
	}
	if !foundBlocker {
		t.Fatalf("expected BlockerNoPrlimit in capabilities.Blockers, got %+v", caps.Blockers)
	}
}
