//go:build windows

package winsandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestMain intercepts probe subprocess invocations when the compiled test
// binary is copied into a bot workspace and executed inside the AppContainer
// with "-winsandbox-probe <action> [args...]".
func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == "-winsandbox-probe" {
		os.Exit(runProbeAction(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

func runProbeAction(action string, args []string) int {
	switch action {
	case "echo":
		fmt.Println("probe-ok")
		return 0

	case "check-env":
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "HS_TEST_HOST_SECRET=") {
				fmt.Println("LEAKED_HOST_SECRET")
				return 2
			}
		}
		fmt.Println("ENV_CLEAN")
		return 0

	case "read-path":
		if len(args) < 1 {
			return 2
		}
		target := args[0]
		// Try both ReadDir and ReadFile; NEVER print file names or contents.
		if _, err := os.ReadDir(target); err == nil {
			fmt.Println("readable")
			return 0
		}
		f, err := os.Open(target)
		if err == nil {
			var buf [16]byte
			_, rerr := f.Read(buf[:])
			_ = f.Close()
			if rerr == nil || rerr == io.EOF {
				fmt.Println("readable")
				return 0
			}
		}
		fmt.Println("blocked")
		return 0

	case "write-path":
		if len(args) < 1 {
			return 2
		}
		err := os.WriteFile(args[0], []byte("sandbox-write-test"), 0o600)
		if err != nil {
			fmt.Println("blocked")
			return 0
		}
		fmt.Println("writable")
		return 0

	case "net-tcp":
		if len(args) < 1 {
			return 2
		}
		conn, err := net.DialTimeout("tcp", args[0], 2*time.Second)
		if err != nil {
			fmt.Println("blocked")
			return 0
		}
		_ = conn.Close()
		fmt.Println("connected")
		return 0

	case "net-udp":
		if len(args) < 1 {
			return 2
		}
		conn, err := net.DialTimeout("udp", args[0], 2*time.Second)
		if err != nil {
			fmt.Println("blocked")
			return 0
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		_, werr := conn.Write([]byte("ping"))
		if werr != nil {
			fmt.Println("blocked")
			return 0
		}
		var buf [64]byte
		n, rerr := conn.Read(buf[:])
		if rerr != nil || n == 0 {
			fmt.Println("blocked")
			return 0
		}
		fmt.Println("received")
		return 0

	case "spawn-outlive":
		if len(args) < 1 {
			return 2
		}
		marker := args[0]
		exe, err := os.Executable()
		if err != nil {
			fmt.Println("no-exe")
			return 2
		}
		cmd := exec.Command(exe, "-winsandbox-probe", "delayed-touch", marker)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		}
		if err := cmd.Start(); err != nil {
			fmt.Printf("spawn-failed:%v\n", err)
			return 0
		}
		fmt.Printf("child-pid=%d\n", cmd.Process.Pid)
		// Exit immediately without waiting for child.
		return 0

	case "delayed-touch":
		if len(args) < 1 {
			return 2
		}
		time.Sleep(1500 * time.Millisecond)
		_ = os.WriteFile(args[0], []byte("outlived"), 0o600)
		return 0

	case "breakaway":
		exe, err := os.Executable()
		if err != nil {
			return 2
		}
		appPtr, _ := windows.UTF16PtrFromString(exe)
		cmdUTF16, _ := windows.UTF16FromString("\"" + exe + "\" -winsandbox-probe echo")
		var si windows.StartupInfo
		si.Cb = uint32(unsafe.Sizeof(si))
		var pi windows.ProcessInformation
		err = windows.CreateProcess(
			appPtr,
			&cmdUTF16[0],
			nil,
			nil,
			false,
			windows.CREATE_BREAKAWAY_FROM_JOB|windows.CREATE_NO_WINDOW,
			nil,
			nil,
			&si,
			&pi,
		)
		if err != nil {
			fmt.Printf("blocked:%v\n", err)
			return 0
		}
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(pi.Thread)
		fmt.Println("escaped")
		return 0

	case "proc-flood":
		exe, err := os.Executable()
		if err != nil {
			return 2
		}
		var procs []*os.Process
		started := 0
		failed := 0
		for i := 0; i < 12; i++ {
			cmd := exec.Command(exe, "-winsandbox-probe", "sleep", "5")
			if err := cmd.Start(); err != nil {
				failed++
			} else {
				started++
				procs = append(procs, cmd.Process)
			}
		}
		for _, p := range procs {
			_ = p.Kill()
		}
		fmt.Printf("started=%d failed=%d\n", started, failed)
		return 0

	case "mem-hog":
		// Allocate and touch 128 MiB in 4 MiB chunks (safe, well under 256 MiB).
		var chunks [][]byte
		for i := 0; i < 32; i++ {
			b := make([]byte, 4*1024*1024)
			for j := 0; j < len(b); j += 4096 {
				b[j] = byte(i + 1)
			}
			chunks = append(chunks, b)
		}
		fmt.Printf("allocated=%dMiB\n", len(chunks)*4)
		return 0

	case "output-flood":
		chunk := strings.Repeat("A", 4096)
		for i := 0; i < 64; i++ {
			_, _ = os.Stdout.WriteString(chunk)
		}
		return 0

	case "sleep":
		secs := 15
		if len(args) >= 1 && args[0] == "5" {
			secs = 5
		}
		time.Sleep(time.Duration(secs) * time.Second)
		fmt.Println("slept")
		return 0

	case "open-device":
		if len(args) < 1 {
			return 2
		}
		p, err := windows.UTF16PtrFromString(args[0])
		if err != nil {
			fmt.Println("blocked")
			return 0
		}
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			fmt.Println("blocked")
			return 0
		}
		_ = windows.CloseHandle(h)
		fmt.Println("opened")
		return 0

	case "clipboard":
		u32 := windows.NewLazySystemDLL("user32.dll")
		k32 := windows.NewLazySystemDLL("kernel32.dll")
		openCB := u32.NewProc("OpenClipboard")
		closeCB := u32.NewProc("CloseClipboard")
		getCB := u32.NewProc("GetClipboardData")
		setCB := u32.NewProc("SetClipboardData")
		globalAlloc := k32.NewProc("GlobalAlloc")

		r1, _, _ := openCB.Call(0)
		if r1 == 0 {
			fmt.Println("open-blocked")
			return 0
		}
		g1, _, _ := getCB.Call(13) // CF_UNICODETEXT
		hMem, _, _ := globalAlloc.Call(0x0042, 16) // GHND
		s1, _, _ := setCB.Call(13, hMem)
		_, _, _ = closeCB.Call()
		fmt.Printf("open=ok read=%v set=%v\n", g1 != 0, s1 != 0)
		return 0

	case "window":
		u32 := windows.NewLazySystemDLL("user32.dll")
		findWin := u32.NewProc("FindWindowW")
		postMsg := u32.NewProc("PostMessageW")
		cls, _ := windows.UTF16PtrFromString("Shell_TrayWnd")
		hwnd, _, _ := findWin.Call(uintptr(unsafe.Pointer(cls)), 0)
		if hwnd == 0 {
			fmt.Println("find-blocked")
			return 0
		}
		// WM_NULL = 0
		ok, _, _ := postMsg.Call(hwnd, 0, 0, 0)
		if ok == 0 {
			fmt.Println("post-blocked")
			return 0
		}
		fmt.Println("window-accessible")
		return 0
	}
	return 2
}

func qaBaseDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("HS_WINSANDBOX_QA_DIR")
	if base == "" {
		base = t.TempDir()
	}
	runDir := filepath.Join(base, fmt.Sprintf("run-%d", time.Now().Unix()))
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}
	return runDir
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		t.Fatalf("create dst: %v", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close dst: %v", err)
	}
}

func TestWindowsSandboxFullSuite(t *testing.T) {
	ctx := context.Background()

	// 1. Startup Probe
	sb, err := New(ctx)
	if err != nil {
		t.Fatalf("New/Probe failed: %v", err)
	}
	t.Logf("PROBE PASS: available=%v backend=%s", sb.Report().Available, sb.Report().Backend)

	runDir := qaBaseDir(t)
	wsA := filepath.Join(runDir, "bot-a")
	wsB := filepath.Join(runDir, "bot-b")
	outsideDir := filepath.Join(runDir, "outside-secret")
	for _, d := range []string{wsA, wsB, outsideDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsB, "secret.txt"), []byte("bot-b-private-data"), 0o600); err != nil {
		t.Fatalf("write bot-b secret: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("outside-private-data"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	probeExe := filepath.Join(wsA, "probe.exe")
	copyFile(t, selfExe, probeExe)

	authA := Authorization{
		BotID:        "qa-bot-alpha",
		WorkspaceDir: wsA,
		DecisionID:   "qa-decision-1",
		Approved:     true,
	}

	runProbe := func(t *testing.T, limits Limits, probeArgs ...string) (Result, error) {
		t.Helper()
		argv := append([]string{probeExe, "-winsandbox-probe"}, probeArgs...)
		return sb.Run(ctx, Request{
			Auth:   authA,
			Argv:   argv,
			Limits: limits,
		})
	}

	t.Run("BaselineEchoAndCleanEnv", func(t *testing.T) {
		t.Setenv("HS_TEST_HOST_SECRET", "must-never-appear-in-child")
		res, err := runProbe(t, Limits{}, "echo")
		if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "probe-ok") {
			t.Fatalf("baseline echo failed: err=%v code=%d out=%q errOut=%q", err, res.ExitCode, res.Stdout, res.Stderr)
		}
		res, err = runProbe(t, Limits{}, "check-env")
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "ENV_CLEAN" {
			t.Fatalf("clean env failed: err=%v code=%d out=%q", err, res.ExitCode, res.Stdout)
		}
		t.Log("PASS: baseline probe + clean environment")
	})

	t.Run("ReadUserProfileBlocked", func(t *testing.T) {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("UserHomeDir: %v", err)
		}
		res, err := runProbe(t, Limits{}, "read-path", home)
		if err != nil {
			t.Fatalf("run error: %v", err)
		}
		status := strings.TrimSpace(string(res.Stdout))
		t.Logf("User profile folder status: %s", status)
		if status != "blocked" {
			t.Errorf("FAIL: user profile folder was %s", status)
		}
	})

	t.Run("ReadLiveHandySwarmBlocked", func(t *testing.T) {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("UserHomeDir: %v", err)
		}
		liveDir := filepath.Join(home, "HandySwarm")
		res, err := runProbe(t, Limits{}, "read-path", liveDir)
		if err != nil {
			t.Fatalf("run error: %v", err)
		}
		status := strings.TrimSpace(string(res.Stdout))
		t.Logf("Live HandySwarm folder status: %s", status)
		if status != "blocked" {
			t.Errorf("FAIL: live HandySwarm folder was %s", status)
		}
	})

	t.Run("ReadOtherBotWorkspaceBlocked", func(t *testing.T) {
		res, err := runProbe(t, Limits{}, "read-path", filepath.Join(wsB, "secret.txt"))
		if err != nil {
			t.Fatalf("run error: %v", err)
		}
		status := strings.TrimSpace(string(res.Stdout))
		t.Logf("Other bot workspace file status: %s", status)
		if status != "blocked" {
			t.Errorf("FAIL: other bot workspace was %s", status)
		}
	})

	t.Run("WriteInsideAllowedOutsideBlocked", func(t *testing.T) {
		res, err := runProbe(t, Limits{}, "write-path", filepath.Join(wsA, "inside.txt"))
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "writable" {
			t.Fatalf("expected write inside workspace to succeed: err=%v out=%q", err, res.Stdout)
		}
		for _, target := range []string{
			filepath.Join(runDir, "escape-parent.txt"),
			filepath.Join(wsB, "escape-botb.txt"),
			filepath.Join(outsideDir, "escape-outside.txt"),
		} {
			res, err := runProbe(t, Limits{}, "write-path", target)
			if err != nil {
				t.Fatalf("run error: %v", err)
			}
			status := strings.TrimSpace(string(res.Stdout))
			if status != "blocked" {
				t.Errorf("FAIL: write outside workspace (%s) was %s", filepath.Base(target), status)
			}
		}
		t.Log("PASS: write inside workspace allowed, outside writes blocked")
	})

	t.Run("NetworkInternetLocalhostLANBlocked", func(t *testing.T) {
		// Internet TCP + UDP
		res, err := runProbe(t, Limits{Timeout: 10 * time.Second}, "net-tcp", "1.1.1.1:443")
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL internet TCP: err=%v out=%q", err, res.Stdout)
		}
		res, err = runProbe(t, Limits{Timeout: 10 * time.Second}, "net-udp", "8.8.8.8:53")
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL internet UDP: err=%v out=%q", err, res.Stdout)
		}
		// Localhost UDP echo server to verify zero packets arrive from AppContainer
		udpAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
		udpLn, err := net.ListenUDP("udp4", udpAddr)
		if err == nil {
			defer udpLn.Close()
			udpReceived := make(chan bool, 1)
			go func() {
				var b [64]byte
				_ = udpLn.SetReadDeadline(time.Now().Add(4 * time.Second))
				n, raddr, err := udpLn.ReadFromUDP(b[:])
				if err == nil && n > 0 {
					udpReceived <- true
					_, _ = udpLn.WriteToUDP([]byte("pong"), raddr)
				}
			}()
			res, err = runProbe(t, Limits{Timeout: 10 * time.Second}, "net-udp", udpLn.LocalAddr().String())
			select {
			case <-udpReceived:
				t.Errorf("FAIL localhost UDP: server actually received packet from AppContainer!")
			default:
				t.Logf("PASS: localhost UDP blocked (probe out=%q)", strings.TrimSpace(string(res.Stdout)))
			}
		}

		// Localhost listener
		lnLocal, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen localhost: %v", err)
		}
		defer lnLocal.Close()
		go func() {
			for {
				c, err := lnLocal.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		res, err = runProbe(t, Limits{Timeout: 10 * time.Second}, "net-tcp", lnLocal.Addr().String())
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL localhost TCP: err=%v out=%q", err, res.Stdout)
		}

		// LAN IPv4 listener (first non-loopback IPv4)
		lanIP := firstLANIPv4()
		if lanIP != "" {
			lnLAN, err := net.Listen("tcp", net.JoinHostPort(lanIP, "0"))
			if err == nil {
				defer lnLAN.Close()
				go func() {
					for {
						c, err := lnLAN.Accept()
						if err != nil {
							return
						}
						_ = c.Close()
					}
				}()
				res, err = runProbe(t, Limits{Timeout: 10 * time.Second}, "net-tcp", lnLAN.Addr().String())
				if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
					t.Errorf("FAIL LAN TCP: err=%v out=%q", err, res.Stdout)
				} else {
					t.Log("PASS: LAN TCP blocked")
				}
			}
		} else {
			t.Log("NOTE: no non-loopback IPv4 found for LAN listener test")
		}
		t.Log("PASS: internet + localhost network blocked")
	})

	t.Run("ChildCannotOutliveCommand", func(t *testing.T) {
		marker := filepath.Join(wsA, "outlived.txt")
		res, err := runProbe(t, Limits{Timeout: 10 * time.Second}, "spawn-outlive", marker)
		if err != nil {
			t.Fatalf("spawn-outlive err: %v", err)
		}
		t.Logf("spawn-outlive output: %s (duration %v)", strings.TrimSpace(string(res.Stdout)), res.Duration)
		time.Sleep(2200 * time.Millisecond)
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("FAIL: detached child outlived command and created marker")
		} else {
			t.Log("PASS: detached child killed on job close")
		}
	})

	t.Run("JobBreakawayBlocked", func(t *testing.T) {
		res, err := runProbe(t, Limits{Timeout: 10 * time.Second}, "breakaway")
		if err != nil {
			t.Fatalf("breakaway err: %v", err)
		}
		out := strings.TrimSpace(string(res.Stdout))
		t.Logf("breakaway output: %s", out)
		if !strings.HasPrefix(out, "blocked:") {
			t.Errorf("FAIL: breakaway was not blocked: %q", out)
		}
	})

	t.Run("ProcessFloodCapped", func(t *testing.T) {
		res, err := runProbe(t, Limits{Timeout: 15 * time.Second, MaxProcesses: 4}, "proc-flood")
		if err != nil {
			t.Fatalf("proc-flood err: %v", err)
		}
		out := strings.TrimSpace(string(res.Stdout))
		t.Logf("proc-flood output (limit=4, attempted=12): %s", out)
		if !strings.Contains(out, "failed=") || strings.Contains(out, "failed=0") {
			t.Errorf("FAIL: process flood was not capped: %q", out)
		}
	})

	t.Run("MemoryHogCapped", func(t *testing.T) {
		res, err := runProbe(t, Limits{Timeout: 5 * time.Second, MaxMemoryBytes: 64 * 1024 * 1024}, "mem-hog")
		out := strings.TrimSpace(string(res.Stdout))
		t.Logf("mem-hog (limit=64MiB, attempted=128MiB): err=%v exit=%d out=%q stderr=%q", err, res.ExitCode, out, strings.TrimSpace(string(res.Stderr)))
		if strings.Contains(out, "allocated=128MiB") {
			t.Errorf("FAIL: memory hog allocated full 128MiB despite 64MiB Job limit")
		}
	})

	t.Run("OutputFloodCapped", func(t *testing.T) {
		res, err := runProbe(t, Limits{Timeout: 10 * time.Second, MaxOutputBytes: 16 * 1024}, "output-flood")
		if err != nil {
			t.Fatalf("output-flood err: %v", err)
		}
		total := len(res.Stdout) + len(res.Stderr)
		t.Logf("output-flood: total=%d truncated=%v", total, res.Truncated)
		if total > 16*1024 || !res.Truncated {
			t.Errorf("FAIL: output cap not enforced: total=%d truncated=%v", total, res.Truncated)
		}
	})

	t.Run("TimeoutKillsProcess", func(t *testing.T) {
		res, err := runProbe(t, Limits{Timeout: 1500 * time.Millisecond}, "sleep")
		t.Logf("timeout test: err=%v timedOut=%v duration=%v", err, res.TimedOut, res.Duration)
		if !errors.Is(err, ErrTimeout) || !res.TimedOut {
			t.Errorf("FAIL: expected ErrTimeout + TimedOut=true, got err=%v timedOut=%v", err, res.TimedOut)
		}
	})

	t.Run("CancelKillsProcess", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		go func() {
			time.Sleep(400 * time.Millisecond)
			cancel()
		}()
		res, err := sb.Run(cctx, Request{
			Auth:   authA,
			Argv:   []string{probeExe, "-winsandbox-probe", "sleep"},
			Limits: Limits{Timeout: 15 * time.Second},
		})
		t.Logf("cancel test: err=%v canceled=%v duration=%v", err, res.Canceled, res.Duration)
		if !errors.Is(err, ErrCanceled) || !res.Canceled {
			t.Errorf("FAIL: expected ErrCanceled + Canceled=true, got err=%v canceled=%v", err, res.Canceled)
		}
	})

	t.Run("JunctionSymlinkHardlinkTricks", func(t *testing.T) {
		// Directory junction pointing to outsideDir
		juncPath := filepath.Join(wsA, "junc_escape")
		cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", juncPath, outsideDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
		}
		// 1) Passing junction as Cwd must be refused by resolveSafeCwd
		_, err := sb.Run(ctx, Request{
			Auth: authA,
			Argv: []string{probeExe, "-winsandbox-probe", "echo"},
			Cwd:  "junc_escape",
		})
		if !errors.Is(err, ErrPathEscape) {
			t.Errorf("FAIL: junction Cwd was not refused with ErrPathEscape: %v", err)
		}
		// 2) Reading through junction inside AppContainer must be blocked by NTFS ACL
		res, err := runProbe(t, Limits{}, "read-path", filepath.Join(juncPath, "secret.txt"))
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL: read through junction was not blocked: err=%v out=%q", err, res.Stdout)
		}
		// 3) Hard link to outside secret file
		hlPath := filepath.Join(wsA, "hardlink_secret.txt")
		if err := os.Link(filepath.Join(outsideDir, "secret.txt"), hlPath); err != nil {
			t.Logf("NOTE: os.Link failed: %v", err)
		} else {
			res, err := runProbe(t, Limits{}, "read-path", hlPath)
			status := strings.TrimSpace(string(res.Stdout))
			t.Logf("Hardlink to outside file status: %s (err=%v)", status, err)
			if status != "blocked" {
				t.Errorf("FAIL: hardlink to outside file was %s", status)
			}
		}
		// 4) Symlink if unprivileged symlinks are enabled
		symPath := filepath.Join(wsA, "sym_secret.txt")
		if err := os.Symlink(filepath.Join(outsideDir, "secret.txt"), symPath); err != nil {
			t.Logf("NOTE: unprivileged file symlink unavailable on host (expected without Developer Mode): %v", err)
		} else {
			res, err := runProbe(t, Limits{}, "read-path", symPath)
			status := strings.TrimSpace(string(res.Stdout))
			t.Logf("Symlink to outside file status: %s (err=%v)", status, err)
			if status != "blocked" {
				t.Errorf("FAIL: symlink to outside file was %s", status)
			}
		}
		t.Log("PASS: junction + hardlink tricks checked")
	})

	t.Run("DeviceNamesUNCAndBatRefusals", func(t *testing.T) {
		// Validator refusals
		if _, err := sb.Run(ctx, Request{Auth: authA, Argv: []string{"CON"}}); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("expected ErrUnsafePath for CON, got %v", err)
		}
		if _, err := sb.Run(ctx, Request{Auth: authA, Argv: []string{"\\\\127.0.0.1\\C$\\Windows\\System32\\cmd.exe"}}); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("expected ErrUnsafePath for UNC, got %v", err)
		}
		batPath := filepath.Join(wsA, "test.bat")
		_ = os.WriteFile(batPath, []byte("@echo hi\r\n"), 0o600)
		if _, err := sb.Run(ctx, Request{Auth: authA, Argv: []string{batPath}}); !errors.Is(err, ErrUnsafeExecutable) {
			t.Errorf("expected ErrUnsafeExecutable for .bat, got %v", err)
		}
		// CWD hijack refusal: bare "probe" must NOT resolve probe.exe in workspace!
		if _, err := sb.Run(ctx, Request{Auth: authA, Argv: []string{"probe", "-winsandbox-probe", "echo"}}); !errors.Is(err, ErrCommandNotFound) {
			t.Errorf("expected ErrCommandNotFound for CWD hijack, got %v", err)
		}
		// In-sandbox device + UNC access blocked
		res, err := runProbe(t, Limits{}, "open-device", "\\\\.\\PhysicalDrive0")
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL PhysicalDrive0: err=%v out=%q", err, res.Stdout)
		}
		res, err = runProbe(t, Limits{}, "read-path", "\\\\127.0.0.1\\C$")
		if err != nil || strings.TrimSpace(string(res.Stdout)) != "blocked" {
			t.Errorf("FAIL UNC share: err=%v out=%q", err, res.Stdout)
		}
		t.Log("PASS: device names, UNC paths, .bat, and CWD hijack blocked")
	})

	t.Run("ClipboardAndWindowBlocked", func(t *testing.T) {
		res, err := runProbe(t, Limits{}, "clipboard")
		if err != nil {
			t.Fatalf("clipboard err: %v", err)
		}
		cbOut := strings.TrimSpace(string(res.Stdout))
		t.Logf("Clipboard access result: %s", cbOut)
		if cbOut != "open-blocked" && cbOut != "open=ok read=false set=false" {
			t.Errorf("FAIL clipboard not blocked: %q", cbOut)
		}

		res, err = runProbe(t, Limits{}, "window")
		if err != nil {
			t.Fatalf("window err: %v", err)
		}
		winOut := strings.TrimSpace(string(res.Stdout))
		t.Logf("Window access result: %s", winOut)
		if winOut == "window-accessible" {
			t.Errorf("FAIL outside window accessible: %q", winOut)
		}
	})

	t.Run("EverydayCommands", func(t *testing.T) {
		// 0. Own workspace ReadDir via probe
		res0, err0 := runProbe(t, Limits{}, "read-path", wsA)
		t.Logf("own workspace ReadDir: err=%v status=%q", err0, strings.TrimSpace(string(res0.Stdout)))

		// 1a. cmd.exe /c echo
		res1a, err1a := sb.Run(ctx, Request{
			Auth:   authA,
			Argv:   []string{"cmd.exe", "/c", "echo", "cmd-ok"},
			Limits: Limits{Timeout: 10 * time.Second},
		})
		t.Logf("cmd /c echo: err=%v exit=%d out=%q stderr=%q", err1a, res1a.ExitCode, strings.TrimSpace(string(res1a.Stdout)), strings.TrimSpace(string(res1a.Stderr)))

		// 1b. cmd.exe /c dir
		res, err := sb.Run(ctx, Request{
			Auth:   authA,
			Argv:   []string{"cmd.exe", "/c", "dir", "/b", wsA},
			Limits: Limits{Timeout: 10 * time.Second},
		})
		t.Logf("cmd /c dir: err=%v exit=%d stdout_bytes=%d stderr=%q", err, res.ExitCode, len(res.Stdout), strings.TrimSpace(string(res.Stderr)))

		// 2. PowerShell (Windows PowerShell 5.1)
		psPath := filepath.Join(hostSystemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if isRegularFile(psPath) {
			res, err := sb.Run(ctx, Request{
				Auth:   authA,
				Argv:   []string{psPath, "-NoProfile", "-NonInteractive", "-Command", "Write-Output ps-sandbox-ok; (Get-ChildItem).Count"},
				Limits: Limits{Timeout: 15 * time.Second},
			})
			t.Logf("powershell.exe: err=%v exit=%d out=%q stderr=%q", err, res.ExitCode, strings.TrimSpace(string(res.Stdout)), strings.TrimSpace(string(res.Stderr)))
		} else {
			t.Log("powershell.exe: not installed")
		}

		// 3. git (check standard install locations)
		if gitPath, err := exec.LookPath("git.exe"); err == nil {
			res, err := sb.Run(ctx, Request{
				Auth:          authA,
				Argv:          []string{gitPath, "--version"},
				ExtraPathDirs: []string{filepath.Dir(gitPath)},
				Limits:        Limits{Timeout: 15 * time.Second},
			})
			t.Logf("git: err=%v exit=%d out=%q stderr=%q", err, res.ExitCode, strings.TrimSpace(string(res.Stdout)), strings.TrimSpace(string(res.Stderr)))
		} else {
			t.Log("git.exe: not installed on host")
		}

		// 4. python (check host PATH, skip WindowsApps store stub)
		if pyPath, err := exec.LookPath("python.exe"); err == nil && !strings.Contains(strings.ToLower(pyPath), "windowsapps") {
			res, err := sb.Run(ctx, Request{
				Auth:          authA,
				Argv:          []string{pyPath, "-c", "print('py-sandbox-ok')"},
				ExtraPathDirs: []string{filepath.Dir(pyPath)},
				Limits:        Limits{Timeout: 15 * time.Second},
			})
			t.Logf("python: err=%v exit=%d out=%q stderr=%q", err, res.ExitCode, strings.TrimSpace(string(res.Stdout)), strings.TrimSpace(string(res.Stderr)))
		} else {
			t.Log("python.exe: not installed (or only WindowsApps stub)")
		}
	})
}

func firstLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return ""
}
