//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func startImageEngineLinux(path, exe string, args []string, endpoint, dir string) (string, error) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return "", fmt.Errorf("bubblewrap (bwrap) is required on Linux and was not found; refusing to start image engine directly")
	}
	logFile := ieLaunchLogFile(path)
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("open log file: %w", err)
	}
	defer f.Close()

	bwrapArgs := []string{
		"--dev", "/dev",
		"--proc", "/proc",
		"--cap-drop", "all",
		"--ro-bind", "/", "/",
		"--bind", dir, dir,
		"--chdir", path,
		exe,
	}
	bwrapArgs = append(bwrapArgs, args...)
	cmd := exec.Command(bwrap, bwrapArgs...)
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start bwrap: %w", err)
	}
	port := 0
	for i, a := range args {
		if a == "--port" && i+1 < len(args) {
			port, _ = strconv.Atoi(args[i+1])
		}
	}
	ieLaunchStates[path] = &ieLaunchState{
		endpoint: endpoint,
		cmd:      cmd,
		stopFile: ieLaunchStopFile(path),
		dir:      dir,
		logFile:  logFile,
		port:     port,
		exe:      exe,
		args:     append([]string(nil), args...),
	}
	return endpoint, nil
}

func iePidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

func ieFindEnginePids(st *ieLaunchState) []int {
	if st == nil {
		return nil
	}
	var entry string
	for _, a := range st.args {
		if strings.HasSuffix(a, "main.py") || strings.HasSuffix(a, "launch.py") {
			entry = a
			break
		}
	}
	if entry == "" {
		return nil
	}
	portStr := fmt.Sprintf("%d", st.port)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		cmdline := strings.ReplaceAll(string(data), "\x00", " ")
		if !strings.Contains(cmdline, entry) {
			continue
		}
		if st.port != 0 && !strings.Contains(cmdline, "--port "+portStr) {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

func ieSignalPids(pids []int, sig syscall.Signal) {
	for _, pid := range pids {
		_ = syscall.Kill(pid, sig)
	}
}

func ieKillProcessGroup(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

func ieStopLinux(path string, st *ieLaunchState) error {
	if st.cmd != nil && st.cmd.Process != nil {
		ieKillProcessGroup(st.cmd.Process.Pid, syscall.SIGTERM)
	}
	ieSignalPids(ieFindEnginePids(st), syscall.SIGTERM)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !ieProcessAlive(st) && !ieEndpointAlive(st.endpoint, 500*time.Millisecond) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if ieProcessAlive(st) || ieEndpointAlive(st.endpoint, 500*time.Millisecond) {
		if st.cmd != nil && st.cmd.Process != nil {
			ieKillProcessGroup(st.cmd.Process.Pid, syscall.SIGKILL)
		}
		ieSignalPids(ieFindEnginePids(st), syscall.SIGKILL)
	}
	if st.cmd != nil && st.cmd.Process != nil && st.cmd.ProcessState == nil {
		done := make(chan error, 1)
		go func() { done <- st.cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = st.cmd.Process.Kill()
			<-done
		}
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !ieProcessAlive(st) && !ieEndpointAlive(st.endpoint, 500*time.Millisecond) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if ieProcessAlive(st) || ieEndpointAlive(st.endpoint, 500*time.Millisecond) {
		return fmt.Errorf("image engine at %s still running after stop (endpoint %s still answering or process alive)", path, st.endpoint)
	}
	return nil
}
