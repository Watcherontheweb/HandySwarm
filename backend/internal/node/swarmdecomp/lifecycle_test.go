package swarmdecomp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHelperMockModelServer is invoked as a real child process via os.Args[0]
// when GO_WANT_HELPER_PROCESS=1 is set. It listens on 127.0.0.1:<port> and
// serves a real HTTP /health endpoint echoing its identity and received flags.
func TestHelperMockModelServer(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		os.Exit(2)
	}
	helperArgs := args[sep+1:]

	var (
		port            int
		workerName      = "mock"
		ignoreSigterm   bool
		exitImmediately bool
		neverHealthy    bool
		receivedFlags   []string
	)
	for i := 0; i < len(helperArgs); i++ {
		a := helperArgs[i]
		receivedFlags = append(receivedFlags, a)
		switch a {
		case "-port":
			if i+1 < len(helperArgs) {
				i++
				receivedFlags = append(receivedFlags, helperArgs[i])
				port, _ = strconv.Atoi(helperArgs[i])
			}
		case "-worker-name":
			if i+1 < len(helperArgs) {
				i++
				receivedFlags = append(receivedFlags, helperArgs[i])
				workerName = helperArgs[i]
			}
		case "-ignore-sigterm":
			ignoreSigterm = true
		case "-exit-immediately":
			exitImmediately = true
		case "-never-healthy":
			neverHealthy = true
		}
	}

	if exitImmediately {
		fmt.Fprintln(os.Stderr, "simulated early crash")
		os.Exit(3)
	}
	if port <= 0 {
		fmt.Fprintln(os.Stderr, "missing -port")
		os.Exit(2)
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(4)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if neverHealthy {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"worker": workerName,
			"pid":    os.Getpid(),
			"flags":  receivedFlags,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	for sig := range sigCh {
		if ignoreSigterm && sig == syscall.SIGTERM {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
		os.Exit(0)
	}
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func testBinaryPath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return filepath.Clean(exe)
}

func newTestLifecycleManager(t *testing.T) *ModelLifecycleManager {
	t.Helper()
	mgr := NewModelLifecycleManager(LifecycleConfig{
		HealthPollInterval:   25 * time.Millisecond,
		HealthRequestTimeout: 500 * time.Millisecond,
		PortReleaseTimeout:   2 * time.Second,
		ExtraEnv:             []string{"GO_WANT_HELPER_PROCESS=1"},
	})
	t.Cleanup(func() {
		_ = mgr.Close()
	})
	return mgr
}

func makeHelperProfile(t *testing.T, workerID, hostID string, port int, extraHelperArgs ...string) ModelLaunchProfile {
	t.Helper()
	baseArgs := []string{
		"-test.run=^TestHelperMockModelServer",
		"--",
		"-port", strconv.Itoa(port),
		"-worker-name", workerID,
	}
	baseArgs = append(baseArgs, extraHelperArgs...)
	return ModelLaunchProfile{
		WorkerID:          workerID,
		HostID:            hostID,
		BinaryPath:        testBinaryPath(t),
		BaseArgs:          baseArgs,
		HealthURL:         fmt.Sprintf("http://127.0.0.1:%d/health", port),
		Port:              port,
		StartupTimeoutSec: 10,
		ShutdownGraceSec:  5,
		CtxFlag:           "--ctx-size",
		ParallelFlag:      "--parallel",
		TrickFlags: map[string][]string{
			TrickFlashAttention:   {"--flash-attn"},
			TrickKVQuantQ8:        {"--cache-type-k", "q8_0"},
			TrickBasinKV:          {"--basin-kv"},
			TrickMoEExpertOffload: {"--cpu-moe"},
		},
	}
}

func fetchHealthJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", url, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
	return out
}

func assertProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if processGone(pid) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("process pid %d is still alive after stop/cleanup", pid)
}

func TestValidateLaunchProfile_FailClosed(t *testing.T) {
	exe := testBinaryPath(t)
	nonExec := filepath.Join(t.TempDir(), "not-exec")
	if err := os.WriteFile(nonExec, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	valid := ModelLaunchProfile{
		WorkerID:     "w-coder",
		HostID:       "single-host",
		BinaryPath:   exe,
		BaseArgs:     []string{"--model", "/tmp/model.gguf"},
		HealthURL:    "http://127.0.0.1:18080/health",
		Port:         18080,
		CtxFlag:      "--ctx-size",
		ParallelFlag: "--parallel",
		TrickFlags: map[string][]string{
			TrickFlashAttention: {"--flash-attn"},
			TrickBasinKV:        {"--basin-kv"},
		},
	}
	if _, err := ValidateLaunchProfile(valid); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(p *ModelLaunchProfile)
	}{
		{"empty_worker_id", func(p *ModelLaunchProfile) { p.WorkerID = "" }},
		{"bad_worker_id", func(p *ModelLaunchProfile) { p.WorkerID = "bad worker/id" }},
		{"relative_binary", func(p *ModelLaunchProfile) { p.BinaryPath = "bin/server" }},
		{"traversal_binary", func(p *ModelLaunchProfile) { p.BinaryPath = "/tmp/../bin/ls" }},
		{"missing_binary", func(p *ModelLaunchProfile) { p.BinaryPath = filepath.Join(t.TempDir(), "missing") }},
		{"non_executable_binary", func(p *ModelLaunchProfile) { p.BinaryPath = nonExec }},
		{"shell_binary_forbidden", func(p *ModelLaunchProfile) { p.BinaryPath = "/bin/sh" }},
		{"non_loopback_health_url", func(p *ModelLaunchProfile) { p.HealthURL = "http://198.51.100.10:18080/health" }},
		{"missing_port_health_url", func(p *ModelLaunchProfile) { p.HealthURL = "http://127.0.0.1/health"; p.Port = 0 }},
		{"port_mismatch", func(p *ModelLaunchProfile) { p.Port = 18081 }},
		{"arg_shell_metachar", func(p *ModelLaunchProfile) { p.BaseArgs = []string{"--model", "foo;rm -rf /"} }},
		{"arg_pipe_metachar", func(p *ModelLaunchProfile) { p.BaseArgs = []string{"--x", "a|b"} }},
		{"bad_ctx_flag", func(p *ModelLaunchProfile) { p.CtxFlag = "ctx_size" }},
		{"unallowlisted_trick", func(p *ModelLaunchProfile) {
			p.TrickFlags = map[string][]string{"magic_unverified": {"--magic"}}
		}},
		{"trick_arg_metachar", func(p *ModelLaunchProfile) {
			p.TrickFlags = map[string][]string{TrickBasinKV: {"--basin$(id)"}}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := valid.clone()
			tc.mutate(&cp)
			if _, err := ValidateLaunchProfile(cp); !errors.Is(err, ErrLifecycleProfileInvalid) {
				t.Fatalf("expected ErrLifecycleProfileInvalid for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestLifecycle_SingleMachineMultiWaveSwap(t *testing.T) {
	mgr := newTestLifecycleManager(t)
	sharedPort := reserveLoopbackPort(t)

	// Both models share the same host AND the same loopback port, proving Model A
	// genuinely stops and releases its port before Model B starts.
	if err := mgr.RegisterProfile(makeHelperProfile(t, "model-a", "single-host", sharedPort)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterProfile(makeHelperProfile(t, "model-b", "single-host", sharedPort)); err != nil {
		t.Fatal(err)
	}

	sched := CallUpSchedule{
		JobID:      "job-swap-1",
		TotalWaves: 2,
		Steps: []CallUpStep{
			{
				Wave:     0,
				Order:    1,
				Phase:    "harvest",
				WorkerID: "model-a",
				HostID:   "single-host",
				Action:   CallUpWakeModel,
			},
			{
				Wave:              1,
				Order:             2,
				Phase:             "synthesize",
				WorkerID:          "model-b",
				HostID:            "single-host",
				Action:            CallUpWakeModel,
				DependsOnWaves:    []int{0},
				StandbyWorkerIDs:  []string{"model-a"},
				SharedHostHandoff: true,
			},
		},
	}

	settings := map[string]ModelRuntimeSettings{
		"model-a": {
			NCtx:          16384,
			ParallelSlots: 2,
			AppliedTricks: []string{TrickFlashAttention, TrickBasinKV, "unknown_ignored_trick"},
		},
		"model-b": {
			NCtx:          32768,
			ParallelSlots: 1,
			AppliedTricks: []string{TrickKVQuantQ8},
		},
	}

	var seenWaves []int
	var pids []int
	err := mgr.ExecuteScheduleWithSettings(context.Background(), sched, settings, func(ctx context.Context, wave int, endpoints map[string]string) error {
		seenWaves = append(seenWaves, wave)
		switch wave {
		case 0:
			ep, ok := endpoints["model-a"]
			if !ok {
				return errors.New("wave 0 missing model-a endpoint")
			}
			body := fetchHealthJSON(t, ep)
			if body["worker"] != "model-a" {
				return fmt.Errorf("wave 0 expected model-a, got %v", body["worker"])
			}
			pids = append(pids, int(body["pid"].(float64)))
			joined := fmt.Sprintf("%v", body["flags"])
			for _, want := range []string{"--ctx-size", "16384", "--parallel", "2", "--flash-attn", "--basin-kv"} {
				if !strings.Contains(joined, want) {
					return fmt.Errorf("model-a missing flag %q in %s", want, joined)
				}
			}
			if mgr.IsRunning("model-b") {
				return errors.New("model-b must not be running during wave 0")
			}
		case 1:
			if mgr.IsRunning("model-a") {
				return errors.New("model-a must be stopped before wave 1 starts")
			}
			ep, ok := endpoints["model-b"]
			if !ok {
				return errors.New("wave 1 missing model-b endpoint")
			}
			body := fetchHealthJSON(t, ep)
			if body["worker"] != "model-b" {
				return fmt.Errorf("wave 1 expected model-b, got %v", body["worker"])
			}
			pids = append(pids, int(body["pid"].(float64)))
			joined := fmt.Sprintf("%v", body["flags"])
			for _, want := range []string{"--ctx-size", "32768", "--cache-type-k", "q8_0"} {
				if !strings.Contains(joined, want) {
					return fmt.Errorf("model-b missing flag %q in %s", want, joined)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ExecuteScheduleWithSettings: %v", err)
	}
	if len(seenWaves) != 2 || seenWaves[0] != 0 || seenWaves[1] != 1 {
		t.Fatalf("unexpected waves: %v", seenWaves)
	}
	if st := mgr.Status(); len(st.RunningModels) != 0 {
		t.Fatalf("expected 0 running models after schedule, got %d", len(st.RunningModels))
	}
	for _, pid := range pids {
		assertProcessGone(t, pid)
	}
	// Verify SIGTERM was used cleanly for both models.
	stops := 0
	for _, ev := range mgr.Status().AuditLog {
		if ev.Action == "stop" && ev.Signal == "SIGTERM" {
			stops++
		}
	}
	if stops < 2 {
		t.Fatalf("expected at least 2 graceful SIGTERM stops in audit log, got %d: %+v", stops, mgr.Status().AuditLog)
	}
}

func TestLifecycle_StubbornProcessEscalatesToSIGKILL(t *testing.T) {
	mgr := newTestLifecycleManager(t)
	port := reserveLoopbackPort(t)

	prof := makeHelperProfile(t, "stubborn-model", "single-host", port, "-ignore-sigterm")
	prof.ShutdownGraceMs = 200
	if err := mgr.RegisterProfile(prof); err != nil {
		t.Fatal(err)
	}

	info, err := mgr.StartModel(context.Background(), "stubborn-model", ModelRuntimeSettings{})
	if err != nil {
		t.Fatalf("StartModel: %v", err)
	}

	if err := mgr.StopModel(context.Background(), "stubborn-model"); err != nil {
		t.Fatalf("StopModel: %v", err)
	}
	assertProcessGone(t, info.PID)

	foundKill := false
	for _, ev := range mgr.Status().AuditLog {
		if ev.WorkerID == "stubborn-model" && ev.Action == "force_kill" && ev.Signal == "SIGKILL" {
			foundKill = true
		}
	}
	if !foundKill {
		t.Fatalf("expected force_kill/SIGKILL audit event, got %+v", mgr.Status().AuditLog)
	}
}

func TestLifecycle_BatchedSwapInFlow(t *testing.T) {
	mgr := newTestLifecycleManager(t)
	sharedPort := reserveLoopbackPort(t)

	if err := mgr.RegisterProfile(makeHelperProfile(t, "coder-a", "single-host", sharedPort)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterProfile(makeHelperProfile(t, "checker-b", "single-host", sharedPort)); err != nil {
		t.Fatal(err)
	}

	// Wave 0: Coder A starts and produces work.
	// Wave 1: BatchedSwapIn pauses Coder A -> starts Checker B -> verifies batch -> stops Checker B -> restarts Coder A.
	// Wave 2: Coder A continues work (already restarted on sharedPort).
	sched := CallUpSchedule{
		JobID:       "job-batched-1",
		TotalWaves:  3,
		CheckerMode: CheckerModeBatched,
		Steps: []CallUpStep{
			{
				Wave:     0,
				Order:    1,
				Phase:    "code_batch_1",
				WorkerID: "coder-a",
				HostID:   "single-host",
				Action:   CallUpWakeModel,
			},
			{
				Wave:              1,
				Order:             2,
				Phase:             "checker_batch_drain",
				WorkerID:          "checker-b",
				HostID:            "single-host",
				Action:            CallUpBatchedSwapIn,
				DependsOnWaves:    []int{0},
				StandbyWorkerIDs:  []string{"coder-a"},
				SharedHostHandoff: true,
				FlushAtWaveEnd:    false,
			},
			{
				Wave:           2,
				Order:          3,
				Phase:          "code_batch_2",
				WorkerID:       "coder-a",
				HostID:         "single-host",
				Action:         CallUpUseAwake,
				DependsOnWaves: []int{1},
			},
		},
	}

	var sequence []string
	var pids []int
	err := mgr.ExecuteSchedule(context.Background(), sched, func(ctx context.Context, wave int, endpoints map[string]string) error {
		switch wave {
		case 0:
			body := fetchHealthJSON(t, endpoints["coder-a"])
			sequence = append(sequence, body["worker"].(string))
			pids = append(pids, int(body["pid"].(float64)))
		case 1:
			if mgr.IsRunning("coder-a") {
				return errors.New("coder-a must be stopped during checker-b batched_swap_in")
			}
			body := fetchHealthJSON(t, endpoints["checker-b"])
			sequence = append(sequence, body["worker"].(string))
			pids = append(pids, int(body["pid"].(float64)))
		case 2:
			if mgr.IsRunning("checker-b") {
				return errors.New("checker-b must be stopped before coder-a resumes")
			}
			body := fetchHealthJSON(t, endpoints["coder-a"])
			sequence = append(sequence, body["worker"].(string))
			pids = append(pids, int(body["pid"].(float64)))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ExecuteSchedule batched_swap_in: %v", err)
	}
	wantSeq := []string{"coder-a", "checker-b", "coder-a"}
	if strings.Join(sequence, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("unexpected swap sequence: got %v, want %v", sequence, wantSeq)
	}
	if pids[0] == pids[2] {
		t.Fatalf("expected coder-a to restart with a fresh PID after batched swap-in, got same pid %d", pids[0])
	}
	if len(mgr.Status().RunningModels) != 0 {
		t.Fatalf("expected 0 running models after schedule completion, got %+v", mgr.Status().RunningModels)
	}
	for _, pid := range pids {
		assertProcessGone(t, pid)
	}
}

func TestLifecycle_ContextCancelErrorAndStartupFailureLeaveZeroOrphans(t *testing.T) {
	mgr := newTestLifecycleManager(t)
	portA := reserveLoopbackPort(t)
	portCrash := reserveLoopbackPort(t)
	portTimeout := reserveLoopbackPort(t)

	if err := mgr.RegisterProfile(makeHelperProfile(t, "model-a", "single-host", portA)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterProfile(makeHelperProfile(t, "model-crash", "single-host", portCrash, "-exit-immediately")); err != nil {
		t.Fatal(err)
	}
	timeoutProf := makeHelperProfile(t, "model-timeout", "single-host", portTimeout, "-never-healthy")
	timeoutProf.StartupTimeoutMs = 250
	if err := mgr.RegisterProfile(timeoutProf); err != nil {
		t.Fatal(err)
	}

	// 1. Phase runner error cleans up active process.
	var capturedPID int
	sched := CallUpSchedule{
		JobID:      "job-err",
		TotalWaves: 1,
		Steps: []CallUpStep{{
			Wave:     0,
			Order:    1,
			WorkerID: "model-a",
			HostID:   "single-host",
			Action:   CallUpWakeModel,
		}},
	}
	err := mgr.ExecuteSchedule(context.Background(), sched, func(ctx context.Context, wave int, endpoints map[string]string) error {
		body := fetchHealthJSON(t, endpoints["model-a"])
		capturedPID = int(body["pid"].(float64))
		return errors.New("simulated phase failure")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated phase failure") {
		t.Fatalf("expected phase error, got %v", err)
	}
	assertProcessGone(t, capturedPID)
	if len(mgr.Status().RunningModels) != 0 {
		t.Fatalf("expected 0 running models after phase error")
	}

	// 2. Context cancellation cleans up active process.
	ctx, cancel := context.WithCancel(context.Background())
	var cancelPID int
	err = mgr.ExecuteSchedule(ctx, sched, func(c context.Context, wave int, endpoints map[string]string) error {
		body := fetchHealthJSON(t, endpoints["model-a"])
		cancelPID = int(body["pid"].(float64))
		cancel()
		return c.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	assertProcessGone(t, cancelPID)
	if len(mgr.Status().RunningModels) != 0 {
		t.Fatalf("expected 0 running models after cancel")
	}

	// 3. Early exit fails fast with ErrLifecycleProcessExited.
	if _, err := mgr.StartModel(context.Background(), "model-crash", ModelRuntimeSettings{}); !errors.Is(err, ErrLifecycleProcessExited) {
		t.Fatalf("expected ErrLifecycleProcessExited, got %v", err)
	}

	// 4. Startup timeout fails closed and kills the unhealthy process.
	if _, err := mgr.StartModel(context.Background(), "model-timeout", ModelRuntimeSettings{}); !errors.Is(err, ErrLifecycleStartupTimeout) {
		t.Fatalf("expected ErrLifecycleStartupTimeout, got %v", err)
	}
	if len(mgr.Status().RunningModels) != 0 {
		t.Fatalf("expected 0 running models after startup failures, got %+v", mgr.Status().RunningModels)
	}
}
