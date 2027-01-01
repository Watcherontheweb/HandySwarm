package main

import (
	"context"
	"encoding/json"
	"fmt"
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

	"skeinworks/shim/internal/node/swarmdecomp"
)

// TestHelperMockNodeModelServer is a real child HTTP /health subprocess for
// testing /v1/swarm/lifecycle/* routes end-to-end.
func TestHelperMockNodeModelServer(t *testing.T) {
	if os.Getenv("GO_WANT_NODE_LIFECYCLE_HELPER") != "1" {
		return
	}
	sep := -1
	for i, a := range os.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(os.Args) {
		os.Exit(2)
	}
	var port int
	worker := "mock"
	helperArgs := os.Args[sep+1:]
	for i := 0; i < len(helperArgs); i++ {
		switch helperArgs[i] {
		case "-port":
			if i+1 < len(helperArgs) {
				i++
				port, _ = strconv.Atoi(helperArgs[i])
			}
		case "-worker-name":
			if i+1 < len(helperArgs) {
				i++
				worker = helperArgs[i]
			}
		}
	}
	if port <= 0 {
		os.Exit(2)
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		os.Exit(4)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"worker": worker,
			"pid":    os.Getpid(),
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
	os.Exit(0)
}

func reserveNodeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestSwarmLifecycle_RoutesAuthValidationAndLiveSwap(t *testing.T) {
	sw := newSwarmTestHandler(t)
	sw.sess = &swarmRecSess{}
	sw.lifecycle = swarmdecomp.NewModelLifecycleManager(swarmdecomp.LifecycleConfig{
		HealthPollInterval:   25 * time.Millisecond,
		HealthRequestTimeout: 500 * time.Millisecond,
		PortReleaseTimeout:   2 * time.Second,
		ExtraEnv:             []string{"GO_WANT_NODE_LIFECYCLE_HELPER=1"},
	})
	t.Cleanup(func() { sw.Close() })

	// 1. GET /v1/swarm/lifecycle/status requires PoP and GET method.
	if rec := callSwarmGet(sw, "/v1/swarm/lifecycle/status", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET status without PoP must be 401, got %d", rec.Code)
	}
	if rec := callSwarmGet(sw, "/v1/swarm/lifecycle/status", "s-owner", "bad"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET status with bad PoP must be 401, got %d", rec.Code)
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/status", "s-owner", "good", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST to status must be 405, got %d", rec.Code)
	}
	if rec := callSwarmGet(sw, "/v1/swarm/lifecycle/status", "s-adult", "good"); rec.Code != http.StatusOK {
		t.Fatalf("GET status with valid PoP must be 200, got %d %s", rec.Code, rec.Body.String())
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe = filepath.Clean(exe)
	sharedPort := reserveNodeLoopbackPort(t)

	mkProf := func(workerID string) swarmdecomp.ModelLaunchProfile {
		return swarmdecomp.ModelLaunchProfile{
			WorkerID:          workerID,
			HostID:            "single-host",
			BinaryPath:        exe,
			BaseArgs:          []string{"-test.run=^TestHelperMockNodeModelServer", "--", "-port", strconv.Itoa(sharedPort), "-worker-name", workerID},
			HealthURL:         fmt.Sprintf("http://127.0.0.1:%d/health", sharedPort),
			Port:              sharedPort,
			StartupTimeoutSec: 10,
			ShutdownGraceSec:  5,
			CtxFlag:           "--ctx-size",
			TrickFlags: map[string][]string{
				swarmdecomp.TrickFlashAttention: {"--flash-attn"},
				swarmdecomp.TrickBasinKV:        {"--basin-kv"},
			},
		}
	}

	// 2. Non-admin cannot register profiles or swap models.
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/profiles", "s-adult", "good", map[string]any{
		"profile": mkProf("node-model-a"),
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin profile register must be 403, got %d", rec.Code)
	}
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/swap", "s-adult", "good", map[string]any{
		"action":          "start",
		"start_worker_id": "node-model-a",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin swap must be 403, got %d", rec.Code)
	}

	// 3. Fail-closed profile validation rejects non-loopback URL and shell binary.
	badURL := mkProf("bad-url")
	badURL.HealthURL = "http://198.51.100.20:18080/health"
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/profiles", "s-owner", "good", map[string]any{
		"profile": badURL,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback health_url must be 400, got %d %s", rec.Code, rec.Body.String())
	}
	badShell := mkProf("bad-shell")
	badShell.BinaryPath = "/bin/sh"
	if rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/profiles", "s-owner", "good", map[string]any{
		"profile": badShell,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("shell binary must be 400, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Admin registers Model A and Model B on the same host & loopback port.
	for _, wid := range []string{"node-model-a", "node-model-b"} {
		rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/profiles", "s-owner", "good", map[string]any{
			"profile": mkProf(wid),
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("register %s failed: %d %s", wid, rec.Code, rec.Body.String())
		}
	}

	// 5. Live start Model A.
	rec := callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/swap", "s-owner", "good", map[string]any{
		"action":          "start",
		"start_worker_id": "node-model-a",
		"settings": map[string]any{
			"n_ctx":          16384,
			"applied_tricks": []string{swarmdecomp.TrickFlashAttention, swarmdecomp.TrickBasinKV},
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"node-model-a"`) || !strings.Contains(rec.Body.String(), `"basin_kv"`) {
		t.Fatalf("live start Model A failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Live swap Model A -> Model B on the same loopback port.
	rec = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/swap", "s-owner", "good", map[string]any{
		"action":          "swap",
		"stop_worker_ids": []string{"node-model-a"},
		"start_worker_id": "node-model-b",
		"settings": map[string]any{
			"n_ctx": 32768,
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"node-model-b"`) {
		t.Fatalf("live swap Model A -> Model B failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Live stop Model B.
	rec = callSwarmRoute(t, sw, http.MethodPost, "/v1/swarm/lifecycle/swap", "s-owner", "good", map[string]any{
		"action":          "stop",
		"stop_worker_ids": []string{"node-model-b"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("live stop Model B failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Final status check confirms 0 running models and populated audit log.
	rec = callSwarmGet(sw, "/v1/swarm/lifecycle/status", "s-owner", "good")
	if rec.Code != http.StatusOK {
		t.Fatalf("final GET status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st swarmdecomp.LifecycleStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(st.Profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(st.Profiles))
	}
	if len(st.RunningModels) != 0 {
		t.Fatalf("expected 0 running models, got %+v", st.RunningModels)
	}
	if len(st.AuditLog) < 4 {
		t.Fatalf("expected >=4 audit events (start, stop, start, swap, stop), got %d", len(st.AuditLog))
	}
}
