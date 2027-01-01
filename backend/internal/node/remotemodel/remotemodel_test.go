package remotemodel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/remotejob"
	"skeinworks/shim/internal/node/swarmdecomp"
)

// writeStubServerScript creates a tiny throwaway Python HTTP server script in
// t.TempDir() that serves /health with 200 OK (or fails when --fail-health is passed).
func writeStubServerScript(t *testing.T) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "stub_model.py")
	code := `import http.server, sys, time
port = int(sys.argv[1])
mode = sys.argv[2] if len(sys.argv) > 2 else "ok"
if mode == "slow":
    time.sleep(2.5)
if mode == "crash":
    sys.exit(1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if mode == "badhealth":
            self.send_response(503); self.end_headers(); self.wfile.write(b"unhealthy")
        else:
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
`
	if err := os.WriteFile(script, []byte(code), 0755); err != nil {
		t.Fatal(err)
	}
	return script
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRemoteModelControl_StartStopSwapRefusalsRollbackUnpairAndReplay(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	stub := writeStubServerScript(t)
	lm := swarmdecomp.NewModelLifecycleManager(swarmdecomp.LifecycleConfig{})
	defer lm.Close()

	portA := freePort(t)
	portB := freePort(t)
	portBad := freePort(t)
	portHuge := freePort(t)
	portSlow := freePort(t)

	const GiB = int64(1024 * 1024 * 1024)

	for _, p := range []swarmdecomp.ModelLaunchProfile{
		{
			WorkerID:           "profile-alpha",
			ModelID:            "tiny-alpha-1b",
			ModelFamily:        "alpha",
			BinaryPath:         pyBin,
			BaseArgs:           []string{stub, fmt.Sprint(portA), "ok"},
			HealthURL:          fmt.Sprintf("http://127.0.0.1:%d/health", portA),
			Port:               portA,
			StartupTimeoutMs:   5000,
			ShutdownGraceMs:    1000,
			EstimatedVRAMBytes: 4 * GiB,
			EstimatedLoadSec:   5,
		},
		{
			WorkerID:           "profile-beta",
			ModelID:            "tiny-beta-2b",
			ModelFamily:        "beta",
			BinaryPath:         pyBin,
			BaseArgs:           []string{stub, fmt.Sprint(portB), "ok"},
			HealthURL:          fmt.Sprintf("http://127.0.0.1:%d/health", portB),
			Port:               portB,
			StartupTimeoutMs:   5000,
			ShutdownGraceMs:    1000,
			EstimatedVRAMBytes: 6 * GiB,
			EstimatedLoadSec:   8,
		},
		{
			WorkerID:           "profile-broken",
			ModelID:            "broken-model",
			ModelFamily:        "broken",
			BinaryPath:         pyBin,
			BaseArgs:           []string{stub, fmt.Sprint(portBad), "badhealth"},
			HealthURL:          fmt.Sprintf("http://127.0.0.1:%d/health", portBad),
			Port:               portBad,
			StartupTimeoutMs:   600,
			ShutdownGraceMs:    500,
			EstimatedVRAMBytes: 4 * GiB,
		},
		{
			WorkerID:           "profile-huge",
			ModelID:            "huge-70b",
			ModelFamily:        "huge",
			BinaryPath:         pyBin,
			BaseArgs:           []string{stub, fmt.Sprint(portHuge), "ok"},
			HealthURL:          fmt.Sprintf("http://127.0.0.1:%d/health", portHuge),
			Port:               portHuge,
			StartupTimeoutMs:   5000,
			EstimatedVRAMBytes: 48 * GiB,
		},
		{
			WorkerID:           "profile-slow",
			ModelID:            "slow-model",
			ModelFamily:        "slow",
			BinaryPath:         pyBin,
			BaseArgs:           []string{stub, fmt.Sprint(portSlow), "slow"},
			HealthURL:          fmt.Sprintf("http://127.0.0.1:%d/health", portSlow),
			Port:               portSlow,
			StartupTimeoutMs:   5000,
			EstimatedVRAMBytes: 4 * GiB,
		},
	} {
		if err := lm.RegisterProfile(p); err != nil {
			t.Fatalf("RegisterProfile %s: %v", p.WorkerID, err)
		}
	}

	var allowSee atomic.Bool
	var allowCtrl atomic.Bool
	var busyActive atomic.Int32
	var busyQueued atomic.Int32
	var extMu sync.Mutex
	externals := []ExternalModelInfo{
		{ModelID: "rogue-external-model", EngineID: "external-engine", State: ExternalStateLabel},
	}

	nonceGuard := remotejob.NewNonceGuard(5 * time.Minute)
	srv := NewServer(lm, ServerPolicy{
		MachineID:        "node-receiver",
		MachineLabel:     "Receiver Bench",
		CanSeeModels:     func(peer string) bool { return peer == "peer-caller" && allowSee.Load() },
		CanControlModels: func(peer string) bool { return peer == "peer-caller" && allowCtrl.Load() },
		IsMinorCaller:    func(_, role string) bool { return role == "minor" },
		BusyCounts:       func() (int, int) { return int(busyActive.Load()), int(busyQueued.Load()) },
		MemoryBudget: func() MemoryBudget {
			return MemoryBudget{
				TotalVRAMBytes:     12 * GiB,
				AvailableVRAMBytes: 10 * GiB,
				TotalRAMBytes:      32 * GiB,
				AvailableRAMBytes:  24 * GiB,
			}
		},
		ExternalModels: func() []ExternalModelInfo {
			extMu.Lock()
			defer extMu.Unlock()
			out := make([]ExternalModelInfo, len(externals))
			copy(out, externals)
			return out
		},
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := r.Header.Get("X-Peer-ID")
		nonce := r.Header.Get("X-Nonce")
		if !nonceGuard.CheckAndRemember(peer, nonce, time.Now().UTC()) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "replay_detected"})
			return
		}
		sub := strings.TrimPrefix(r.URL.Path, "/lan/v1/models/")
		srv.ServeSubpath(w, r, peer, peer, r.Header.Get("X-Role"), sub)
	}))
	defer ts.Close()

	var nonceSeq atomic.Int64
	call := func(action string, req ControlRequest, fixedNonce string) ControlResult {
		n := fixedNonce
		if n == "" {
			n = fmt.Sprintf("nonce-test-%016d", nonceSeq.Add(1))
		}
		client := NewHTTPClient(ts.Client(), func(r *http.Request, _ []byte, _ string) error {
			r.Header.Set("X-Peer-ID", "peer-caller")
			r.Header.Set("X-Nonce", n)
			return nil
		}, nil)
		req.Action = action
		res, err := client.SendControl(context.Background(), "node-receiver", ts.URL, "lan", req)
		if err != nil {
			t.Fatalf("SendControl(%s): %v", action, err)
		}
		return res
	}

	// 1. Refusal: control_models is OFF by default (even if see_models is ON).
	allowSee.Store(true)
	res := call(ActionStart, ControlRequest{RequestID: "r1", ProfileID: "profile-alpha"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "not_permitted") {
		t.Fatalf("expected permission refusal, got %+v", res)
	}

	// Enable control_models.
	allowCtrl.Store(true)

	// 2. Refusal: unknown profile.
	res = call(ActionStart, ControlRequest{RequestID: "r2", ProfileID: "does-not-exist"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "unknown_profile") {
		t.Fatalf("expected unknown_profile refusal, got %+v", res)
	}

	// 3. Refusal: caller tries to inject raw binary_path or args (rejected by DisallowUnknownFields).
	badBody, _ := json.Marshal(map[string]any{"request_id": "r-inj", "profile_id": "profile-alpha", "binary_path": "/bin/sh"})
	httpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/lan/v1/models/start", bytes.NewReader(badBody))
	httpReq.Header.Set("X-Peer-ID", "peer-caller")
	httpReq.Header.Set("X-Nonce", fmt.Sprintf("nonce-test-%016d", nonceSeq.Add(1)))
	httpResp, err := ts.Client().Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on injected binary_path, got %d", httpResp.StatusCode)
	}

	// 4. Refusal: model doesn't fit memory (48 GiB > 12 GiB).
	res = call(ActionStart, ControlRequest{RequestID: "r3", ProfileID: "profile-huge"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "does_not_fit_memory") {
		t.Fatalf("expected memory-fit refusal, got %+v", res)
	}

	// 5. Refusal: stopping an externally started model before handover.
	res = call(ActionStop, ControlRequest{RequestID: "r4", ProfileID: "rogue-external-model"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, ExternalStateLabel) {
		t.Fatalf("expected started outside HandySwarm refusal, got %+v", res)
	}

	// 6. Start profile-alpha succeeds.
	res = call(ActionStart, ControlRequest{RequestID: "r5", ProfileID: "profile-alpha"}, "fixed-replay-nonce-0001")
	if res.Status != StatusSucceeded || res.StartedProfile != "profile-alpha" || !lm.IsRunning("profile-alpha") {
		t.Fatalf("expected start success, got %+v", res)
	}

	// 7. Replayed nonce is rejected.
	res = call(ActionStart, ControlRequest{RequestID: "r5-replay", ProfileID: "profile-alpha"}, "fixed-replay-nonce-0001")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "replay_detected") {
		t.Fatalf("expected replay_detected refusal, got %+v", res)
	}

	// 8. Refusal: busy machine (active job) and queued work cannot stop or swap.
	busyActive.Store(1)
	res = call(ActionSwap, ControlRequest{RequestID: "r6", ProfileID: "profile-beta"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "machine_busy") {
		t.Fatalf("expected busy refusal, got %+v", res)
	}
	busyActive.Store(0)
	busyQueued.Store(2)
	res = call(ActionStop, ControlRequest{RequestID: "r7", ProfileID: "profile-alpha"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "machine_busy") {
		t.Fatalf("expected queued refusal, got %+v", res)
	}
	busyQueued.Store(0)

	// 9. Rollback: swap profile-alpha -> profile-broken (fails health check);
	// profile-alpha MUST be automatically restarted and status == rolled_back.
	res = call(ActionSwap, ControlRequest{RequestID: "r8", ProfileID: "profile-broken"}, "")
	if res.Status != StatusRolledBack || !lm.IsRunning("profile-alpha") || len(res.RolledBackProfiles) != 1 || res.RolledBackProfiles[0] != "profile-alpha" {
		t.Fatalf("expected rollback restoring profile-alpha, got %+v (running=%v)", res, lm.IsRunning("profile-alpha"))
	}

	// 10. Clean swap: profile-alpha -> profile-beta succeeds.
	res = call(ActionSwap, ControlRequest{RequestID: "r9", ProfileID: "profile-beta"}, "")
	if res.Status != StatusSucceeded || !lm.IsRunning("profile-beta") || lm.IsRunning("profile-alpha") {
		t.Fatalf("expected clean swap to profile-beta, got %+v", res)
	}

	// 11. Unpair during an in-flight request cancels it immediately and revokes access.
	var unpairRes ControlResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		unpairRes = call(ActionSwap, ControlRequest{RequestID: "r10-unpair", ProfileID: "profile-slow"}, "")
	}()
	time.Sleep(300 * time.Millisecond)
	allowCtrl.Store(false)
	srv.CancelAllForCaller("peer-caller")
	<-done
	if unpairRes.Status == StatusSucceeded {
		t.Fatalf("expected unpair mid-request to abort/rollback, got %+v", unpairRes)
	}
	// Subsequent request from unpaired peer is immediately refused.
	res = call(ActionStop, ControlRequest{RequestID: "r11", ProfileID: "profile-beta"}, "")
	if res.Status != StatusRefused || !strings.Contains(res.Reason, "not_permitted") {
		t.Fatalf("expected post-unpair refusal, got %+v", res)
	}

	// Verify audit trail recorded every action without leaking paths or args.
	audit := srv.AuditRecords()
	if len(audit) < 8 {
		t.Fatalf("expected audit records, got %d", len(audit))
	}
	rawAudit, _ := json.Marshal(audit)
	if strings.Contains(string(rawAudit), stub) {
		t.Fatalf("audit log leaked binary/script path!")
	}
}

func TestTaskDrivenSwapPlanner_WeighsLoadVsWaitAndSelectsFittingMachine(t *testing.T) {
	const GiB = int64(1024 * 1024 * 1024)
	candidates := []PeerCandidate{
		{
			MachineID:   "m-busy",
			Label:       "Busy Rig",
			Transport:   "lan",
			CanControl:  true,
			CanSendJobs: true,
			Online:      true,
			Inventory: InventoryView{
				MachineID:          "m-busy",
				BusyJobs:           1,
				TotalVRAMBytes:     24 * GiB,
				AvailableVRAMBytes: 12 * GiB,
				Profiles: []ProfileSummary{
					{WorkerID: "coder-14b", ModelID: "coder-14b", Running: true, EstimatedVRAMBytes: 10 * GiB, EstimatedLoadSec: 12},
				},
			},
		},
		{
			MachineID:   "m-small",
			Label:       "Tiny Rig",
			Transport:   "lan",
			CanControl:  true,
			CanSendJobs: true,
			Online:      true,
			Inventory: InventoryView{
				MachineID:          "m-small",
				TotalVRAMBytes:     6 * GiB,
				AvailableVRAMBytes: 6 * GiB,
				Profiles: []ProfileSummary{
					{WorkerID: "coder-14b", ModelID: "coder-14b", EstimatedVRAMBytes: 10 * GiB, EstimatedLoadSec: 5},
				},
			},
		},
		{
			MachineID:   "m-idle",
			Label:       "Idle Spare",
			Transport:   "lan",
			CanControl:  true,
			CanSendJobs: true,
			Online:      true,
			Inventory: InventoryView{
				MachineID:          "m-idle",
				TotalVRAMBytes:     16 * GiB,
				AvailableVRAMBytes: 6 * GiB,
				Profiles: []ProfileSummary{
					{WorkerID: "chat-7b", ModelID: "chat-7b", Running: true, EstimatedVRAMBytes: 6 * GiB, EstimatedLoadSec: 6},
					{WorkerID: "coder-14b", ModelID: "coder-14b", Running: false, EstimatedVRAMBytes: 10 * GiB, EstimatedLoadSec: 14},
				},
			},
		},
	}

	// Wait (10s) is faster than load (14s) -> choose waiting, don't swap.
	waitDec := PlanTaskDrivenSwap("coder-14b", candidates, 10)
	if waitDec.ShouldSwap || !strings.Contains(waitDec.Reason, "wait_faster_than_swap") {
		t.Fatalf("expected wait decision, got %+v", waitDec)
	}

	// Wait (45s) is slower than load (14s) -> swap chat-7b -> coder-14b on Idle Spare (freed 6 GiB + 6 GiB = 12 GiB >= 10 GiB).
	swapDec := PlanTaskDrivenSwap("coder-14b", candidates, 45)
	if !swapDec.ShouldSwap || swapDec.TargetMachineID != "m-idle" || swapDec.ProfileID != "coder-14b" || len(swapDec.StopProfileIDs) != 1 || swapDec.StopProfileIDs[0] != "chat-7b" {
		t.Fatalf("expected swap on m-idle, got %+v", swapDec)
	}
}
