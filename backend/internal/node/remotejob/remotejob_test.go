package remotejob

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/policy"
)

// TestDynamicLifecycle_JoinLeaveOfflineModelChange uses made-up machines and
// models to verify dynamic join, unpair/leave, offline failover, and model
// changes without restart or config edits.
func TestDynamicLifecycle_JoinLeaveOfflineModelChange(t *testing.T) {
	var mu sync.RWMutex
	localID := "node-local-alpha"
	peerAID := "node-peer-bravo"
	peerBID := "node-peer-charlie"

	// Start with only local machine.
	candidates := []placement.Candidate{
		{NodeID: localID, Label: "model-host-1", Live: inventory.StateIdle, FreeSlots: 1, Local: true, ModelsVisible: true, AcceptsRemoteJobs: true, Models: []string{"alpha-7b"}, ContextTokens: 32768},
	}

	localSrv := NewServer(ServerConfig{
		MachineID:    localID,
		MachineLabel: "model-host-1",
		PolicyFor:    func(string) ReceiverPolicy { return ReceiverPolicy{AcceptRemoteJobs: true, MaxConcurrent: 2} },
		Execute: func(ctx context.Context, u Unit) (ExecOutput, error) {
			return ExecOutput{Output: "local-ok:" + u.RequiredModel, Model: u.RequiredModel, ModelFamily: placement.InferModelFamily(u.RequiredModel)}, nil
		},
	})

	peerAPolicy := PeerPolicyStore{Peers: map[string]PeerPermission{localID: {SendJobs: true, SeeModels: true}}, MaxConcurrent: 1}
	var peerACalls atomic.Int32
	peerASrv := NewServer(ServerConfig{
		MachineID:    peerAID,
		MachineLabel: "model-host-2",
		PolicyFor:    func(peer string) ReceiverPolicy { mu.RLock(); defer mu.RUnlock(); return peerAPolicy.ForPeer(peer) },
		Execute: func(ctx context.Context, u Unit) (ExecOutput, error) {
			peerACalls.Add(1)
			return ExecOutput{Output: "peerA-ok:" + u.RequiredModel, Model: u.RequiredModel, ModelFamily: "family-b"}, nil
		},
	})
	peerAHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerASrv.ServeSubpath(w, r, localID, strings.TrimPrefix(r.URL.Path, "/lan/v1/jobs"))
	}))
	defer peerAHTTP.Close()

	peerBPolicy := PeerPolicyStore{Peers: map[string]PeerPermission{localID: {SendJobs: true, SeeModels: true}}, MaxConcurrent: 1}
	peerBSrv := NewServer(ServerConfig{
		MachineID:    peerBID,
		MachineLabel: "model-host-3",
		PolicyFor:    func(peer string) ReceiverPolicy { mu.RLock(); defer mu.RUnlock(); return peerBPolicy.ForPeer(peer) },
		Execute: func(ctx context.Context, u Unit) (ExecOutput, error) {
			return ExecOutput{Output: "peerB-ok:" + u.RequiredModel, Model: u.RequiredModel, ModelFamily: "qwen"}, nil
		},
	})
	peerBHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerBSrv.ServeSubpath(w, r, localID, strings.TrimPrefix(r.URL.Path, "/lan/v1/jobs"))
	}))
	defer peerBHTTP.Close()

	client := NewHTTPClient(HTTPClientConfig{
		LocalNodeID: localID,
		LocalServer: localSrv,
		DoPeer: func(ctx context.Context, target Target, method, subpath string, body []byte) (*http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, method, target.Endpoint+"/lan/v1/jobs"+subpath, bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			return http.DefaultClient.Do(req)
		},
	})

	disp := NewPlacedDispatcher(DispatcherConfig{
		Client: client,
		Candidates: func(context.Context) []placement.Candidate {
			mu.RLock()
			defer mu.RUnlock()
			out := make([]placement.Candidate, len(candidates))
			copy(out, candidates)
			return out
		},
		Policy:       func() policy.Settings { return policy.Settings{} },
		PollInterval: 10 * time.Millisecond,
	})

	// 1) Before any peer joins: local fallback handles the job.
	res, err := disp.RunPlaced(context.Background(), Unit{Prompt: "review 1", CallerPrincipal: "owner-1", CallerRole: "owner"})
	if err != nil || res.MachineID != localID {
		t.Fatalf("expected local fallback, got machine=%q err=%v", res.MachineID, err)
	}

	// 2) Peer A joins dynamically with model bravo-8b (remote preferred over local).
	mu.Lock()
	candidates = append(candidates, placement.Candidate{
		NodeID: peerAID, Label: "model-host-2", Endpoint: peerAHTTP.URL, Transport: "lanpeer",
		Live: inventory.StateIdle, FreeSlots: 1, ModelsVisible: true, AcceptsRemoteJobs: true,
		Models: []string{"bravo-8b"}, ContextTokens: 65536,
	})
	mu.Unlock()
	res, err = disp.RunPlaced(context.Background(), Unit{Prompt: "review 2", CallerPrincipal: "owner-1", CallerRole: "owner"})
	if err != nil || res.MachineID != peerAID || res.Output != "peerA-ok:bravo-8b" {
		t.Fatalf("expected peer A, got machine=%q out=%q err=%v", res.MachineID, res.Output, err)
	}

	// 3) Model change on Peer A without restart: bravo-8b -> bravo-14b.
	mu.Lock()
	candidates[1].Models = []string{"bravo-14b"}
	mu.Unlock()
	res, err = disp.RunPlaced(context.Background(), Unit{Prompt: "review 3", RequiredModel: "bravo-14b", CallerPrincipal: "owner-1", CallerRole: "owner"})
	if err != nil || res.MachineID != peerAID || res.Model != "bravo-14b" {
		t.Fatalf("expected updated model on peer A, got machine=%q model=%q err=%v", res.MachineID, res.Model, err)
	}

	// 4) Peer B joins, then Peer A goes offline (closed server) -> failover to Peer B.
	mu.Lock()
	candidates = append(candidates, placement.Candidate{
		NodeID: peerBID, Label: "model-host-3", Endpoint: peerBHTTP.URL, Transport: "lanpeer",
		Live: inventory.StateIdle, FreeSlots: 1, ModelsVisible: true, AcceptsRemoteJobs: true,
		Models: []string{"bravo-14b"}, ContextTokens: 65536,
	})
	mu.Unlock()
	peerAHTTP.Close()
	res, err = disp.RunPlaced(context.Background(), Unit{Prompt: "review 4", RequiredModel: "bravo-14b", CallerPrincipal: "owner-1", CallerRole: "owner"})
	if err != nil || res.MachineID != peerBID {
		t.Fatalf("expected failover to peer B when peer A offline, got machine=%q err=%v", res.MachineID, err)
	}

	// 5) Unpair Peer B: receiver removes permissions immediately and refuses further work; dispatcher falls back to local.
	mu.Lock()
	delete(peerBPolicy.Peers, localID)
	peerBSrv.CancelAllForCaller(localID)
	mu.Unlock()
	if _, _, reason, err := peerBSrv.Start(localID, Unit{Prompt: "after unpair"}); !errors.Is(err, ErrNotAccepted) || reason != "peer_not_permitted_to_send_jobs" {
		t.Fatalf("expected immediate refusal after unpair, got reason=%q err=%v", reason, err)
	}
	res, err = disp.RunPlaced(context.Background(), Unit{Prompt: "review 5", CallerPrincipal: "owner-1", CallerRole: "owner"})
	if err != nil || res.MachineID != localID {
		t.Fatalf("expected fallback to local after peers unavailable/unpaired, got machine=%q err=%v", res.MachineID, err)
	}
}

func TestSecurityLimitsPermissionsReplayIdempotencyCancelAndAudit(t *testing.T) {
	peer := "peer-sender-1"
	store := PeerPolicyStore{
		Peers:         map[string]PeerPermission{peer: {SendJobs: false, SeeModels: false}},
		AllowedModels: []string{"allowed-model"},
		MaxPromptBytes: 64,
		MaxFileBytes:   64,
		MaxConcurrent:  1,
	}
	var mu sync.RWMutex
	blockCh := make(chan struct{})
	var execCount atomic.Int32
	srv := NewServer(ServerConfig{
		MachineID:    "receiver-1",
		MachineLabel: "model-host-9",
		PolicyFor:    func(p string) ReceiverPolicy { mu.RLock(); defer mu.RUnlock(); return store.ForPeer(p) },
		Execute: func(ctx context.Context, u Unit) (ExecOutput, error) {
			execCount.Add(1)
			select {
			case <-ctx.Done():
				return ExecOutput{}, ctx.Err()
			case <-blockCh:
				return ExecOutput{Output: "done", Model: u.RequiredModel}, nil
			}
		},
	})

	// Default off: rejected.
	if _, code, reason, err := srv.Start(peer, Unit{Prompt: "secret prompt text", RequiredModel: "allowed-model"}); !errors.Is(err, ErrNotAccepted) || code != http.StatusForbidden || reason != "peer_not_permitted_to_send_jobs" {
		t.Fatalf("expected ErrNotAccepted, got code=%d reason=%q err=%v", code, reason, err)
	}

	// Enable SendJobs for this peer.
	mu.Lock()
	store.Peers[peer] = PeerPermission{SendJobs: true, SeeModels: true}
	mu.Unlock()

	// Minor caller rejected.
	if _, code, _, err := srv.Start(peer, Unit{Prompt: "hi", RequiredModel: "allowed-model", CallerRole: "minor"}); !errors.Is(err, ErrMinorForbidden) || code != http.StatusForbidden {
		t.Fatalf("expected ErrMinorForbidden, got code=%d err=%v", code, err)
	}

	// Disallowed model rejected.
	if _, code, _, err := srv.Start(peer, Unit{Prompt: "hi", RequiredModel: "other-model"}); !errors.Is(err, ErrModelNotAllowed) || code != http.StatusForbidden {
		t.Fatalf("expected ErrModelNotAllowed, got code=%d err=%v", code, err)
	}

	// Oversized prompt rejected.
	if _, code, _, err := srv.Start(peer, Unit{Prompt: strings.Repeat("x", 100), RequiredModel: "allowed-model"}); !errors.Is(err, ErrLimitExceeded) || code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected ErrLimitExceeded, got code=%d err=%v", code, err)
	}

	// Start job 1 + idempotent duplicate never runs twice.
	sv1, _, _, err := srv.Start(peer, Unit{JobID: "idem-1", Prompt: "hello", RequiredModel: "allowed-model"})
	if err != nil {
		t.Fatalf("start 1 failed: %v", err)
	}
	sv1Dup, _, _, err := srv.Start(peer, Unit{JobID: "idem-1", Prompt: "hello", RequiredModel: "allowed-model"})
	if err != nil || sv1Dup.JobID != sv1.JobID {
		t.Fatalf("duplicate idempotency failed: %v", err)
	}

	// Concurrency limit = 1 rejects second distinct job.
	if _, code, _, err := srv.Start(peer, Unit{JobID: "job-2", Prompt: "hello", RequiredModel: "allowed-model"}); !errors.Is(err, ErrBusy) || code != http.StatusTooManyRequests {
		t.Fatalf("expected ErrBusy, got code=%d err=%v", code, err)
	}

	// Cancel stops in-flight job cleanly.
	svCancel, err := srv.Cancel(peer, "idem-1")
	if err != nil || svCancel.Status != StatusCancelled {
		t.Fatalf("cancel failed: status=%s err=%v", svCancel.Status, err)
	}
	if execCount.Load() > 1 {
		t.Fatalf("idempotent job ran more than once: %d", execCount.Load())
	}

	// Replay nonce guard rejects duplicate nonce.
	ng := NewNonceGuard(time.Minute)
	now := time.Now()
	if !ng.CheckAndRemember(peer, "0123456789abcdef0123", now) {
		t.Fatalf("first nonce should pass")
	}
	if ng.CheckAndRemember(peer, "0123456789abcdef0123", now) {
		t.Fatalf("replayed nonce should be rejected")
	}

	// Audit log records metadata and NEVER contains prompt contents.
	close(blockCh)
	for _, rec := range srv.AuditLog() {
		if strings.Contains(rec.Reason, "secret prompt text") {
			t.Fatalf("audit log leaked prompt text")
		}
	}
}

func TestSeeModelsOffRefusesGuessingAndJunkOutputFailsOver(t *testing.T) {
	localID := "node-local"
	peerHidden := "node-hidden"
	peerJunk := "node-junk"
	peerGood := "node-good"

	junkSrv := NewServer(ServerConfig{
		MachineID: peerJunk, MachineLabel: "model-host-2",
		PolicyFor: func(string) ReceiverPolicy { return ReceiverPolicy{AcceptRemoteJobs: true} },
		Execute:   func(context.Context, Unit) (ExecOutput, error) { return ExecOutput{Output: "   ", Model: "m1"}, nil },
	})
	goodSrv := NewServer(ServerConfig{
		MachineID: peerGood, MachineLabel: "model-host-3",
		PolicyFor: func(string) ReceiverPolicy { return ReceiverPolicy{AcceptRemoteJobs: true} },
		Execute:   func(context.Context, Unit) (ExecOutput, error) { return ExecOutput{Output: "valid review", Model: "m1"}, nil },
	})
	srvs := map[string]*Server{peerJunk: junkSrv, peerGood: goodSrv}
	client := NewHTTPClient(HTTPClientConfig{
		LocalNodeID: localID,
		DoPeer: func(ctx context.Context, target Target, method, subpath string, body []byte) (*http.Response, error) {
			srv := srvs[target.MachineID]
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(method, "/lan/v1/jobs"+subpath, bytes.NewReader(body))
			srv.ServeSubpath(rec, req, localID, strings.SplitN(subpath, "?", 2)[0])
			return rec.Result(), nil
		},
	})
	disp := NewPlacedDispatcher(DispatcherConfig{
		Client: client,
		Candidates: func(context.Context) []placement.Candidate {
			return []placement.Candidate{
				// Hidden models peer must NOT be used even if AcceptsRemoteJobs were true.
				{NodeID: peerHidden, Label: "model-host-1", Live: inventory.StateIdle, FreeSlots: 4, ModelsVisible: false, AcceptsRemoteJobs: true, Models: []string{"m1"}},
				{NodeID: peerJunk, Label: "model-host-2", Live: inventory.StateIdle, FreeSlots: 2, ModelsVisible: true, AcceptsRemoteJobs: true, Models: []string{"m1"}},
				{NodeID: peerGood, Label: "model-host-3", Live: inventory.StateIdle, FreeSlots: 1, ModelsVisible: true, AcceptsRemoteJobs: true, Models: []string{"m1"}},
			}
		},
		PollInterval: 5 * time.Millisecond,
	})
	res, err := disp.RunPlaced(context.Background(), Unit{Prompt: "review code", RequiredModel: "m1"})
	if err != nil || res.MachineID != peerGood || res.Output != "valid review" {
		t.Fatalf("expected failover from junk to good peer, got machine=%q out=%q err=%v", res.MachineID, res.Output, err)
	}
}

func TestNonceGuard_CollisionFreeAndExpiry(t *testing.T) {
	ng := NewNonceGuard(time.Minute)
	t0 := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	// Struct key prevents delimiter ambiguity even if peerID contains colons.
	if !ng.CheckAndRemember("a:b", "0123456789abcdef0", t0) {
		t.Fatalf("first (a:b, nonce) should pass")
	}
	if !ng.CheckAndRemember("a", "b:0123456789abcdef0", t0) {
		t.Fatalf("distinct (a, b:nonce) must not collide with (a:b, nonce)")
	}
	if ng.CheckAndRemember("a:b", "0123456789abcdef0", t0.Add(30*time.Second)) {
		t.Fatalf("replay within TTL must be rejected")
	}
	// Expired entries are pruned and no longer block.
	if !ng.CheckAndRemember("a:b", "0123456789abcdef0", t0.Add(time.Minute)) {
		t.Fatalf("nonce should be pruned at TTL expiry")
	}
}
