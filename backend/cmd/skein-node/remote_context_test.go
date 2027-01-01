package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/placement"
	"skeinworks/shim/internal/node/remotejob"
	"skeinworks/shim/internal/node/swarmoverview"
)

func fakeLlamaPropsAndModels(t *testing.T, modelID string, slots, nctx int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/props":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_slots":                 slots,
				"default_generation_settings": map[string]any{"n_ctx": nctx},
			})
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": modelID}},
			})
		case "/slots":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 0, "is_processing": false}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLANPeerReportsRealContextAndChatBudgetUsesIt(t *testing.T) {
	llama := fakeLlamaPropsAndModels(t, "remote-coder-14b", 1, 65536)

	_, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	engStore, err := engines.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sel := engines.IDLlamaCpp
	if _, err := engStore.Update(engines.Patch{
		Selected:  &sel,
		Endpoints: map[string]string{engines.IDLlamaCpp: llama.URL},
	}); err != nil {
		t.Fatal(err)
	}

	procA := &nodeProc{nodeKey: privA}
	procB := &nodeProc{
		nodeKey: privB,
		models:  &modelWiring{engineStore: engStore},
	}
	procB.swarm = &swarmWiring{proc: procB}
	procB.remoteJobs = &remoteJobWiring{
		proc:   procB,
		server: remotejob.NewServer(remotejob.ServerConfig{MachineID: "peer-b", MachineLabel: "peer-b"}),
		policyStore: remotejob.PeerPolicyStore{
			MaxConcurrent:  2,
			MaxWallSeconds: 600,
			Peers:          map[string]remotejob.PeerPermission{},
		},
	}

	mgrA := newLANPeerManager(t.TempDir(), procA, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), procB, true)
	defer mgrB.Close()
	procA.lanPeer = mgrA
	procB.lanPeer = mgrB

	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()

	rec, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode)
	if err != nil {
		t.Fatalf("PairWith failed: %v", err)
	}
	// Grant A permission to see B's models and send jobs.
	procB.remoteJobs.policyStore.Peers[mgrA.nodeID] = remotejob.PeerPermission{SeeModels: true, SendJobs: true}

	st, err := mgrA.ProbePeer(context.Background(), rec)
	if err != nil {
		t.Fatalf("ProbePeer failed: %v", err)
	}
	if st.ContextTokens != 65536 || st.OutputReservation != 8192 {
		t.Fatalf("peer status reported context=%d out=%d, want 65536/8192", st.ContextTokens, st.OutputReservation)
	}

	// BestPeerContextBudget returns the remote peer's real context for chat bots.
	b, ok := mgrA.BestPeerContextBudget(context.Background(), "auto")
	if !ok || !b.Known || b.Window != 65536 || b.OutputReservation != 8192 {
		t.Fatalf("BestPeerContextBudget = %+v (ok=%v), want 65536/8192", b, ok)
	}

	// Splitter workers built from remote candidates carry real context and fallback for older nodes.
	ws := candidatesToSwarmWorkers([]placement.Candidate{
		{
			Label:             "peer-modern",
			NodeID:            "node-modern",
			Live:              inventory.StateIdle,
			FreeSlots:         1,
			Models:            []string{"remote-coder-14b"},
			AcceptsRemoteJobs: true,
			ModelsVisible:     true,
			ContextTokens:     st.ContextTokens,
			OutputReservation: st.OutputReservation,
		},
		{
			Label:             "peer-legacy",
			NodeID:            "node-legacy",
			Live:              inventory.StateIdle,
			FreeSlots:         1,
			Models:            []string{"old-model-7b"},
			AcceptsRemoteJobs: true,
			ModelsVisible:     true,
		},
	})
	if len(ws) != 2 {
		t.Fatalf("got %d workers, want 2", len(ws))
	}
	if ws[0].NCtx != 65536 || ws[0].OutputReservation != 8192 {
		t.Fatalf("modern remote worker = %d/%d, want 65536/8192", ws[0].NCtx, ws[0].OutputReservation)
	}
	if ws[1].NCtx != 16384 || ws[1].OutputReservation != 2048 {
		t.Fatalf("legacy remote worker = %d/%d, want 16384/2048 fallback", ws[1].NCtx, ws[1].OutputReservation)
	}
}

func TestPeerStatusBackwardCompatAndHeartbeatPropagation(t *testing.T) {
	// Older node omitting context_tokens / output_reservation decodes cleanly.
	oldJSON := []byte("{\"node_id\":\"old-node\",\"connection\":\"online\",\"workload\":\"idle\",\"model\":{\"kind\":\"model\",\"name\":\"m1\",\"models\":[\"m1\"],\"source\":\"engine_probe\"}}")
	var lp lanStatusPayload
	if err := json.Unmarshal(oldJSON, &lp); err != nil {
		t.Fatalf("unmarshal legacy lanStatusPayload: %v", err)
	}
	if lp.ContextTokens != 0 || lp.OutputReservation != 0 {
		t.Fatalf("expected 0/0 for legacy payload, got %d/%d", lp.ContextTokens, lp.OutputReservation)
	}

	// Modern peer heartbeat propagates context_tokens and output_reservation into overview Machine.
	ov := swarmoverview.Build(1000, swarmoverview.LocalNode{
		NodeID:            "local-1",
		ContextTokens:     188416,
		OutputReservation: 16384,
	}, []swarmoverview.PeerNode{
		{
			NodeID: "peer-2",
			Heartbeat: &swarmoverview.PeerHeartbeat{
				Status:            swarmoverview.ConnOnline,
				ObservedMs:        1000,
				ContextTokens:     131072,
				OutputReservation: 16384,
			},
		},
	})
	if len(ov.Machines) != 2 {
		t.Fatalf("got %d machines, want 2", len(ov.Machines))
	}
	if ov.Machines[0].ContextTokens != 188416 || ov.Machines[0].OutputReservation != 16384 {
		t.Fatalf("local overview context = %d/%d, want 188416/16384", ov.Machines[0].ContextTokens, ov.Machines[0].OutputReservation)
	}
	if ov.Machines[1].ContextTokens != 131072 || ov.Machines[1].OutputReservation != 16384 {
		t.Fatalf("peer overview context = %d/%d, want 131072/16384", ov.Machines[1].ContextTokens, ov.Machines[1].OutputReservation)
	}
}
