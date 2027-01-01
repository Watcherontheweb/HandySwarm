package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/swarmoverview"
	"skeinworks/shim/internal/node/turn"
)

func overviewGet(sw *swarmWiring, principal, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, swarmOverviewPath, nil)
	if principal != "" {
		req = req.WithContext(withGUIBridgePrincipal(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	sw.ServeHTTP(rec, req)
	return rec
}

func decodeOverview(t *testing.T, rec *httptest.ResponseRecorder) swarmoverview.Overview {
	t.Helper()
	var o swarmoverview.Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &o); err != nil {
		t.Fatalf("decode: %v %s", err, rec.Body.String())
	}
	return o
}

func TestSwarmOverview_AuthAndSingleNode(t *testing.T) {
	sw := newSwarmTestHandler(t)
	if rec := overviewGet(sw, "", http.MethodGet); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d %s", rec.Code, rec.Body.String())
	}
	if rec := overviewGet(sw, "adult-1", http.MethodPost); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post = %d", rec.Code)
	}
	rec := overviewGet(sw, "adult-1", http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}
	o := decodeOverview(t, rec)
	if len(o.Machines) != 1 || !o.Machines[0].Local || o.Machines[0].Connection != "online" {
		t.Fatalf("overview = %+v", o)
	}
	if o.Machines[0].Workload != "idle" {
		t.Fatalf("workload = %s", o.Machines[0].Workload)
	}
}

func TestSwarmOverview_PeersBenchTrainingQueue(t *testing.T) {
	sw := newSwarmTestHandler(t)
	st := g89State()
	st.Nodes["peer-node-a"] = &fold.Node{Key: "00"}
	st.Nodes["peer-node-q"] = &fold.Node{Key: "00", Status: fold.NodeQuarantined}
	sw.state = func() *fold.State { return st }

	models, err := openModelWiring(modelConfig{Dir: t.TempDir(), State: sw.state, Sess: &mwFakeSession{principals: map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	models.machines = []inventory.Record{{V: 1, Node: "peer-node-b", Label: "model-host-2", GPUClass: "test-gpu"}}
	bench, err := openBenchWiring(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bench.running = true
	q := turn.NewQueue()
	if err := q.Add(turn.Request{ID: "turn-1", Conversation: "conv-1", IdempotencyKey: "k1"}); err != nil {
		t.Fatal(err)
	}
	p := &nodeProc{
		models:    models,
		bench:     bench,
		turns:     &turnWiring{socket: "test-socket", queue: q},
		household: &householdWiring{nodeID: "local-node-1", peers: map[string]householdPeerRecord{"peer-node-c": {NodeID: "peer-node-c", Addr: "192.0.2.30:9100"}}},
	}
	sw.proc = p

	o := decodeOverview(t, overviewGet(sw, "owner-1", http.MethodGet))
	if len(o.Machines) != 5 {
		t.Fatalf("machines = %d %+v", len(o.Machines), o.Machines)
	}
	l := o.Machines[0]
	if l.NodeID != "local-node-1" || !l.Local {
		t.Fatalf("local = %+v", l)
	}
	if l.Workload != "benchmarking" || l.Model.Kind != "benchmark" {
		t.Fatalf("bench state = %+v", l)
	}
	if !l.Queue.Known || l.Queue.Count < 1 || l.Queue.Items[0].ID != "turn-1" {
		t.Fatalf("queue = %+v", l.Queue)
	}
	ids := map[string]swarmoverview.Machine{}
	for _, m := range o.Machines[1:] {
		ids[m.NodeID] = m
		if m.Connection != "unknown" || m.Queue.Known {
			t.Fatalf("remote fabricated: %+v", m)
		}
	}
	if _, ok := ids["peer-node-a"]; !ok {
		t.Fatal("enrolled peer missing")
	}
	if b, ok := ids["peer-node-b"]; !ok || b.Label != "model-host-2" {
		t.Fatalf("inventory peer missing: %+v", b)
	}
	if c, ok := ids["peer-node-c"]; !ok || !c.Registered {
		t.Fatalf("registered peer missing: %+v", c)
	}
	if strings.Contains(rec0(t, sw), "192.0.2.30") {
		t.Fatal("peer address leaked into overview")
	}
	if _, ok := ids["peer-node-q"]; ok {
		// Quarantined nodes may be listed, but must carry their status.
		if ids["peer-node-q"].NodeStatus != fold.NodeQuarantined {
			t.Fatalf("quarantined = %+v", ids["peer-node-q"])
		}
	}
}

func rec0(t *testing.T, sw *swarmWiring) string {
	t.Helper()
	return overviewGet(sw, "owner-1", http.MethodGet).Body.String()
}

func TestSwarmOverview_DoesNotDuplicateLocalNodeFromFoldNodes(t *testing.T) {
	pubLocal, privLocal, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPeer, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localHex := hex.EncodeToString(pubLocal)
	peerHex := hex.EncodeToString(pubPeer)
	localID := keystore.NodeID(pubLocal)
	peerID := keystore.NodeID(pubPeer)

	st := &fold.State{
		Nodes: map[string]*fold.Node{
			localHex: {Key: localHex},
			peerHex:  {Key: peerHex},
		},
	}
	sw := &swarmWiring{
		state: func() *fold.State { return st },
		proc:  &nodeProc{nodeKey: privLocal},
	}
	ov := sw.swarmOverview(httptest.NewRequest(http.MethodGet, swarmOverviewPath, nil))
	if ov.Summary.Machines != 2 {
		t.Fatalf("Summary.Machines = %d, want 2 (1 local + 1 peer, no phantom duplicate): %+v", ov.Summary.Machines, ov.Machines)
	}
	var sawLocal, sawPeer bool
	for _, m := range ov.Machines {
		if m.NodeID == localHex {
			t.Fatalf("local pubkey %s leaked as phantom peer", localHex)
		}
		if m.NodeID == localID && m.Local {
			sawLocal = true
		}
		if m.NodeID == peerID && !m.Local {
			sawPeer = true
		}
	}
	if !sawLocal || !sawPeer {
		t.Fatalf("expected sawLocal=%v sawPeer=%v, machines=%+v", sawLocal, sawPeer, ov.Machines)
	}
}

func TestSwarmOverview_LivePeerHeartbeatOnlineToOfflineAndAuthFailClosed(t *testing.T) {
	// Remote peer node running handlePeerNodeStatus with a live queued turn.
	remoteSW := newSwarmTestHandler(t)
	rq := turn.NewQueue()
	if err := rq.Add(turn.Request{ID: "remote-t1", Conversation: "conv-r", IdempotencyKey: "rk1"}); err != nil {
		t.Fatal(err)
	}
	remoteSW.proc = &nodeProc{
		turns:     &turnWiring{socket: "remote-sock", queue: rq},
		household: &householdWiring{nodeID: "peer-live-1"},
	}
	remoteSrv := httptest.NewServer(http.HandlerFunc(remoteSW.handlePeerNodeStatus))
	defer remoteSrv.Close()

	// Local node with peer-live-1 registered at remoteSrv's loopback address.
	localSW := newSwarmTestHandler(t)
	localSW.peerProbeClient = func(peerNodeID string) (*http.Client, error) {
		return remoteSrv.Client(), nil
	}
	localSW.proc = &nodeProc{
		household: &householdWiring{
			nodeID: "local-node-1",
			peers: map[string]householdPeerRecord{
				"peer-live-1": {NodeID: "peer-live-1", Addr: strings.TrimPrefix(remoteSrv.URL, "http://")},
			},
		},
	}

	// 1. Live online probe: peer reports online, busy, 1 queued item, and never leaks raw address.
	rec1 := overviewGet(localSW, "owner-1", http.MethodGet)
	if rec1.Code != http.StatusOK {
		t.Fatalf("overview online = %d %s", rec1.Code, rec1.Body.String())
	}
	if strings.Contains(rec1.Body.String(), strings.TrimPrefix(remoteSrv.URL, "http://")) {
		t.Fatal("raw peer address leaked into overview response")
	}
	o1 := decodeOverview(t, rec1)
	if len(o1.Machines) != 2 {
		t.Fatalf("machines = %d", len(o1.Machines))
	}
	peer1 := o1.Machines[1]
	if peer1.NodeID != "peer-live-1" || peer1.Connection != swarmoverview.ConnOnline || peer1.Workload != swarmoverview.WorkBusy {
		t.Fatalf("peer online = %+v", peer1)
	}
	if !peer1.Queue.Known || peer1.Queue.Count != 1 || peer1.LastSeenMs == nil {
		t.Fatalf("peer online queue/last_seen = %+v", peer1)
	}
	lastSeenOnline := *peer1.LastSeenMs

	// 2. Peer goes offline: next overview transitions to offline while preserving last_seen_ms.
	remoteSrv.Close()
	rec2 := overviewGet(localSW, "owner-1", http.MethodGet)
	if rec2.Code != http.StatusOK {
		t.Fatalf("overview offline = %d %s", rec2.Code, rec2.Body.String())
	}
	o2 := decodeOverview(t, rec2)
	peer2 := o2.Machines[1]
	if peer2.Connection != swarmoverview.ConnOffline {
		t.Fatalf("peer offline connection = %q, want offline", peer2.Connection)
	}
	if peer2.LastSeenMs == nil || *peer2.LastSeenMs != lastSeenOnline {
		t.Fatalf("peer offline last_seen = %v, want %d", peer2.LastSeenMs, lastSeenOnline)
	}
	if o2.Summary.Offline != 1 || o2.Summary.Online != 1 {
		t.Fatalf("summary offline = %+v", o2.Summary)
	}

	// 3. Unauthenticated caller to /sync/v1/node/status on PeerHandler fails closed with 403.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st := g89State()
	st.Household = "hh-test"
	st.Nodes[hex.EncodeToString(pub)] = &fold.Node{Key: hex.EncodeToString(pub)}
	hw, err := openHouseholdWiring(householdConfig{
		Dir:     t.TempDir(),
		NodeID:  keystore.NodeID(pub),
		NodeKey: priv,
		State:   func() *fold.State { return st },
		Whois:   hhTestWhois{def: "ts-peer-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hw.SetNodeStatusHandler(http.HandlerFunc(remoteSW.handlePeerNodeStatus))
	unauthRec := httptest.NewRecorder()
	hw.PeerHandler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, peerNodeStatusPath, nil))
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated %s = %d, want 403", peerNodeStatusPath, unauthRec.Code)
	}
}

func TestSwarmOverview_HidesBrowserDevicePlaceholder(t *testing.T) {
	pubLocal, privLocal, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localHex := hex.EncodeToString(pubLocal)
	st := &fold.State{
		Nodes: map[string]*fold.Node{
			localHex:               {Key: localHex},
			"dev-fcb63f2980945358": {Key: "dev-fcb63f2980945358"},
		},
	}
	sw := &swarmWiring{
		state: func() *fold.State { return st },
		proc:  &nodeProc{nodeKey: privLocal},
	}
	ov := sw.swarmOverview(httptest.NewRequest(http.MethodGet, swarmOverviewPath, nil))
	for _, m := range ov.Machines {
		if strings.HasPrefix(m.NodeID, "dev-") || m.Label == "Peer node" {
			t.Fatalf("browser device placeholder shown as swarm computer: %+v", m)
		}
	}
	if len(ov.Machines) != 1 || !ov.Machines[0].Local {
		t.Fatalf("machines = %+v, want only the local computer", ov.Machines)
	}
}
