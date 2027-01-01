package swarmoverview

import "testing"

func find(t *testing.T, o Overview, id string) Machine {
	t.Helper()
	for _, m := range o.Machines {
		if m.NodeID == id {
			return m
		}
	}
	t.Fatalf("machine %q not in overview", id)
	return Machine{}
}

func TestBuildSingleNodeIdle(t *testing.T) {
	o := Build(1000, LocalNode{NodeID: "local-a", EnginesProbed: true}, nil)
	if len(o.Machines) != 1 || !o.Machines[0].Local {
		t.Fatalf("machines = %+v", o.Machines)
	}
	m := o.Machines[0]
	if m.Connection != ConnOnline || m.Workload != WorkIdle || m.Activity != "Idle" {
		t.Fatalf("local = %+v", m)
	}
	if m.LastSeenMs == nil || *m.LastSeenMs != 1000 {
		t.Fatalf("last seen = %v", m.LastSeenMs)
	}
	if !m.Queue.Known || m.Queue.Count != 0 || m.Queue.Items == nil {
		t.Fatalf("queue = %+v", m.Queue)
	}
	if o.Summary.Machines != 1 || o.Summary.Online != 1 || o.Summary.Idle != 1 {
		t.Fatalf("summary = %+v", o.Summary)
	}
	if len(o.Notes) != 0 {
		t.Fatalf("notes = %v", o.Notes)
	}
}

func TestBuildEngineModelsAndBusyQueue(t *testing.T) {
	local := LocalNode{
		NodeID:        "local-a",
		EnginesProbed: true,
		Engines: []EngineInfo{
			{ID: "llama.cpp", Name: "llama.cpp", Selected: true, Reachable: true, Models: []string{"model-one"}},
			{ID: "ollama", Name: "Ollama", Reachable: false},
		},
		Turns: TurnQueue{Enabled: true, Pending: []QueuedItem{{Kind: "turn", ID: "t1", Label: "Chat turn waiting"}}},
		Bench: BenchmarkState{Available: true, WaitingBenchmarks: []QueuedItem{{Kind: "benchmark", ID: "model-two", Label: "Benchmark model-two"}}},
	}
	m := Build(5, local, nil).Machines[0]
	if m.Model.Kind != "model" || m.Model.Name != "model-one" || m.Model.Source != "engine_probe" {
		t.Fatalf("model = %+v", m.Model)
	}
	if m.Workload != WorkBusy {
		t.Fatalf("workload = %s", m.Workload)
	}
	if m.Queue.Count != 2 || m.Queue.Items[0].Kind != "turn" || m.Queue.Items[1].Kind != "benchmark" {
		t.Fatalf("queue = %+v", m.Queue)
	}
}

func TestBuildLifecycleModelIdle(t *testing.T) {
	m := Build(5, LocalNode{NodeID: "l", RunningModels: []RunningModel{{WorkerID: "worker-a", State: "running"}, {WorkerID: "worker-b", State: "stopped"}}}, nil).Machines[0]
	if m.Model.Source != "lifecycle" || len(m.Model.Models) != 1 || m.Model.Name != "worker-a" {
		t.Fatalf("model = %+v", m.Model)
	}
	if m.Workload != WorkIdle || m.Activity == "Idle" {
		t.Fatalf("activity = %q %q", m.Workload, m.Activity)
	}
}

func TestBuildBenchmarkAndTraining(t *testing.T) {
	m := Build(5, LocalNode{NodeID: "l", Bench: BenchmarkState{Available: true, Running: true}}, nil).Machines[0]
	if m.Workload != WorkBenchmarking || m.Model.Kind != "benchmark" {
		t.Fatalf("bench = %+v", m)
	}
	o := Build(5, LocalNode{NodeID: "l", Bench: BenchmarkState{Available: true, Running: true}, Training: TrainingState{Available: true, Running: true, Model: "base-model"}}, nil)
	m = o.Machines[0]
	if m.Workload != WorkTraining || m.Model.Name != "base-model" || m.Activity != "Training base-model" {
		t.Fatalf("training = %+v", m)
	}
	if o.Summary.Training != 1 || o.Summary.Benchmarking != 0 {
		t.Fatalf("summary = %+v", o.Summary)
	}
}

func TestBuildSelectedEngineDownNote(t *testing.T) {
	m := Build(5, LocalNode{NodeID: "l", EnginesProbed: true, Engines: []EngineInfo{{ID: "llama.cpp", Selected: true, Reachable: false}}}, nil).Machines[0]
	if m.Connection != ConnOnline || m.LastSeenNote == "" || m.Model.Kind != "none" {
		t.Fatalf("down = %+v", m)
	}
}

func TestBuildPeersUnknownAndDeduplicated(t *testing.T) {
	peers := []PeerNode{
		{NodeID: "peer-b", Registered: true, Addr: "192.0.2.20:9000"},
		{NodeID: "peer-a", Enrolled: true},
		{NodeID: "peer-b", InInventory: true, Label: "model-host-2", GPUClass: "gpu"},
		{NodeID: "local-a", Enrolled: true},
		{NodeID: "peer-c", NodeStatus: "quarantined"},
		{NodeID: ""},
	}
	o := Build(9, LocalNode{NodeID: "local-a", EnginesProbed: true}, peers)
	if len(o.Machines) != 4 {
		t.Fatalf("machines = %d", len(o.Machines))
	}
	if o.Machines[1].NodeID != "peer-a" || o.Machines[2].NodeID != "peer-b" || o.Machines[3].NodeID != "peer-c" {
		t.Fatalf("order = %v %v %v", o.Machines[1].NodeID, o.Machines[2].NodeID, o.Machines[3].NodeID)
	}
	b := find(t, o, "peer-b")
	if !b.Registered || len(b.Sources) != 2 || b.Label != "model-host-2" || b.Hardware == nil {
		t.Fatalf("peer-b = %+v", b)
	}
	for _, id := range []string{"peer-a", "peer-b", "peer-c"} {
		p := find(t, o, id)
		if p.Connection != ConnUnknown || p.Workload != WorkUnknown || p.LastSeenMs != nil || p.Queue.Known || p.Model.Kind != "unknown" {
			t.Fatalf("%s fabricated remote state: %+v", id, p)
		}
	}
	if find(t, o, "peer-c").LastSeenNote == remoteNote {
		t.Fatal("quarantined node should say so")
	}
	if o.Summary.Unknown != 3 || o.Summary.Online != 1 || len(o.Notes) != 1 {
		t.Fatalf("summary = %+v notes=%v", o.Summary, o.Notes)
	}
}

func TestBuildPeerHeartbeatsOnlineOfflineAndMerge(t *testing.T) {
	seenOnline := int64(5000)
	seenOlder := int64(3000)
	peers := []PeerNode{
		{
			NodeID:     "peer-live",
			Registered: true,
			Addr:       "192.0.2.41:9100",
			Heartbeat: &PeerHeartbeat{
				Status:     ConnOnline,
				ObservedMs: 5000,
				LastSeenMs: &seenOnline,
				Workload:   WorkBusy,
				Model:      &ModelInfo{Kind: "model", Name: "remote-qwen", Models: []string{"remote-qwen"}, Engine: "Ollama", Source: "engine_probe"},
				Activity:   "Turn requests waiting in the queue",
				Queue:      &QueueInfo{Known: true, Count: 2, Items: []QueuedItem{{Kind: "turn", ID: "t1", Label: "Chat turn waiting"}, {Kind: "turn", ID: "t2", Label: "Chat turn waiting"}}},
			},
		},
		{
			NodeID:      "peer-live",
			InInventory: true,
			Label:       "Workstation-B",
			Heartbeat: &PeerHeartbeat{
				Status:     ConnOffline,
				ObservedMs: 3000,
				LastSeenMs: &seenOlder,
			},
		},
		{
			NodeID:     "peer-down",
			Registered: true,
			Heartbeat: &PeerHeartbeat{
				Status:     ConnOffline,
				ObservedMs: 5100,
				LastSeenMs: &seenOlder,
				Note:       "Peer did not answer its status check.",
			},
		},
	}
	o := Build(5200, LocalNode{NodeID: "local-a", EnginesProbed: true}, peers)
	if len(o.Machines) != 3 {
		t.Fatalf("machines = %d", len(o.Machines))
	}
	live := find(t, o, "peer-live")
	if live.Connection != ConnOnline || live.Workload != WorkBusy || live.Model.Name != "remote-qwen" || !live.Queue.Known || live.Queue.Count != 2 || live.Label != "Workstation-B" {
		t.Fatalf("peer-live = %+v", live)
	}
	if live.LastSeenMs == nil || *live.LastSeenMs != 5000 {
		t.Fatalf("peer-live last seen = %v", live.LastSeenMs)
	}
	down := find(t, o, "peer-down")
	if down.Connection != ConnOffline || down.Workload != WorkUnknown || down.LastSeenMs == nil || *down.LastSeenMs != 3000 || down.Queue.Known {
		t.Fatalf("peer-down = %+v", down)
	}
	if o.Summary.Online != 2 || o.Summary.Offline != 1 || o.Summary.Unknown != 0 || o.Summary.QueuedItems != 2 {
		t.Fatalf("summary = %+v", o.Summary)
	}
	if len(o.Notes) != 0 {
		t.Fatalf("expected no unknown-remote note when all peers reported, got %v", o.Notes)
	}
}

func TestBuildPeerHeartbeatShowsReportedHardware(t *testing.T) {
	seen := int64(8000)
	peers := []PeerNode{{
		NodeID:     "peer-lan",
		Registered: true,
		Label:      "Peer computer",
		Heartbeat: &PeerHeartbeat{
			Status:     ConnOnline,
			ObservedMs: 8000,
			LastSeenMs: &seen,
			Hardware:   &Hardware{GPUClass: "Example GPU", Runtime: "cuda", CPUCores: 12, VRAMBytes: 8 << 30},
		},
	}}
	o := Build(8100, LocalNode{NodeID: "local-a", EnginesProbed: true}, peers)
	m := find(t, o, "peer-lan")
	if m.Hardware == nil || m.Hardware.GPUClass != "Example GPU" || m.Hardware.CPUCores != 12 || m.Hardware.VRAMBytes != 8<<30 {
		t.Fatalf("remote hardware = %+v", m.Hardware)
	}
}
