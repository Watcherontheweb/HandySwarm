package swarmoverview

// Package swarmoverview builds the read-only Overview snapshot: every
// machine this node knows about (itself, enrolled peer nodes, registered peer
// addresses and inventory records), with each machine's connection status,
// model or job, current activity and queued work.
//
// It only combines facts the caller already read from the node's own
// subsystems. It never probes the network, runs no timers, and never guesses:
// a fact the node does not have (for example a remote peer's heartbeat, model
// or queue) is reported as unknown rather than filled in.
import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"sort"
)

// Connection statuses.
const (
	ConnOnline   = "online"
	ConnOffline  = "offline"
	ConnDegraded = "degraded"
	ConnUnknown  = "unknown"
)

// Workload states.
const (
	WorkIdle         = "idle"
	WorkBusy         = "busy"
	WorkBenchmarking = "benchmarking"
	WorkTraining     = "training"
	WorkUnknown      = "unknown"
)

// EngineInfo is one local inference engine as last probed.
type EngineInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Selected  bool     `json:"selected"`
	Reachable bool     `json:"reachable"`
	Models    []string `json:"models"`
	LatencyMs int64    `json:"latency_ms"`
}

// RunningModel is one model process managed by the local lifecycle manager.
type RunningModel struct {
	WorkerID string `json:"worker_id"`
	State    string `json:"state"`
}

// QueuedItem is one piece of work waiting for a machine.
type QueuedItem struct {
	Kind  string `json:"kind"`
	ID    string `json:"id,omitempty"`
	Label string `json:"label"`
}

// TurnQueue is the local turn queue snapshot.
type TurnQueue struct {
	Enabled bool
	Pending []QueuedItem
}

// BenchmarkState is the local benchmarker's state.
type BenchmarkState struct {
	Available         bool
	Running           bool
	WaitingBenchmarks []QueuedItem
}

// TrainingState is the local Training Suite state.
type TrainingState struct {
	Available   bool
	Running     bool
	RunID       string
	Model       string
	StartedAtMs int64
}

// LocalNode is everything known about this node.
type LocalNode struct {
	NodeID        string
	Engines       []EngineInfo
	EnginesProbed bool
	RunningModels []RunningModel
	Turns         TurnQueue
	Bench         BenchmarkState
	Training      TrainingState
	// Hardware is this computer's own detected hardware, when probed.
	Hardware          *Hardware
	ContextTokens     int
	OutputReservation int
}

// PeerHeartbeat is the most recent observed status snapshot of a remote peer.
type PeerHeartbeat struct {
	Status     string     `json:"status"` // online, offline, degraded
	ObservedMs int64      `json:"observed_ms"`
	LastSeenMs *int64     `json:"last_seen_ms,omitempty"`
	Workload   string     `json:"workload,omitempty"`
	Model      *ModelInfo `json:"model,omitempty"`
	Activity   string     `json:"activity,omitempty"`
	Queue      *QueueInfo `json:"queue,omitempty"`
	Note       string     `json:"note,omitempty"`
	Telemetry  *Telemetry `json:"telemetry,omitempty"`
	// Hardware is the paired computer's own hardware summary, when it reported one.
	Hardware          *Hardware `json:"hardware,omitempty"`
	ModelsVisible     *bool     `json:"models_visible,omitempty"`
	AcceptsRemoteJobs *bool     `json:"accepts_remote_jobs,omitempty"`
	FreeSlots         int       `json:"free_slots,omitempty"`
	ContextTokens     int       `json:"context_tokens,omitempty"`
	OutputReservation int       `json:"output_reservation,omitempty"`
	ProtocolVersion   int       `json:"protocol_version,omitempty"`
	Capabilities      []string  `json:"capabilities,omitempty"`
	DeviceClass       string    `json:"device_class,omitempty"`
}

// PeerNode is one other machine known to this node.
type PeerNode struct {
	NodeID      string
	Enrolled    bool
	NodeStatus  string // fold node status: "" active, "retired", "quarantined"
	Registered  bool   // a peer address is registered for node-to-node sync
	Addr        string
	TailnetID   string
	InInventory bool
	Label       string
	GPUClass    string
	Runtime     string
	VRAMBytes   int64
	RAMBytes    int64
	CPUCores    int
	Heartbeat   *PeerHeartbeat
}

// ModelInfo describes what a machine is running.
type ModelInfo struct {
	Kind   string   `json:"kind"` // model, benchmark, training, none, unknown
	Name   string   `json:"name,omitempty"`
	Models []string `json:"models"`
	Engine string   `json:"engine,omitempty"`
	Source string   `json:"source"`
}

// QueueInfo is a machine's pending work.
type QueueInfo struct {
	Known bool         `json:"known"`
	Count int          `json:"count"`
	Items []QueuedItem `json:"items"`
	Note  string       `json:"note,omitempty"`
}

// Machine is one row of the overview.
type Machine struct {
	NodeID            string       `json:"node_id"`
	Label             string       `json:"label"`
	Local             bool         `json:"local"`
	Sources           []string     `json:"sources"`
	Connection        string       `json:"connection"`
	Workload          string       `json:"workload"`
	LastSeenMs        *int64       `json:"last_seen_ms"`
	LastSeenNote      string       `json:"last_seen_note,omitempty"`
	Model             ModelInfo    `json:"model"`
	Activity          string       `json:"activity"`
	Queue             QueueInfo    `json:"queue"`
	Engines           []EngineInfo `json:"engines,omitempty"`
	NodeStatus        string       `json:"node_status,omitempty"`
	Registered        bool         `json:"registered_peer"`
	Hardware          *Hardware    `json:"hardware,omitempty"`
	VisualSeed        string       `json:"visual_seed,omitempty"`
	Telemetry         *Telemetry   `json:"telemetry,omitempty"`
	ModelsVisible     *bool        `json:"models_visible,omitempty"`
	AcceptsRemoteJobs *bool        `json:"accepts_remote_jobs,omitempty"`
	FreeSlots         int          `json:"free_slots,omitempty"`
	ContextTokens     int          `json:"context_tokens,omitempty"`
	OutputReservation int          `json:"output_reservation,omitempty"`
	ProtocolVersion   int          `json:"protocol_version,omitempty"`
	Capabilities      []string     `json:"capabilities,omitempty"`
	DeviceClass       string       `json:"device_class,omitempty"`
}

// Telemetry is a compact live sample of one machine's CPU, GPU, memory, and load.
type Telemetry struct {
	CPUTempC    *float64 `json:"cpu_temp_c,omitempty"`
	GPUTempC    *float64 `json:"gpu_temp_c,omitempty"`
	RAMUsedPct  *float64 `json:"ram_used_pct,omitempty"`
	VRAMUsedPct *float64 `json:"vram_used_pct,omitempty"`
	LoadPct     *float64 `json:"load_pct,omitempty"`
	Alert       string   `json:"alert,omitempty"`
	SampledMs   int64    `json:"sampled_ms,omitempty"`
}

// Hardware is the inventory summary of a machine, when recorded.
type Hardware struct {
	GPUClass  string `json:"gpu_class,omitempty"`
	Runtime   string `json:"runtime,omitempty"`
	VRAMBytes int64  `json:"vram_bytes,omitempty"`
	RAMBytes  int64  `json:"ram_bytes,omitempty"`
	CPUCores  int    `json:"cpu_cores,omitempty"`
	CPUModel  string `json:"-"`
}

// Summary counts machines by state.
type Summary struct {
	Machines     int `json:"machines"`
	Online       int `json:"online"`
	Offline      int `json:"offline"`
	Unknown      int `json:"unknown"`
	Busy         int `json:"busy"`
	Benchmarking int `json:"benchmarking"`
	Training     int `json:"training"`
	Idle         int `json:"idle"`
	QueuedItems  int `json:"queued_items"`
}

// Overview is the full snapshot.
type Overview struct {
	GeneratedAtMs int64     `json:"generated_at_ms"`
	Summary       Summary   `json:"summary"`
	Machines      []Machine `json:"machines"`
	Notes         []string  `json:"notes"`
}

const remoteNote = "Remote status is unknown: this node does not yet record heartbeats from peer nodes."

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilItems(s []QueuedItem) []QueuedItem {
	if s == nil {
		return []QueuedItem{}
	}
	return s
}

// Build assembles the overview. The local node is always first; peers follow,
// sorted by node id. A peer whose id equals the local node id is folded into
// the local row.
func Build(nowMs int64, local LocalNode, peers []PeerNode) Overview {
	out := Overview{GeneratedAtMs: nowMs, Machines: []Machine{}, Notes: []string{}}
	lm := buildLocal(nowMs, local)
	out.Machines = append(out.Machines, lm)

	merged := map[string]PeerNode{}
	for _, p := range peers {
		if p.NodeID == "" {
			continue
		}
		if prev, ok := merged[p.NodeID]; ok {
			p = mergePeer(prev, p)
		}
		merged[p.NodeID] = p
	}
	sorted := make([]PeerNode, 0, len(merged))
	for _, p := range merged {
		sorted = append(sorted, p)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].NodeID < sorted[j].NodeID })
	seen := map[string]bool{local.NodeID: local.NodeID != ""}
	unknownRemote := 0
	for _, p := range sorted {
		if p.NodeID == "" || seen[p.NodeID] {
			continue
		}
		seen[p.NodeID] = true
		pm := buildPeer(p)
		out.Machines = append(out.Machines, pm)
		if pm.Connection == ConnUnknown {
			unknownRemote++
		}
	}
	if unknownRemote > 0 {
		out.Notes = append(out.Notes, remoteNote)
	}
	for i := range out.Machines {
		out.Machines[i].VisualSeed = visualSeed(out.Machines[i])
	}
	for _, m := range out.Machines {
		out.Summary.Machines++
		switch m.Connection {
		case ConnOnline, ConnDegraded:
			out.Summary.Online++
		case ConnOffline:
			out.Summary.Offline++
		default:
			out.Summary.Unknown++
		}
		switch m.Workload {
		case WorkBusy:
			out.Summary.Busy++
		case WorkBenchmarking:
			out.Summary.Benchmarking++
		case WorkTraining:
			out.Summary.Training++
		case WorkIdle:
			out.Summary.Idle++
		}
		if m.Queue.Known {
			out.Summary.QueuedItems += m.Queue.Count
		}
	}
	return out
}

// mergePeer combines two records of the same peer node from different sources.
func mergePeer(a, b PeerNode) PeerNode {
	b.Enrolled = a.Enrolled || b.Enrolled
	b.Registered = a.Registered || b.Registered
	if b.NodeStatus == "" {
		b.NodeStatus = a.NodeStatus
	}
	if b.Addr == "" {
		b.Addr = a.Addr
	}
	if b.TailnetID == "" {
		b.TailnetID = a.TailnetID
	}
	if !b.InInventory && a.InInventory {
		b.InInventory = true
		b.Label, b.GPUClass, b.Runtime = a.Label, a.GPUClass, a.Runtime
		b.VRAMBytes, b.RAMBytes, b.CPUCores = a.VRAMBytes, a.RAMBytes, a.CPUCores
	} else if b.Label == "" {
		b.Label = a.Label
	}
	if a.Heartbeat != nil && (b.Heartbeat == nil || a.Heartbeat.ObservedMs > b.Heartbeat.ObservedMs) {
		hb := *a.Heartbeat
		b.Heartbeat = &hb
	}
	return b
}

func buildLocal(nowMs int64, l LocalNode) Machine {
	seen := nowMs
	m := Machine{
		NodeID:            l.NodeID,
		Label:             "This computer",
		Local:             true,
		Sources:           []string{"local"},
		Connection:        ConnOnline,
		LastSeenMs:        &seen,
		Engines:           l.Engines,
		Model:             ModelInfo{Kind: "none", Models: []string{}, Source: "none"},
		Hardware:          l.Hardware,
		ContextTokens:     l.ContextTokens,
		OutputReservation: l.OutputReservation,
	}
	if m.Engines == nil {
		m.Engines = []EngineInfo{}
	}

	// Model: lifecycle-managed processes first, then models listed by
	// reachable local engines.
	var models []string
	for _, r := range l.RunningModels {
		if r.State == "running" || r.State == "ready" || r.State == "starting" {
			models = append(models, r.WorkerID)
		}
	}
	if len(models) > 0 {
		m.Model = ModelInfo{Kind: "model", Name: models[0], Models: models, Source: "lifecycle"}
	} else if l.EnginesProbed {
		var engModels []string
		engineName := ""
		selectedDown := false
		anyReachable := false
		for _, e := range l.Engines {
			if e.Reachable {
				anyReachable = true
				for _, id := range e.Models {
					engModels = append(engModels, id)
				}
				if engineName == "" || e.Selected {
					engineName = e.Name
					if engineName == "" {
						engineName = e.ID
					}
				}
			}
			if e.Selected && !e.Reachable {
				selectedDown = true
			}
		}
		switch {
		case len(engModels) > 0:
			m.Model = ModelInfo{Kind: "model", Name: engModels[0], Models: engModels, Engine: engineName, Source: "engine_probe"}
		case anyReachable:
			m.Model = ModelInfo{Kind: "none", Models: []string{}, Engine: engineName, Source: "engine_probe"}
		default:
			m.Model = ModelInfo{Kind: "none", Models: []string{}, Source: "engine_probe"}
		}
		if selectedDown && len(models) == 0 {
			m.LastSeenNote = "The selected inference engine did not answer its health check."
		}
	} else {
		m.Model = ModelInfo{Kind: "unknown", Models: []string{}, Source: "not_probed"}
	}
	m.Model.Models = nonNilStrings(m.Model.Models)

	// Workload and activity.
	pending := len(l.Turns.Pending)
	switch {
	case l.Training.Available && l.Training.Running:
		m.Workload = WorkTraining
		m.Activity = "Training " + l.Training.Model
		m.Model = ModelInfo{Kind: "training", Name: l.Training.Model, Models: nonNilStrings([]string{l.Training.Model}), Source: "training_suite"}
	case l.Bench.Available && l.Bench.Running:
		m.Workload = WorkBenchmarking
		m.Activity = "Running a benchmark"
		prev := m.Model.Models
		m.Model = ModelInfo{Kind: "benchmark", Name: m.Model.Name, Models: nonNilStrings(prev), Engine: m.Model.Engine, Source: "benchmarker"}
	case pending > 0:
		m.Workload = WorkBusy
		m.Activity = "Turn requests waiting in the queue"
	default:
		m.Workload = WorkIdle
		m.Activity = "Idle"
		if m.Model.Kind == "model" {
			m.Activity = "Idle (model loaded, no queued work)"
		}
	}

	// Queue: pending turns plus models still waiting for their first benchmark.
	items := []QueuedItem{}
	items = append(items, l.Turns.Pending...)
	items = append(items, l.Bench.WaitingBenchmarks...)
	m.Queue = QueueInfo{Known: true, Count: len(items), Items: nonNilItems(items)}
	if !l.Turns.Enabled {
		m.Queue.Note = "Chat turns are not enabled on this node."
	}
	return m
}

func buildPeer(p PeerNode) Machine {
	m := Machine{
		NodeID:       p.NodeID,
		Label:        p.Label,
		Sources:      []string{},
		Connection:   ConnUnknown,
		Workload:     WorkUnknown,
		LastSeenNote: remoteNote,
		Model:        ModelInfo{Kind: "unknown", Models: []string{}, Source: "not_reported"},
		Activity:     "Unknown (peer has not reported)",
		Queue:        QueueInfo{Known: false, Items: []QueuedItem{}, Note: "Peer nodes do not report their queues to this node yet."},
		NodeStatus:   p.NodeStatus,
		Registered:   p.Registered,
	}
	if p.Enrolled {
		m.Sources = append(m.Sources, "enrolled")
	}
	if p.Registered {
		m.Sources = append(m.Sources, "registered_peer")
	}
	if p.InInventory {
		m.Sources = append(m.Sources, "inventory")
		m.Hardware = &Hardware{GPUClass: p.GPUClass, Runtime: p.Runtime, VRAMBytes: p.VRAMBytes, RAMBytes: p.RAMBytes, CPUCores: p.CPUCores}
	}
	if m.Label == "" {
		m.Label = "Peer node"
	}
	if p.Heartbeat != nil {
		hb := p.Heartbeat
		m.Sources = append(m.Sources, "heartbeat")
		switch hb.Status {
		case ConnOnline, ConnDegraded:
			m.Connection = hb.Status
			if hb.LastSeenMs != nil {
				v := *hb.LastSeenMs
				m.LastSeenMs = &v
			} else if hb.ObservedMs > 0 {
				v := hb.ObservedMs
				m.LastSeenMs = &v
			}
			m.LastSeenNote = hb.Note
			if hb.Workload != "" {
				m.Workload = hb.Workload
			}
			if hb.Model != nil {
				mi := *hb.Model
				mi.Models = nonNilStrings(mi.Models)
				m.Model = mi
			}
			if hb.Activity != "" {
				m.Activity = hb.Activity
			}
			if hb.Queue != nil {
				qi := *hb.Queue
				qi.Items = nonNilItems(qi.Items)
				m.Queue = qi
			}
			if hb.Telemetry != nil {
				tel := *hb.Telemetry
				m.Telemetry = &tel
			}
			if hb.Hardware != nil && m.Hardware == nil {
				hw := *hb.Hardware
				m.Hardware = &hw
			}
			if hb.ModelsVisible != nil {
				v := *hb.ModelsVisible
				m.ModelsVisible = &v
			}
			if hb.AcceptsRemoteJobs != nil {
				v := *hb.AcceptsRemoteJobs
				m.AcceptsRemoteJobs = &v
			}
			m.FreeSlots = hb.FreeSlots
			m.ContextTokens = hb.ContextTokens
			m.OutputReservation = hb.OutputReservation
			m.ProtocolVersion = hb.ProtocolVersion
			if len(hb.Capabilities) > 0 {
				m.Capabilities = append([]string(nil), hb.Capabilities...)
			}
			if hb.DeviceClass != "" {
				m.DeviceClass = hb.DeviceClass
			}
		case ConnOffline:
			m.Connection = ConnOffline
			m.Workload = WorkUnknown
			if hb.LastSeenMs != nil {
				v := *hb.LastSeenMs
				m.LastSeenMs = &v
			}
			m.LastSeenNote = hb.Note
			if m.LastSeenNote == "" {
				m.LastSeenNote = "Peer did not answer its status check."
			}
			m.Activity = "Offline"
			m.Model = ModelInfo{Kind: "unknown", Models: []string{}, Source: "offline"}
			m.Queue = QueueInfo{Known: false, Items: []QueuedItem{}, Note: "Machine is offline."}
		}
	}
	if p.NodeStatus != "" {
		m.LastSeenNote = "This node is " + p.NodeStatus + " in the household authority log."
	}
	return m
}

// visualSeed is a one-way SHA-256 of stable machine traits plus the loaded model.
// It never returns raw serials, user names, host names, or addresses.
func visualSeed(m Machine) string {
	model := m.Model.Name
	if model == "" && len(m.Model.Models) > 0 {
		model = m.Model.Models[0]
	}
	hw := ""
	if m.Hardware != nil {
		hw = fmt.Sprintf("%s|%s|%d|%d|%d|%s", m.Hardware.GPUClass, m.Hardware.Runtime, m.Hardware.RAMBytes, m.Hardware.VRAMBytes, m.Hardware.CPUCores, m.Hardware.CPUModel)
	}
	raw := "handyswarm-visual-v1|" + runtime.GOOS + "|" + runtime.GOARCH + "|" + m.NodeID + "|" + hw + "|" + model
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
