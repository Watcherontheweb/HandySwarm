package remotemodel

import "time"

// Action values for remote model control requests.
const (
	ActionStart = "start"
	ActionStop  = "stop"
	ActionSwap  = "swap"
)

// Status values for ControlResult.
const (
	StatusSucceeded  = "succeeded"
	StatusFailed     = "failed"
	StatusRefused    = "refused"
	StatusRolledBack = "rolled_back"
)

// ExternalStateLabel is the canonical human-readable state for models running
// on a machine that were not started by HandySwarm's lifecycle manager.
const ExternalStateLabel = "started outside HandySwarm"

// Limits mirroring remotejob for safety on the peer model-control link.
const (
	MaxRequestBodyBytes = 64 * 1024
	DefaultRatePerMin   = 30
)

// ProfileSummary is a safe, read-only view of a launch profile registered on a
// machine. It intentionally NEVER exposes BinaryPath, BaseArgs, HealthURL,
// addresses, or keys.
type ProfileSummary struct {
	WorkerID           string `json:"worker_id"`
	ModelID            string `json:"model_id,omitempty"`
	ModelFamily        string `json:"model_family,omitempty"`
	EstimatedVRAMBytes int64  `json:"estimated_vram_bytes,omitempty"`
	EstimatedRAMBytes  int64  `json:"estimated_ram_bytes,omitempty"`
	EstimatedLoadSec   int    `json:"estimated_load_sec,omitempty"`
	Running            bool   `json:"running"`
	State              string `json:"state"`
	ExternallyStarted  bool   `json:"externally_started,omitempty"`
	HandedOver         bool   `json:"handed_over,omitempty"`
}

// ExternalModelInfo describes a model running on a machine that was started
// outside HandySwarm's ModelLifecycleManager.
type ExternalModelInfo struct {
	ModelID    string `json:"model_id"`
	EngineID   string `json:"engine_id,omitempty"`
	State      string `json:"state"`
	HandedOver bool   `json:"handed_over"`
}

// InventoryView is returned by GET /lan/v1/models/status and
// GET /sync/v1/models/status.
type InventoryView struct {
	MachineID          string              `json:"machine_id"`
	MachineLabel       string              `json:"machine_label"`
	Online             bool                `json:"online"`
	TotalVRAMBytes     int64               `json:"total_vram_bytes,omitempty"`
	AvailableVRAMBytes int64               `json:"available_vram_bytes,omitempty"`
	TotalRAMBytes      int64               `json:"total_ram_bytes,omitempty"`
	AvailableRAMBytes  int64               `json:"available_ram_bytes,omitempty"`
	BusyJobs           int                 `json:"busy_jobs"`
	QueuedJobs         int                 `json:"queued_jobs"`
	Profiles           []ProfileSummary    `json:"profiles"`
	ExternalModels     []ExternalModelInfo `json:"external_models,omitempty"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

// ControlRequest is sent to /lan/v1/models/{start,stop,swap} and
// /sync/v1/models/{start,stop,swap}. Requests may ONLY name launch profile IDs
// that already exist on the receiver: never paths, binaries, args, addresses,
// or keys.
type ControlRequest struct {
	RequestID      string   `json:"request_id"`
	Action         string   `json:"action"`
	ProfileID      string   `json:"profile_id,omitempty"`
	StopProfileIDs []string `json:"stop_profile_ids,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// ControlResult is the receiver's authoritative response to a ControlRequest.
type ControlResult struct {
	RequestID          string        `json:"request_id"`
	Action             string        `json:"action"`
	Status             string        `json:"status"`
	MachineID          string        `json:"machine_id"`
	MachineLabel       string        `json:"machine_label"`
	StartedProfile     string        `json:"started_profile,omitempty"`
	StoppedProfiles    []string      `json:"stopped_profiles,omitempty"`
	RolledBackProfiles []string      `json:"rolled_back_profiles,omitempty"`
	Reason             string        `json:"reason,omitempty"`
	DurationMS         int64         `json:"duration_ms"`
	Inventory          InventoryView `json:"inventory"`
}

// AuditRecord records every sent or received model-control action without
// storing paths, arguments, or secrets.
type AuditRecord struct {
	Timestamp      time.Time `json:"timestamp"`
	Direction      string    `json:"direction"` // "sent" or "received"
	PeerNodeID     string    `json:"peer_node_id"`
	Caller         string    `json:"caller,omitempty"`
	RequestID      string    `json:"request_id"`
	Action         string    `json:"action"`
	ProfileID      string    `json:"profile_id,omitempty"`
	StopProfileIDs []string  `json:"stop_profile_ids,omitempty"`
	Status         string    `json:"status"`
	Reason         string    `json:"reason,omitempty"`
	DurationMS     int64     `json:"duration_ms"`
}

// MemoryBudget describes the receiver's memory envelope for fit checks.
type MemoryBudget struct {
	TotalVRAMBytes     int64
	AvailableVRAMBytes int64
	TotalRAMBytes      int64
	AvailableRAMBytes  int64
}

// PeerCandidate describes a machine considered for task-driven swap.
type PeerCandidate struct {
	MachineID   string
	Label       string
	Transport   string // "local", "lan", "tailnet"
	BaseURL     string
	CanControl  bool
	CanSendJobs bool
	Online      bool
	Inventory   InventoryView
}

// SwapDecision captures why the task-driven swap planner chose to swap or wait.
type SwapDecision struct {
	ShouldSwap       bool     `json:"should_swap"`
	TargetMachineID  string   `json:"target_machine_id,omitempty"`
	TargetLabel      string   `json:"target_label,omitempty"`
	ProfileID        string   `json:"profile_id,omitempty"`
	StopProfileIDs   []string `json:"stop_profile_ids,omitempty"`
	EstimatedLoadSec int      `json:"estimated_load_sec,omitempty"`
	EstimatedWaitSec int      `json:"estimated_wait_sec,omitempty"`
	Reason           string   `json:"reason"`
}
