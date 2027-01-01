package remotejob

import "time"

// PeerPermission holds independent, opt-in permissions for one paired peer.
// All flags default to false. ControlModels is stored now so future remote
// model management requires no storage migration, and has no UI control yet.
type PeerPermission struct {
	SendJobs      bool `json:"send_jobs"`
	SeeModels     bool `json:"see_models"`
	ControlModels bool `json:"control_models,omitempty"`
}

// AuditRecord logs who asked, what ran, and the outcome on both sender and
// receiver, with strictly no prompt contents and no secrets.
type AuditRecord struct {
	Timestamp  time.Time `json:"timestamp"`
	Direction  string    `json:"direction"`
	PeerNodeID string    `json:"peer_node_id"`
	Caller     string    `json:"caller,omitempty"`
	JobID      string    `json:"job_id"`
	Model      string    `json:"model,omitempty"`
	Status     JobStatus `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
}

// PeerPolicyView is the per-peer permission and limit summary.
type PeerPolicyStore struct {
	Peers          map[string]PeerPermission `json:"peers"`
	AllowedModels  []string                  `json:"allowed_models,omitempty"`
	MaxPromptBytes int                       `json:"max_prompt_bytes,omitempty"`
	MaxFileBytes   int                       `json:"max_file_bytes,omitempty"`
	MaxWallSeconds int                       `json:"max_wall_seconds,omitempty"`
	MaxConcurrent  int                       `json:"max_concurrent,omitempty"`
	AllowMinors    bool                      `json:"allow_minors,omitempty"`
}

// PermissionFor returns the independent permissions for peerNodeID (all false if unset).
func (s PeerPolicyStore) PermissionFor(peerNodeID string) PeerPermission {
	if s.Peers == nil {
		return PeerPermission{}
	}
	return s.Peers[peerNodeID]
}

// ForPeer produces a ReceiverPolicy evaluated specifically for peerNodeID.
func (s PeerPolicyStore) ForPeer(peerNodeID string) ReceiverPolicy {
	perm := s.PermissionFor(peerNodeID)
	return ReceiverPolicy{
		AcceptRemoteJobs:  perm.SendJobs,
		AllowedModels:     append([]string(nil), s.AllowedModels...),
		MaxPromptBytes:    s.MaxPromptBytes,
		MaxFileBytes:      s.MaxFileBytes,
		MaxWallSeconds:    s.MaxWallSeconds,
		MaxConcurrent:     s.MaxConcurrent,
		AllowMinorCallers: s.AllowMinors,
	}.EffectiveDefaults()
}
