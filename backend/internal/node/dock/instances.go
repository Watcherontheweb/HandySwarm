package dock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// RoutingMode selects how docked agents are bound to swarm models.
type RoutingMode string

const (
	// ModeSingleDynamic is the default mode: one docked agent dynamically uses
	// whichever model is strongest and most available across the swarm pool.
	ModeSingleDynamic RoutingMode = "single_dynamic"

	// ModeMultiPinned enables multiple independent agent instances concurrently,
	// each explicitly pinned to its own assigned model ("brain").
	ModeMultiPinned RoutingMode = "multi_pinned"
)

// InstanceState describes the lifecycle state of a docked agent instance.
type InstanceState string

const (
	InstanceStopped InstanceState = "stopped"
	InstanceRunning InstanceState = "running"
)

// Refusals returned by InstanceManager and PinningRouter.
var (
	ErrInvalidMode            = errors.New("dock: invalid routing mode")
	ErrBadAdapter             = errors.New("dock: adapter type is not a plain name")
	ErrInstanceExists         = errors.New("dock: an instance with that id already exists")
	ErrInstanceNotFound       = errors.New("dock: instance not found")
	ErrMultiAgentModeRequired = errors.New("dock: multiple concurrent instances require multi_pinned mode")
	ErrModelPinRequired       = errors.New("dock: multi_pinned mode requires a pinned model")
	ErrModelUnavailable       = errors.New("dock: pinned model is not available")
	ErrNoFreeSlot             = errors.New("dock: no free slot is available for the requested model")
	ErrBadMetadata            = errors.New("dock: instance metadata carries an invalid key or value")
)

// SlotBusyError indicates that all concurrent execution slots for a model are
// currently occupied. Callers can match it with errors.Is(err, ErrNoFreeSlot).
type SlotBusyError struct {
	Model  string
	Reason string
}

func (e *SlotBusyError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("dock: model %q slot busy: %s", e.Model, e.Reason)
	}
	return fmt.Sprintf("dock: model %q has no free slot", e.Model)
}

func (e *SlotBusyError) Is(target error) bool { return target == ErrNoFreeSlot }

// ModelSlot describes concurrent capacity for one model in a SlotArbiter.
type ModelSlot struct {
	ModelID       string `json:"model_id"`
	MaxConcurrent int    `json:"max_concurrent"`
	InUse         int    `json:"in_use"`
	Available     bool   `json:"available"`
}

// SlotArbiter coordinates concurrent in-flight demand across pinned agents and
// dynamic-routing traffic sharing the swarm. It never queues or blocks callers:
// an exhausted slot returns *SlotBusyError immediately so callers can react.
type SlotArbiter struct {
	mu     sync.Mutex
	strict bool // true when explicit model capacities are registered
	max    map[string]int
	inUse  map[string]int
}

// NewSlotArbiter constructs a SlotArbiter. When slots is non-empty, only the
// registered models are considered available and each is capped at its
// MaxConcurrent value (<= 0 means unavailable).
func NewSlotArbiter(slots map[string]int) *SlotArbiter {
	a := &SlotArbiter{
		max:   make(map[string]int, len(slots)),
		inUse: make(map[string]int, len(slots)),
	}
	if len(slots) > 0 {
		a.strict = true
		for model, capN := range slots {
			m := strings.TrimSpace(model)
			if m == "" {
				continue
			}
			a.max[m] = capN
		}
	}
	return a
}

// SetModelSlots sets or updates the concurrent slot capacity for a model.
func (a *SlotArbiter) SetModelSlots(modelID string, maxConcurrent int) {
	if a == nil {
		return
	}
	m := strings.TrimSpace(modelID)
	if m == "" {
		return
	}
	a.mu.Lock()
	a.strict = true
	a.max[m] = maxConcurrent
	a.mu.Unlock()
}

// RemoveModel marks a model as no longer hosted.
func (a *SlotArbiter) RemoveModel(modelID string) {
	if a == nil {
		return
	}
	m := strings.TrimSpace(modelID)
	a.mu.Lock()
	delete(a.max, m)
	a.mu.Unlock()
}

// CheckAvailable reports whether modelID exists (when strict) and has capacity > 0.
func (a *SlotArbiter) CheckAvailable(modelID string) error {
	if a == nil {
		return nil
	}
	m := strings.TrimSpace(modelID)
	if m == "" {
		return ErrModelUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.strict {
		return nil
	}
	capN, ok := a.max[m]
	if !ok {
		return ErrModelUnavailable
	}
	if capN <= 0 {
		return &SlotBusyError{Model: m, Reason: "zero capacity configured"}
	}
	return nil
}

// Acquire takes one concurrent slot for modelID and returns an idempotent
// release function.
func (a *SlotArbiter) Acquire(modelID string) (func(), error) {
	if a == nil {
		return func() {}, nil
	}
	m := strings.TrimSpace(modelID)
	a.mu.Lock()
	if a.strict {
		capN, ok := a.max[m]
		if !ok {
			a.mu.Unlock()
			return nil, ErrModelUnavailable
		}
		if capN <= 0 || a.inUse[m] >= capN {
			a.mu.Unlock()
			return nil, &SlotBusyError{Model: m, Reason: "all concurrent slots in use"}
		}
	}
	a.inUse[m]++
	a.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if a.inUse[m] > 0 {
				a.inUse[m]--
			}
			a.mu.Unlock()
		})
	}, nil
}

// Snapshot returns a sorted snapshot of every registered model slot.
func (a *SlotArbiter) Snapshot() []ModelSlot {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := make([]string, 0, len(a.max))
	for k := range a.max {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ModelSlot, 0, len(keys))
	for _, k := range keys {
		capN := a.max[k]
		used := a.inUse[k]
		out = append(out, ModelSlot{
			ModelID:       k,
			MaxConcurrent: capN,
			InUse:         used,
			Available:     capN > 0 && used < capN,
		})
	}
	return out
}

// SpawnRequest describes a new agent instance to create from an installed adapter.
type SpawnRequest struct {
	AdapterType string            `json:"adapter_type"`
	InstanceID  string            `json:"instance_id,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	PinnedModel string            `json:"pinned_model,omitempty"`
	AutoStart   *bool             `json:"auto_start,omitempty"`
	Argv        []string          `json:"argv,omitempty"`
	Listen      string            `json:"listen,omitempty"`
	EgressProxy string            `json:"egress_proxy,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`

	// Mode is the requested sandbox mode: "sandboxed" (default) or "unsandboxed".
	Mode string `json:"mode,omitempty"`
	// Confirm must be "UNSANDBOXED" when Mode is unsandboxed.
	Confirm string `json:"confirm,omitempty"`
	// Actor is the person who asked (set by the server, never by the client).
	Actor string `json:"-"`
}

// Instance is the safe, non-secret public view of one docked agent instance.
// Bearer tokens are never part of this struct.
type Instance struct {
	InstanceID       string            `json:"instance_id"`
	AdapterType      string            `json:"adapter_type"`
	DisplayName      string            `json:"display_name"`
	State            InstanceState     `json:"state"`
	PinnedModel      string            `json:"pinned_model,omitempty"`
	EffectiveRouting string            `json:"effective_routing"`
	ProfileDir       string            `json:"profile_dir,omitempty"`
	SandboxDir       string            `json:"sandbox_dir,omitempty"`
	Listen           string            `json:"listen,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	PolicyEnforced   bool              `json:"policy_enforced"`
	CreatedAt        string            `json:"created_at"`
	StartedAt        string            `json:"started_at,omitempty"`
	StoppedAt        string            `json:"stopped_at,omitempty"`

	// Sandbox mode fields (agent sandbox Phase 1). VerifiedMode is set only
	// after the backend checked the running process.
	RequestedMode   string   `json:"requested_mode,omitempty"`
	VerifiedMode    string   `json:"verified_mode,omitempty"`
	LastMode        string   `json:"last_mode,omitempty"`
	SandboxBackend  string   `json:"sandbox_backend,omitempty"`
	SandboxBlockers []string `json:"sandbox_blockers,omitempty"`
	Limits          string   `json:"limits,omitempty"`
	PID             int      `json:"pid,omitempty"`
	ProcessStarted  bool     `json:"process_started"`
	ModeChangedBy   string   `json:"mode_changed_by,omitempty"`
	ModeChangedAt   string   `json:"mode_changed_at,omitempty"`
}

type managedInstance struct {
	inst        Instance
	argv        []string
	egressProxy string
	token       string // in-memory only; never persisted or logged
	launchSeq   int
}

// InstanceManagerConfig configures an InstanceManager.
type InstanceManagerConfig struct {
	Core               *Core
	Tokens             *TokenStore
	Arbiter            *SlotArbiter
	SandboxRoot        string
	DefaultEgressProxy string
	StatePath          string
	Now                func() time.Time

	// Supervisor, when set, launches a real process for every started
	// instance. ResolveCommand supplies the agent command when the spawn
	// request carries none.
	Supervisor     Supervisor
	ResolveCommand func(adapter string, argv []string) ([]string, error)
}

type persistedDockState struct {
	Mode      RoutingMode `json:"mode"`
	Instances []Instance  `json:"instances"`
}

// InstanceManager supervises multiple independent agent instances spawned from
// docked adapters and manages the node's routing mode (single_dynamic vs
// multi_pinned) plus per-instance model pinning.
type InstanceManager struct {
	cfg InstanceManagerConfig

	mu        sync.RWMutex
	mode      RoutingMode
	instances map[string]*managedInstance
	nextSeq   map[string]int
}

// NewInstanceManager creates an InstanceManager. It defaults to
// ModeSingleDynamic and restores any persisted state from cfg.StatePath (with
// instances restored in stopped state and never reading or writing tokens).
func NewInstanceManager(cfg InstanceManagerConfig) (*InstanceManager, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	m := &InstanceManager{
		cfg:       cfg,
		mode:      ModeSingleDynamic,
		instances: map[string]*managedInstance{},
		nextSeq:   map[string]int{},
	}
	if strings.TrimSpace(cfg.StatePath) != "" {
		if err := m.loadStateLocked(); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return m, nil
}

// Mode returns the current routing mode.
func (m *InstanceManager) Mode() RoutingMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// Arbiter returns the manager's slot arbiter, if configured.
func (m *InstanceManager) Arbiter() *SlotArbiter {
	if m == nil {
		return nil
	}
	return m.cfg.Arbiter
}

// SetMode switches between ModeSingleDynamic and ModeMultiPinned.
// Switching to ModeSingleDynamic when more than one instance is running stops
// extra running instances beyond the first (sorted by instance_id); switching
// to ModeMultiPinned preserves instances and requires a pinned model before
// starting unpinned instances.
func (m *InstanceManager) SetMode(mode RoutingMode) error {
	if mode != ModeSingleDynamic && mode != ModeMultiPinned {
		return ErrInvalidMode
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if mode == ModeSingleDynamic {
		ids := m.sortedIDsLocked()
		runningSeen := 0
		for _, id := range ids {
			mi := m.instances[id]
			if mi.inst.State == InstanceRunning {
				runningSeen++
				if runningSeen > 1 {
					if err := m.stopInstanceLocked(mi); err != nil {
						return err
					}
				}
			}
		}
	}

	m.mode = mode
	for _, mi := range m.instances {
		mi.inst.EffectiveRouting = m.effectiveRoutingLocked(mi.inst.PinnedModel)
	}
	return m.saveStateLocked()
}

// Spawn creates a new independent instance of an adapter.
func (m *InstanceManager) Spawn(req SpawnRequest) (Instance, error) {
	adapter := strings.ToLower(strings.TrimSpace(req.AdapterType))
	if !validAgentID(adapter) {
		return Instance{}, ErrBadAdapter
	}
	if req.Listen != "" {
		if err := CheckBind(req.Listen); err != nil {
			return Instance{}, err
		}
	}
	meta, err := validateMetadata(req.Metadata)
	if err != nil {
		return Instance{}, err
	}

	mode, err := NormalizeMode(req.Mode)
	if err != nil {
		return Instance{}, err
	}
	if mode == ModeUnsandboxed && req.Confirm != UnsandboxedConfirmWord {
		return Instance{}, ErrConfirmRequired
	}

	autoStart := true
	if req.AutoStart != nil {
		autoStart = *req.AutoStart
	}
	pinned := strings.TrimSpace(req.PinnedModel)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.mode == ModeSingleDynamic && autoStart && m.runningCountLocked() >= 1 {
		return Instance{}, ErrMultiAgentModeRequired
	}
	if m.mode == ModeMultiPinned && pinned == "" {
		return Instance{}, ErrModelPinRequired
	}
	if pinned != "" && m.cfg.Arbiter != nil {
		if err := m.cfg.Arbiter.CheckAvailable(pinned); err != nil {
			return Instance{}, err
		}
	}

	id := strings.ToLower(strings.TrimSpace(req.InstanceID))
	if id == "" {
		id = m.nextInstanceIDLocked(adapter)
	} else if !validAgentID(id) {
		return Instance{}, ErrBadAgent
	}
	if _, exists := m.instances[id]; exists {
		return Instance{}, ErrInstanceExists
	}

	var sandboxDir, profileDir string
	if strings.TrimSpace(m.cfg.SandboxRoot) != "" {
		dir, err := PrepareWorkDir(m.cfg.SandboxRoot, id)
		if err != nil {
			return Instance{}, err
		}
		sandboxDir = dir
		prof := filepath.Join(dir, "profile")
		if err := ensureDir(prof); err != nil {
			return Instance{}, err
		}
		profileDir = prof
	}

	var tok string
	if m.cfg.Tokens != nil {
		issued, err := m.cfg.Tokens.Issue(id)
		if err != nil {
			return Instance{}, err
		}
		tok = issued
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = id
	}
	nowStr := m.cfg.Now().UTC().Format(time.RFC3339)

	egress := strings.TrimSpace(req.EgressProxy)
	if egress == "" {
		egress = strings.TrimSpace(m.cfg.DefaultEgressProxy)
	}

	mi := &managedInstance{
		inst: Instance{
			InstanceID:       id,
			AdapterType:      adapter,
			DisplayName:      displayName,
			State:            InstanceStopped,
			PinnedModel:      pinned,
			EffectiveRouting: m.effectiveRoutingLocked(pinned),
			ProfileDir:       profileDir,
			SandboxDir:       sandboxDir,
			Listen:           req.Listen,
			Metadata:         meta,
			PolicyEnforced:   true,
			CreatedAt:        nowStr,
			RequestedMode:    mode,
		},
		argv:        append([]string(nil), req.Argv...),
		egressProxy: egress,
		token:       tok,
	}

	if autoStart {
		if err := m.startInstanceLocked(mi, mode, req.Actor); err != nil {
			if m.cfg.Tokens != nil {
				m.cfg.Tokens.Revoke(id)
			}
			return Instance{}, err
		}
	}

	m.instances[id] = mi
	if err := m.saveStateLocked(); err != nil {
		return Instance{}, err
	}
	return cloneInstance(mi.inst), nil
}

// Start transitions a stopped instance to running in Sandboxed mode.
func (m *InstanceManager) Start(instanceID string) (Instance, error) {
	return m.StartWithMode(instanceID, "", "", "")
}

// StartWithMode starts a stopped instance in the given mode (empty =
// sandboxed). A running instance cannot change mode in place.
func (m *InstanceManager) StartWithMode(instanceID, mode, confirm, actor string) (Instance, error) {
	want, err := NormalizeMode(mode)
	if err != nil {
		return Instance{}, err
	}
	if want == ModeUnsandboxed && confirm != UnsandboxedConfirmWord {
		return Instance{}, ErrConfirmRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	mi, ok := m.instances[instanceID]
	if !ok {
		return Instance{}, ErrInstanceNotFound
	}
	if mi.inst.State == InstanceRunning {
		if mode != "" && want != mi.inst.RequestedMode {
			return Instance{}, ErrModeChangeWhileRunning
		}
		return cloneInstance(mi.inst), nil
	}
	if m.mode == ModeSingleDynamic && m.runningCountLocked() >= 1 {
		return Instance{}, ErrMultiAgentModeRequired
	}
	if m.mode == ModeMultiPinned {
		if mi.inst.PinnedModel == "" {
			return Instance{}, ErrModelPinRequired
		}
		if m.cfg.Arbiter != nil {
			if err := m.cfg.Arbiter.CheckAvailable(mi.inst.PinnedModel); err != nil {
				return Instance{}, err
			}
		}
	}
	if m.cfg.Tokens != nil && mi.token == "" {
		tok, err := m.cfg.Tokens.Issue(instanceID)
		if err != nil {
			return Instance{}, err
		}
		mi.token = tok
	}
	if err := m.startInstanceLocked(mi, want, actor); err != nil {
		_ = m.saveStateLocked()
		return cloneInstance(mi.inst), err
	}
	if err := m.saveStateLocked(); err != nil {
		return Instance{}, err
	}
	return cloneInstance(mi.inst), nil
}

// Restart stops a running instance, waits until its processes are gone, and
// launches it again in the given mode. This is the only way to change the
// mode of a running agent.
func (m *InstanceManager) Restart(instanceID, mode, confirm, actor string) (Instance, error) {
	want, err := NormalizeMode(mode)
	if err != nil {
		return Instance{}, err
	}
	if want == ModeUnsandboxed && confirm != UnsandboxedConfirmWord {
		return Instance{}, ErrConfirmRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.instances[instanceID]
	if !ok {
		return Instance{}, ErrInstanceNotFound
	}
	if mi.inst.State == InstanceRunning {
		if err := m.stopInstanceLocked(mi); err != nil {
			_ = m.saveStateLocked()
			return cloneInstance(mi.inst), err
		}
	}
	if m.mode == ModeSingleDynamic && m.runningCountLocked() >= 1 {
		_ = m.saveStateLocked()
		return cloneInstance(mi.inst), ErrMultiAgentModeRequired
	}
	if m.cfg.Tokens != nil && mi.token == "" {
		tok, err := m.cfg.Tokens.Issue(instanceID)
		if err != nil {
			return Instance{}, err
		}
		mi.token = tok
	}
	if err := m.startInstanceLocked(mi, want, actor); err != nil {
		_ = m.saveStateLocked()
		return cloneInstance(mi.inst), err
	}
	if err := m.saveStateLocked(); err != nil {
		return Instance{}, err
	}
	return cloneInstance(mi.inst), nil
}

// NoteExited records that an instance's process ended on its own.
func (m *InstanceManager) NoteExited(instanceID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mi, ok := m.instances[instanceID]
	if !ok || mi.inst.State != InstanceRunning {
		return
	}
	if m.cfg.Supervisor != nil && m.cfg.Supervisor.Running(instanceID) {
		return
	}
	mi.inst.State = InstanceStopped
	mi.inst.StoppedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	if mi.inst.VerifiedMode != "" {
		mi.inst.LastMode = mi.inst.VerifiedMode
	}
	mi.inst.VerifiedMode = ""
	mi.inst.PID = 0
	mi.inst.ProcessStarted = false
	_ = m.saveStateLocked()
}

// CloseSupervisor stops every supervised agent process.
func (m *InstanceManager) CloseSupervisor() {
	if m != nil && m.cfg.Supervisor != nil {
		m.cfg.Supervisor.Close()
	}
}

// Stop stops a running instance.
func (m *InstanceManager) Stop(instanceID string) (Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	mi, ok := m.instances[instanceID]
	if !ok {
		return Instance{}, ErrInstanceNotFound
	}
	if err := m.stopInstanceLocked(mi); err != nil {
		return Instance{}, err
	}
	if err := m.saveStateLocked(); err != nil {
		return Instance{}, err
	}
	return cloneInstance(mi.inst), nil
}

// Remove stops the instance (if running), revokes its bearer token, and
// removes it from the registry.
func (m *InstanceManager) Remove(instanceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	mi, ok := m.instances[instanceID]
	if !ok {
		return ErrInstanceNotFound
	}
	if mi.inst.State == InstanceRunning {
		if err := m.stopInstanceLocked(mi); err != nil {
			return err
		}
	}
	if m.cfg.Tokens != nil {
		m.cfg.Tokens.Revoke(instanceID)
	}
	mi.token = ""
	delete(m.instances, instanceID)
	return m.saveStateLocked()
}

// PinModel assigns or updates the pinned model ("brain") for an instance.
// Passing an empty string clears the pin (allowed only in ModeSingleDynamic).
func (m *InstanceManager) PinModel(instanceID, model string) (Instance, error) {
	pinned := strings.TrimSpace(model)

	m.mu.Lock()
	defer m.mu.Unlock()

	mi, ok := m.instances[instanceID]
	if !ok {
		return Instance{}, ErrInstanceNotFound
	}
	if m.mode == ModeMultiPinned && pinned == "" {
		return Instance{}, ErrModelPinRequired
	}
	if pinned != "" && m.cfg.Arbiter != nil {
		if err := m.cfg.Arbiter.CheckAvailable(pinned); err != nil {
			return Instance{}, err
		}
	}
	mi.inst.PinnedModel = pinned
	mi.inst.EffectiveRouting = m.effectiveRoutingLocked(pinned)
	if err := m.saveStateLocked(); err != nil {
		return Instance{}, err
	}
	return cloneInstance(mi.inst), nil
}

// Get returns a snapshot of one instance.
func (m *InstanceManager) Get(instanceID string) (Instance, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mi, ok := m.instances[instanceID]
	if !ok {
		return Instance{}, false
	}
	return cloneInstance(mi.inst), true
}

// List returns all managed instances sorted by instance_id.
func (m *InstanceManager) List() []Instance {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := m.sortedIDsLocked()
	out := make([]Instance, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneInstance(m.instances[id].inst))
	}
	return out
}

// TokenFor returns the in-memory bearer token issued for instanceID.
// Tokens are never logged or included in JSON status payloads.
func (m *InstanceManager) TokenFor(instanceID string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mi, ok := m.instances[instanceID]
	if !ok || mi.token == "" {
		return "", false
	}
	return mi.token, true
}

// EffectiveBinding reports the routing mode, pinned model, running state, and
// whether the instance is managed by this InstanceManager.
func (m *InstanceManager) EffectiveBinding(instanceID string) (mode RoutingMode, pinnedModel string, running bool, managed bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mi, ok := m.instances[instanceID]
	if !ok {
		return m.mode, "", false, false
	}
	return m.mode, mi.inst.PinnedModel, mi.inst.State == InstanceRunning, true
}

func (m *InstanceManager) startInstanceLocked(mi *managedInstance, mode, actor string) error {
	if mode == "" {
		mode = ModeSandboxed
	}
	prev := mi.inst.RequestedMode
	mi.inst.RequestedMode = mode
	if actor != "" && (prev != mode || mi.inst.ModeChangedBy == "") {
		mi.inst.ModeChangedBy = actor
		mi.inst.ModeChangedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	}
	mi.inst.VerifiedMode = ""
	mi.inst.SandboxBlockers = nil
	mi.inst.ProcessStarted = false
	mi.inst.PID = 0
	if m.cfg.Supervisor != nil {
		argv := append([]string(nil), mi.argv...)
		if m.cfg.ResolveCommand != nil {
			var err error
			argv, err = m.cfg.ResolveCommand(mi.inst.AdapterType, argv)
			if err != nil && !errors.Is(err, ErrNoAgentCommand) {
				mi.inst.State = InstanceStopped
				return err
			}
		}
		if len(argv) == 0 {
			// No program on this computer for this adapter: keep the
			// instance as a stopped record. Nothing runs, so no mode is
			// verified and no badge can say Sandboxed.
			mi.inst.State = InstanceStopped
			mi.inst.VerifiedMode = ""
			mi.inst.ProcessStarted = false
			mi.inst.SandboxBlockers = []string{"no_agent_program"}
			return nil
		}
		mi.argv = argv
		id := mi.inst.InstanceID
		rep, err := m.cfg.Supervisor.Launch(LaunchRequest{
			InstanceID:  id,
			AdapterType: mi.inst.AdapterType,
			Mode:        mode,
			Argv:        argv,
			WorkDir:     mi.inst.SandboxDir,
			ProfileDir:  mi.inst.ProfileDir,
			Token:       mi.token,
			PinnedModel: mi.inst.PinnedModel,
			RoutingMode: string(m.mode),
			OnExit:      m.NoteExited,
		})
		if err != nil {
			mi.inst.State = InstanceStopped
			var su *SandboxUnavailableError
			if errors.As(err, &su) {
				mi.inst.SandboxBlockers = su.Blockers
			}
			return err
		}
		mi.inst.VerifiedMode = rep.VerifiedMode
		mi.inst.SandboxBackend = rep.Backend
		mi.inst.Limits = rep.Limits
		mi.inst.PID = rep.PID
		mi.inst.ProcessStarted = true
		mi.inst.LastMode = rep.VerifiedMode
	} else if m.cfg.Core != nil && len(mi.argv) > 0 {
		providerEnv := map[string]string{
			"SKEIN_AGENT_ID":     mi.inst.InstanceID,
			"SKEIN_ADAPTER":      mi.inst.AdapterType,
			"SKEIN_ROUTING_MODE": string(m.mode),
		}
		if mi.token != "" {
			providerEnv["SKEIN_AGENT_TOKEN"] = mi.token
		}
		if mi.inst.PinnedModel != "" {
			providerEnv["SKEIN_PINNED_MODEL"] = mi.inst.PinnedModel
		}
		spec := ProcSpec{
			Agent:       mi.inst.InstanceID,
			Argv:        append([]string(nil), mi.argv...),
			Listen:      mi.inst.Listen,
			ProfileDir:  mi.inst.ProfileDir,
			EgressProxy: mi.egressProxy,
			ProviderEnv: providerEnv,
		}
		if err := m.cfg.Core.Start(spec); err != nil {
			return err
		}
	}
	mi.inst.State = InstanceRunning
	mi.inst.StartedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	mi.inst.StoppedAt = ""
	mi.inst.EffectiveRouting = m.effectiveRoutingLocked(mi.inst.PinnedModel)
	return nil
}

func (m *InstanceManager) stopInstanceLocked(mi *managedInstance) error {
	if m.cfg.Supervisor != nil {
		if err := m.cfg.Supervisor.Stop(mi.inst.InstanceID); err != nil {
			return err
		}
	}
	if m.cfg.Core != nil && m.cfg.Core.Running(mi.inst.InstanceID) {
		if err := m.cfg.Core.Stop(mi.inst.InstanceID); err != nil {
			return err
		}
	}
	if mi.inst.State != InstanceStopped {
		mi.inst.State = InstanceStopped
		mi.inst.StoppedAt = m.cfg.Now().UTC().Format(time.RFC3339)
	}
	if mi.inst.VerifiedMode != "" {
		mi.inst.LastMode = mi.inst.VerifiedMode
	}
	mi.inst.VerifiedMode = ""
	mi.inst.PID = 0
	mi.inst.ProcessStarted = false
	return nil
}

func (m *InstanceManager) effectiveRoutingLocked(pinned string) string {
	if m.mode == ModeMultiPinned || pinned != "" {
		return "pinned"
	}
	return "dynamic_pool"
}

func (m *InstanceManager) runningCountLocked() int {
	n := 0
	for _, mi := range m.instances {
		if mi.inst.State == InstanceRunning {
			n++
		}
	}
	return n
}

func (m *InstanceManager) nextInstanceIDLocked(adapter string) string {
	seq := m.nextSeq[adapter]
	for {
		seq++
		cand := fmt.Sprintf("%s-%d", adapter, seq)
		if _, exists := m.instances[cand]; !exists {
			m.nextSeq[adapter] = seq
			return cand
		}
	}
}

func (m *InstanceManager) sortedIDsLocked() []string {
	ids := make([]string, 0, len(m.instances))
	for id := range m.instances {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (m *InstanceManager) saveStateLocked() error {
	if strings.TrimSpace(m.cfg.StatePath) == "" {
		return nil
	}
	ids := m.sortedIDsLocked()
	insts := make([]Instance, 0, len(ids))
	for _, id := range ids {
		insts = append(insts, cloneInstance(m.instances[id].inst))
	}
	payload := persistedDockState{
		Mode:      m.mode,
		Instances: insts,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := m.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.cfg.StatePath)
}

func (m *InstanceManager) loadStateLocked() error {
	raw, err := os.ReadFile(m.cfg.StatePath)
	if err != nil {
		return err
	}
	var st persistedDockState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Mode == ModeSingleDynamic || st.Mode == ModeMultiPinned {
		m.mode = st.Mode
	}
	for _, inst := range st.Instances {
		if !validAgentID(inst.InstanceID) || !validAgentID(inst.AdapterType) {
			continue
		}
		inst.State = InstanceStopped
		if inst.VerifiedMode != "" {
			inst.LastMode = inst.VerifiedMode
		}
		inst.VerifiedMode = ""
		inst.PID = 0
		inst.ProcessStarted = false
		inst.PolicyEnforced = true
		inst.EffectiveRouting = m.effectiveRoutingLocked(inst.PinnedModel)
		m.instances[inst.InstanceID] = &managedInstance{inst: cloneInstance(inst)}
	}
	return nil
}

func validateMetadata(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if !validAgentID(strings.ToLower(strings.TrimSpace(k))) {
			return nil, ErrBadMetadata
		}
		if strings.ContainsAny(v, "\x00\n\r") || len(v) > 256 {
			return nil, ErrBadMetadata
		}
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out, nil
}

func cloneInstance(in Instance) Instance {
	out := in
	if len(in.SandboxBlockers) > 0 {
		out.SandboxBlockers = append([]string(nil), in.SandboxBlockers...)
	}
	if len(in.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(in.Metadata))
		for k, v := range in.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

// PinningRouter wraps a Router to enforce single-agent dynamic-brain routing vs
// explicit multi-agent per-instance model pinning, concurrent slot arbitration,
// and stopped-instance refusal while preserving req.Agent for node policy.
type PinningRouter struct {
	base Router
	mgr  *InstanceManager
}

// NewPinningRouter returns a Router decorator backed by base and mgr.
func NewPinningRouter(base Router, mgr *InstanceManager) *PinningRouter {
	return &PinningRouter{base: base, mgr: mgr}
}

// Route enforces instance lifecycle state, per-instance model pinning, and
// slot arbitration before delegating to the underlying Router with req.Agent
// preserved so policy.MachineAllowed and cloud rules always apply.
func (r *PinningRouter) Route(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	if r.base == nil {
		return CompletionResponse{}, &PolicyRefusal{Rule: "no_model_router"}
	}
	if r.mgr == nil {
		return r.base.Route(ctx, req)
	}

	mode, pinned, running, managed := r.mgr.EffectiveBinding(req.Agent)
	if managed {
		if !running {
			return CompletionResponse{}, &PolicyRefusal{Rule: "instance_not_running"}
		}
		if mode == ModeMultiPinned {
			if pinned == "" {
				return CompletionResponse{}, &PolicyRefusal{Rule: "no_pinned_model"}
			}
			// Hard bind: in multi-agent mode an instance cannot escape its pinned brain.
			req.Model = pinned
		} else if pinned != "" {
			req.Model = pinned
		}
	}

	arbiter := r.mgr.Arbiter()
	release := func() {}
	if arbiter != nil && req.Model != "" {
		rel, err := arbiter.Acquire(req.Model)
		if err != nil {
			return CompletionResponse{}, err
		}
		release = rel
	}
	defer release()

	return r.base.Route(ctx, req)
}

// Models returns the models visible to agent. A pinned instance sees only its
// assigned brain; dynamic-pool instances see the full router pool list.
func (r *PinningRouter) Models(ctx context.Context, agent string) ([]ModelInfo, error) {
	if r.base == nil {
		return []ModelInfo{}, nil
	}
	models, err := r.base.Models(ctx, agent)
	if err != nil {
		return nil, err
	}
	if r.mgr == nil {
		return models, nil
	}
	mode, pinned, _, managed := r.mgr.EffectiveBinding(agent)
	if managed && (mode == ModeMultiPinned || pinned != "") && pinned != "" {
		for _, mi := range models {
			if mi.ID == pinned {
				return []ModelInfo{mi}, nil
			}
		}
		return []ModelInfo{{ID: pinned, Object: ObjectModel, OwnedBy: "swarm-pinned"}}, nil
	}
	return models, nil
}

// SetSupervisor attaches the real process supervisor and command resolver.
func (m *InstanceManager) SetSupervisor(s Supervisor, resolve func(adapter string, argv []string) ([]string, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.Supervisor = s
	m.cfg.ResolveCommand = resolve
}

// Supervisor returns the attached supervisor, if any.
func (m *InstanceManager) Supervisor() Supervisor {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Supervisor
}
