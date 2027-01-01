// Sleep-to-zero agent wiring for skein-node. Idle agents hold no model or
// engine resources: they are registered sleeping, woken on demand by a chat
// message or a routed task, or ahead of a scheduled task, answer every queued
// caller, and sleep again after reporting results.
//
// Time comes only from an injected clock. This file starts no ticker of its
// own: the single node ticker in cmd/skein-node drives Sweep, which performs
// scheduled wake-ahead and idle unloading through the existing model
// lifecycle start/stop hooks.
package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	DefaultAgentIdleAfterMs = int64(10 * 60 * 1000)
	DefaultAgentWakeAheadMs = int64(60 * 1000)
)

var (
	ErrAgentSleepUnknownAgent = errors.New("agentsleep: unknown agent")
	ErrAgentSleepBadConfig    = errors.New("agentsleep: invalid configuration")
	ErrAgentSleepNoAgent      = errors.New("agentsleep: no agent named")
)

// AgentSleepState is the UI-visible state of one agent.
type AgentSleepState string

const (
	AgentStateSleeping AgentSleepState = "sleeping"
	AgentStateWaking   AgentSleepState = "waking"
	AgentStateAwake    AgentSleepState = "awake"
)

// AgentRequest is one queued call to an agent: a chat message or a routed task.
type AgentRequest struct {
	ID      string `json:"id,omitempty"`
	AgentID string `json:"agent_id"`
	Kind    string `json:"kind,omitempty"`
	Body    string `json:"body,omitempty"`
}

// AgentAnswer is the result reported back to a queued caller.
type AgentAnswer struct {
	RequestID string `json:"request_id"`
	AgentID   string `json:"agent_id"`
	Answer    string `json:"answer,omitempty"`
	Err       string `json:"error,omitempty"`
}

// AgentSleepStatus is the read-only per-agent view served to the front end.
type AgentSleepStatus struct {
	AgentID      string          `json:"agent_id"`
	State        AgentSleepState `json:"state"`
	Queued       int             `json:"queued"`
	ScheduledMs  int64           `json:"scheduled_ms,omitempty"`
	LastActiveMs int64           `json:"last_active_ms"`
}

// AgentSweepResult reports what one idle/wake-ahead sweep did.
type AgentSweepResult struct {
	Woke   []string           `json:"woke,omitempty"`
	Slept  []string           `json:"slept,omitempty"`
	States []AgentSleepStatus `json:"states"`
}

// AgentSleepConfig wires the manager to the node clock and the model
// lifecycle. Start and Stop unload or load the agent's model/engine
// resources; Handle answers one request while the agent is awake.
type AgentSleepConfig struct {
	Clock       func() int64
	IdleAfterMs int64
	WakeAheadMs int64
	Start       func(ctx context.Context, agentID string) error
	Stop        func(ctx context.Context, agentID string) error
	Handle      func(ctx context.Context, req AgentRequest) (string, error)
}

type agentSleepManager struct {
	mu     sync.Mutex
	cfg    AgentSleepConfig
	agents map[string]*agentSleepEntry
}

type agentSleepEntry struct {
	id           string
	state        AgentSleepState
	lastActiveMs int64
	scheduledMs  int64
	queue        []AgentRequest
	answers      []AgentAnswer
}

// NewAgentSleepManager validates cfg and returns a manager with no agents.
func NewAgentSleepManager(cfg AgentSleepConfig) (*agentSleepManager, error) {
	if cfg.Clock == nil {
		return nil, ErrAgentSleepBadConfig
	}
	if cfg.IdleAfterMs <= 0 {
		cfg.IdleAfterMs = DefaultAgentIdleAfterMs
	}
	if cfg.WakeAheadMs < 0 {
		cfg.WakeAheadMs = DefaultAgentWakeAheadMs
	}
	return &agentSleepManager{cfg: cfg, agents: map[string]*agentSleepEntry{}}, nil
}

// Register adds an agent in the sleeping state: it holds no hardware.
func (m *agentSleepManager) Register(agentID string) error {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return ErrAgentSleepNoAgent
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.agents[id]; ok {
		return nil
	}
	m.agents[id] = &agentSleepEntry{id: id, state: AgentStateSleeping}
	return nil
}

// Wake loads the agent's resources now, ahead of any queued work.
func (m *agentSleepManager) Wake(ctx context.Context, agentID string) error {
	id := strings.TrimSpace(agentID)
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.agents[id]
	if !ok {
		return ErrAgentSleepUnknownAgent
	}
	return m.wakeLocked(ctx, e)
}

// Submit queues one request and wakes the agent if it is sleeping. The agent
// answers every queued request while awake; callers collect the answers with
// TakeAnswers, which also puts the agent back to sleep once it has reported.
func (m *agentSleepManager) Submit(ctx context.Context, req AgentRequest) ([]AgentAnswer, error) {
	id := strings.TrimSpace(req.AgentID)
	if id == "" {
		return nil, ErrAgentSleepNoAgent
	}
	m.mu.Lock()
	e, ok := m.agents[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrAgentSleepUnknownAgent
	}
	r := req
	r.AgentID = id
	if strings.TrimSpace(r.ID) == "" {
		r.ID = fmt.Sprintf("%s-%d", id, len(e.queue)+len(e.answers)+1)
	}
	e.queue = append(e.queue, r)
	if err := m.wakeLocked(ctx, e); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	pending := append([]AgentRequest(nil), e.queue...)
	e.queue = nil
	m.mu.Unlock()

	var answers []AgentAnswer
	for _, q := range pending {
		a := AgentAnswer{RequestID: q.ID, AgentID: q.AgentID}
		if m.cfg.Handle != nil {
			out, err := m.cfg.Handle(ctx, q)
			a.Answer = out
			if err != nil {
				a.Err = err.Error()
			}
		}
		answers = append(answers, a)
	}

	m.mu.Lock()
	e.answers = append(e.answers, answers...)
	e.lastActiveMs = m.cfg.Clock()
	m.mu.Unlock()
	return answers, nil
}

// TakeAnswers drains the reported answers for one agent and, once nothing is
// queued and no wake is imminent, sleeps the agent again.
func (m *agentSleepManager) TakeAnswers(ctx context.Context, agentID string) ([]AgentAnswer, error) {
	id := strings.TrimSpace(agentID)
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.agents[id]
	if !ok {
		return nil, ErrAgentSleepUnknownAgent
	}
	out := e.answers
	e.answers = nil
	if len(e.queue) == 0 && !m.wakeSoonLocked(e) {
		_ = m.sleepLocked(ctx, e)
	}
	return out, nil
}

// ScheduleWake records the next time an agent is expected to be called. The
// sweep wakes it strictly inside the wake-ahead window before that moment.
func (m *agentSleepManager) ScheduleWake(agentID string, atMs int64) error {
	id := strings.TrimSpace(agentID)
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.agents[id]
	if !ok {
		return ErrAgentSleepUnknownAgent
	}
	e.scheduledMs = atMs
	return nil
}

// Sweep wakes agents whose scheduled task is strictly inside the wake-ahead
// window and sleeps agents that have been idle past IdleAfterMs. It is driven
// by the node's single ticker; it never reads the wall clock directly.
func (m *agentSleepManager) Sweep(ctx context.Context) AgentSweepResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.cfg.Clock()
	var woke, slept []string
	for _, id := range m.sortedLocked() {
		e := m.agents[id]
		if e.state == AgentStateSleeping && m.wakeSoonLocked(e) {
			if err := m.wakeLocked(ctx, e); err == nil {
				woke = append(woke, id)
			}
			continue
		}
		if e.state == AgentStateAwake && now-e.lastActiveMs >= m.cfg.IdleAfterMs {
			if err := m.sleepLocked(ctx, e); err == nil {
				slept = append(slept, id)
			}
		}
	}
	return AgentSweepResult{Woke: woke, Slept: slept, States: m.statusLocked()}
}

// Status returns a deterministic per-agent view for the front end.
func (m *agentSleepManager) Status() []AgentSleepStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *agentSleepManager) wakeLocked(ctx context.Context, e *agentSleepEntry) error {
	if e.state != AgentStateSleeping {
		return nil
	}
	e.state = AgentStateWaking
	if m.cfg.Start != nil {
		if err := m.cfg.Start(ctx, e.id); err != nil {
			e.state = AgentStateSleeping
			return err
		}
	}
	e.state = AgentStateAwake
	e.lastActiveMs = m.cfg.Clock()
	return nil
}

func (m *agentSleepManager) sleepLocked(ctx context.Context, e *agentSleepEntry) error {
	if e.state != AgentStateAwake {
		return nil
	}
	if m.cfg.Stop != nil {
		if err := m.cfg.Stop(ctx, e.id); err != nil {
			return err
		}
	}
	e.state = AgentStateSleeping
	return nil
}

// wakeSoonLocked reports whether the agent's next scheduled call is strictly
// inside the wake-ahead window: a call exactly WakeAheadMs away is not yet due.
func (m *agentSleepManager) wakeSoonLocked(e *agentSleepEntry) bool {
	if e.scheduledMs == 0 {
		return false
	}
	now := m.cfg.Clock()
	if e.scheduledMs < now {
		return false
	}
	return e.scheduledMs-now < m.cfg.WakeAheadMs
}

func (m *agentSleepManager) sortedLocked() []string {
	ids := make([]string, 0, len(m.agents))
	for id := range m.agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (m *agentSleepManager) statusLocked() []AgentSleepStatus {
	out := make([]AgentSleepStatus, 0, len(m.agents))
	for _, id := range m.sortedLocked() {
		e := m.agents[id]
		out = append(out, AgentSleepStatus{
			AgentID:      e.id,
			State:        e.state,
			Queued:       len(e.queue),
			ScheduledMs:  e.scheduledMs,
			LastActiveMs: e.lastActiveMs,
		})
	}
	return out
}
