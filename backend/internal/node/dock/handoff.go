// Package dock: coordinator hand-off between agents inside a room.
//
// Rules enforced here (gate 3 shared contracts):
//   - R3: single-user is the default; a hand-off never widens who may act.
//   - CONTRACTS 6/11: no secret or plaintext message body is written to a log,
//     an error string or a test fixture beyond the synthetic example data.
//   - Default deny: an agent that is not a room member, or whose dock is
//     unhealthy or disabled, is refused. Nothing is approved by a timer, an
//     agent or the server.
//
// The task text is untrusted plain text: it is passed through byte-for-byte to
// the injected sender and never interpreted, parsed or executed here. The
// reply is posted back as plain text. Scheduled jobs reported by an agent are
// listed read-only: a schedule is a report, it never grants power and never
// admits an agent to a room.
package dock

import (
	"context"
	"errors"
	"fmt"
)

// Rooms answers room membership. Membership is only ever created by an admin
// adding an agent to a room (D121); a schedule, an agent or the server can
// never add a member. The seam is injected so no real directory is read.
type Rooms interface {
	Member(room, agent string) (bool, error)
}

// DockStatus says whether an agent's dock may take work.
type DockStatus struct {
	Healthy bool
	Enabled bool
}

// DockHealth reports an agent's dock status. The seam is injected.
type DockHealth interface {
	Status(agent string) (DockStatus, bool)
}

// ScheduledJob is a job an agent reports on its own schedule. A schedule is a
// report only: it never grants power, never admits an agent to a room and is
// never a reason to lift a restriction.
type ScheduledJob struct {
	ID   string
	When string
	Text string
}

// JobSource lists the jobs an agent reports. The seam is injected.
type JobSource interface {
	Jobs(agent string) ([]ScheduledJob, error)
}

// HandoffSender delivers the untrusted task text to an agent and returns the
// agent's plain-text reply. The seam is injected: nothing here starts a real
// agent process or opens a real socket.
type HandoffSender interface {
	Send(ctx context.Context, room, from, agentID, task string) (string, error)
}

// HandoffReply is the plain-text reply posted back to the room.
type HandoffReply struct {
	Room  string
	Agent string
	Text  string
}

var (
	ErrNotRoomMember = errors.New("dock: the agent is not a member of the room")
	ErrDockUnhealthy = errors.New("dock: the agent's dock is unhealthy")
	ErrDockDisabled  = errors.New("dock: the agent's dock is disabled")
	ErrNoDockStatus  = errors.New("dock: no dock status is known for the agent")
)

// CoordinatorConfig wires the seams a Coordinator needs. Every seam is
// injected; a Coordinator never starts a process, opens a socket or reads a
// home directory.
type CoordinatorConfig struct {
	Rooms  Rooms
	Health DockHealth
	Jobs   JobSource
	Sender HandoffSender
}

// Coordinator hands work between agents inside a room.
type Coordinator struct {
	rooms  Rooms
	health DockHealth
	jobs   JobSource
	sender HandoffSender
}

// NewCoordinator builds a Coordinator from injected seams.
func NewCoordinator(cfg CoordinatorConfig) (*Coordinator, error) {
	if cfg.Rooms == nil {
		return nil, errors.New("dock: coordinator needs a rooms source")
	}
	if cfg.Health == nil {
		return nil, errors.New("dock: coordinator needs a dock health source")
	}
	if cfg.Sender == nil {
		return nil, errors.New("dock: coordinator needs a handoff sender")
	}
	return &Coordinator{rooms: cfg.Rooms, health: cfg.Health, jobs: cfg.Jobs, sender: cfg.Sender}, nil
}

// Handoff passes the untrusted task text to an agent that an admin added to
// the room, and returns the agent's plain-text reply. It is refused when the
// agent is not a room member, or when its dock is unhealthy or disabled. The
// task text is passed through byte-for-byte and never interpreted here.
func (c *Coordinator) Handoff(ctx context.Context, room, from, agentID string, task string) (HandoffReply, error) {
	if room == "" || from == "" || agentID == "" {
		return HandoffReply{}, errors.New("dock: handoff needs a room, a sender and an agent")
	}
	member, err := c.rooms.Member(room, agentID)
	if err != nil {
		return HandoffReply{}, fmt.Errorf("dock: room membership is unknown: %w", err)
	}
	if !member {
		return HandoffReply{}, ErrNotRoomMember
	}
	status, ok := c.health.Status(agentID)
	if !ok {
		return HandoffReply{}, ErrNoDockStatus
	}
	if !status.Healthy {
		return HandoffReply{}, ErrDockUnhealthy
	}
	if !status.Enabled {
		return HandoffReply{}, ErrDockDisabled
	}
	text, err := c.sender.Send(ctx, room, from, agentID, task)
	if err != nil {
		return HandoffReply{}, fmt.Errorf("dock: the handoff was refused: %w", err)
	}
	return HandoffReply{Room: room, Agent: agentID, Text: text}, nil
}

// Jobs lists the jobs an agent reports, read-only. The returned slice is a
// copy: a caller cannot add, remove or edit a job through it, and a schedule
// never grants power.
func (c *Coordinator) Jobs(agentID string) ([]ScheduledJob, error) {
	if c.jobs == nil {
		return nil, nil
	}
	jobs, err := c.jobs.Jobs(agentID)
	if err != nil {
		return nil, fmt.Errorf("dock: the job list is unreadable: %w", err)
	}
	return append([]ScheduledJob(nil), jobs...), nil
}
