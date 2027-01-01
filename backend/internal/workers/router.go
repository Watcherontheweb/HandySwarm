package workers

import (
	"context"
	"fmt"
	"skeinworks/shim/pkg/bugreport"
	"strings"
	"sync"
)

// Agent software a bot can be answered by. "" and "direct" both mean the bot
// talks straight to the local model engine.
const (
	AgentDirect   = "direct"
	AgentHermes   = "hermes"
	AgentOpenClaw = "openclaw"
	AgentOpenCode = "opencode"
)

// AgentChoice is one entry in the "answers with" list.
type AgentChoice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// AgentChoices lists the agent software a bot can use, direct first.
func AgentChoices() []AgentChoice {
	return []AgentChoice{
		{AgentDirect, "Local model (direct)"},
		{AgentHermes, "Hermes"},
		{AgentOpenCode, "OpenCode"},
		{AgentOpenClaw, "OpenClaw"},
	}
}

// NormalizeAgent returns the stored form of an agent choice: "" for direct,
// otherwise the lower-case id. ok is false for an unknown name.
func NormalizeAgent(s string) (id string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", AgentDirect:
		return "", true
	case AgentHermes, AgentOpenClaw, AgentOpenCode:
		return s, true
	}
	return "", false
}

// AgentStatus is a plain-English view of whether a bot can talk through one agent.
type AgentStatus struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Connected bool   `json:"connected"` // a chat sent now would reach the agent
	Detail    string `json:"detail"`
	// Address is the agent's address for agents that run as their own service (no secrets).
	Address string `json:"address,omitempty"`
	// Configurable is true when the address can be set from the app.
	Configurable bool `json:"configurable,omitempty"`
}

// AgentRunner is an Adapter that answers bot chats through agent software.
type AgentRunner interface {
	Adapter
	Status(ctx context.Context) AgentStatus
}

// Router sends each job to the agent software its bot is set to. A bot set to
// "direct" (or any bot created before agent choice existed) goes to the local
// model engine exactly as before.
type Router struct {
	direct *LLM
	mu     sync.Mutex
	agents map[string]AgentRunner
	owner  map[string]Adapter // job id -> adapter that is running it
}

// NewRouter wraps the direct model adapter. Register agent runners with Add.
func NewRouter(direct *LLM) *Router {
	return &Router{direct: direct, agents: map[string]AgentRunner{}, owner: map[string]Adapter{}}
}

// Add registers the runner for an agent id (hermes, opencode, openclaw).
func (r *Router) Add(id string, a AgentRunner) {
	r.mu.Lock()
	r.agents[id] = a
	r.mu.Unlock()
}

// Direct returns the direct model adapter.
func (r *Router) Direct() *LLM { return r.direct }

// Agent returns the runner registered for id.
func (r *Router) Agent(id string) (AgentRunner, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.agents[id]
	return a, ok
}

func (r *Router) Name() string { return r.direct.Name() }

func (r *Router) Health(ctx context.Context) Health { return r.direct.Health(ctx) }

func (r *Router) Cancel(ctx context.Context, jobID string) error {
	r.mu.Lock()
	a := r.owner[jobID]
	r.mu.Unlock()
	if a == nil {
		return fmt.Errorf("job %s is not running", jobID)
	}
	return a.Cancel(ctx, jobID)
}

// Dispatch picks the adapter for the job's agent software.
func (r *Router) Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error) {
	id, _ := NormalizeAgent(req.AgentSoftware)
	if req.Answer != nil {
		id = ""
	}
	var a Adapter = r.direct
	if id != "" {
		runner, ok := r.Agent(id)
		if !ok {
			return refuse(fmt.Sprintf("This bot is set to answer through %s, which isn't available in this build. Open the bot's settings and choose another option.", id)), nil
		}
		a = runner
	}
	bugreport.Debug("routing", "dispatch kind=%s agent=%s", req.Kind, id)
	stream, err := a.Dispatch(ctx, req)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.owner[req.JobID] = a
	r.mu.Unlock()
	out := make(chan Event, 16)
	go func() {
		defer close(out)
		defer func() {
			r.mu.Lock()
			delete(r.owner, req.JobID)
			r.mu.Unlock()
		}()
		for ev := range stream {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// refuse returns a finished stream that tells the user why nothing ran.
func refuse(msg string) <-chan Event {
	out := make(chan Event, 3)
	out <- Event{Type: EvStarted, Worker: "agent-unavailable", Phase: "error"}
	out <- Event{Type: EvChunk, Text: msg, Phase: "error"}
	out <- Event{Type: EvFailed, Phase: "failed", Error: msg}
	close(out)
	return out
}

// AgentStatuses reports every agent choice, direct first.
func (r *Router) AgentStatuses(ctx context.Context) []AgentStatus {
	out := []AgentStatus{}
	for _, c := range AgentChoices() {
		if c.ID == AgentDirect {
			h := r.direct.Health(ctx)
			out = append(out, AgentStatus{ID: c.ID, Label: c.Label, Connected: h.OK, Detail: h.Detail})
			continue
		}
		if a, ok := r.Agent(c.ID); ok {
			s := a.Status(ctx)
			s.ID, s.Label = c.ID, c.Label
			out = append(out, s)
			continue
		}
		out = append(out, AgentStatus{ID: c.ID, Label: c.Label, Detail: "Not available in this build."})
	}
	return out
}

// LineStatus reports how the own-line bots map onto the model server's lines.
func (r *Router) LineStatus(ctx context.Context, ownBots []string) LineStatus {
	return r.direct.Lines().Status(ctx, r.direct.Endpoint(), ownBots)
}

// SetAgentAddress changes where an agent that runs as its own service listens.
func (r *Router) SetAgentAddress(id, address, apiKey string) error {
	a, ok := r.Agent(id)
	if !ok {
		return fmt.Errorf("unknown agent")
	}
	c, ok := a.(interface {
		SetAddress(address, apiKey string) error
	})
	if !ok {
		return fmt.Errorf("this agent has no address to set")
	}
	return c.SetAddress(address, apiKey)
}

// OpenClawStub is the honest placeholder for OpenClaw: the dock can list it,
// but no chat path to a running OpenClaw exists yet.
type OpenClawStub struct{}

func (OpenClawStub) Name() string { return "openclaw" }
func (OpenClawStub) Dispatch(context.Context, JobRequest) (<-chan Event, error) {
	return refuse("OpenClaw is listed as an agent choice, but bot chats can't reach it yet. Open this bot's settings and choose Hermes, OpenCode, or the local model."), nil
}
func (OpenClawStub) Cancel(context.Context, string) error { return fmt.Errorf("nothing is running") }
func (OpenClawStub) Health(context.Context) Health {
	return Health{Adapter: "openclaw", OK: false, Detail: "not connected for bot chats"}
}
func (OpenClawStub) Status(context.Context) AgentStatus {
	return AgentStatus{Connected: false, Detail: "Not connected: chats to a bot set to OpenClaw are refused with a clear message until a chat connector is built."}
}
