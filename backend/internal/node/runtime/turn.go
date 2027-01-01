package runtime

import (
	"context"
	"errors"
	"sync"

	"skeinworks/shim/internal/node/turn"
)

// Model is the seam to whatever produces tokens. Generate returns a channel of chunks;
// the channel is closed when the model is finished. Chunk.Err, when non-nil, ends the run.
type Model interface {
	Generate(ctx context.Context, prompt string) (<-chan Chunk, error)
}

// Chunk is one piece of model output.
type Chunk struct {
	Text string
	Err  error
}

// Event types, in the order a healthy run produces them.
const (
	EventStarted  = "started"
	EventChunk    = "chunk"
	EventDone     = "done"
	EventFailed   = "failed"
	EventCanceled = "canceled"
)

// Event is one line of a run's stream. The JSON tags match the shape used by the GUI
// stream reader (type, text, error) so the front end works unchanged.
// RouteMeta carries optional Frontman/Specialist routing metadata on a turn's
// started event so the Chat UI can show who is answering and whether Frontman
// delegated the turn to a specialist.
type RouteMeta struct {
	Handler        string `json:"handler"`
	RoleLabel      string `json:"role_label"`
	Category       string `json:"category"`
	Delegated      bool   `json:"delegated"`
	Fallback       bool   `json:"fallback,omitempty"`
	FallbackReason string `json:"fallback_reason,omitempty"`
	EngineID       string `json:"engine_id,omitempty"`
	Model          string `json:"model,omitempty"`
	Reason         string `json:"reason,omitempty"`
	// Capability is the Frontman check of what the task needs vs. what the swarm can do.
	Capability any `json:"capability,omitempty"`
}

type Event struct {
	Type  string     `json:"type"`
	Text  string     `json:"text,omitempty"`
	Error string     `json:"error,omitempty"`
	Route *RouteMeta `json:"route,omitempty"`
}

// ErrToolsNotAllowed is returned when a job carries any tool: tool sets are forced empty.
var ErrToolsNotAllowed = errors.New("runtime: tool sets are forced empty in this gate")

// Job carries a turn request plus the prompt and any tools. Request has no Tools field,
// so tools travel here; a non-empty Tools is refused.
type Job struct {
	Request turn.Request
	Prompt  string
	Tools   []string
}

// Runner starts turns against a model, checking request validity and the lease fence.
type Runner struct {
	Model Model
	Facts turn.Facts
	Fence *turn.Table
}

// StartJob refuses a job that carries any tool, then starts the turn.
func (r *Runner) StartJob(ctx context.Context, job Job) (*Run, error) {
	if len(job.Tools) != 0 {
		return nil, ErrToolsNotAllowed
	}
	return r.Start(ctx, job.Request, job.Prompt)
}

// Start validates the request, checks the lease fence, asks the model for tokens and
// streams them. It refuses with the turn.Valid error when the request is no longer valid
// and with turn.ErrStaleLease when the fence check fails.
func (r *Runner) Start(ctx context.Context, req turn.Request, prompt string) (*Run, error) {
	if err := turn.Valid(r.Facts, req); err != nil {
		return nil, err
	}
	if err := r.checkFence(req); err != nil {
		return nil, err
	}

	modelCtx, cancel := context.WithCancel(ctx)
	run := &Run{
		events: make(chan Event),
		cancel: cancel,
	}

	ch, err := r.Model.Generate(modelCtx, prompt)
	if err != nil {
		// The model refused: end the run with a failed event, never echoing the prompt.
		go func() {
			defer close(run.events)
			run.send(Event{Type: EventStarted})
			run.send(Event{Type: EventFailed, Error: "model refused"})
		}()
		return run, nil
	}

	go r.stream(run, modelCtx, req, ch)
	return run, nil
}

// checkFence re-checks the lease fence; a nil fence is allowed (no lease required).
func (r *Runner) checkFence(req turn.Request) error {
	if r.Fence == nil {
		return nil
	}
	return r.Fence.Check(req.Conversation, req.LeaseToken)
}

// stream forwards chunks, re-checking the fence and request validity before each one.
func (r *Runner) stream(run *Run, modelCtx context.Context, req turn.Request, ch <-chan Chunk) {
	defer close(run.events)
	run.send(Event{Type: EventStarted})

	for {
		// Cancellation wins: if the model context is done, end with canceled.
		select {
		case <-modelCtx.Done():
			run.send(Event{Type: EventCanceled})
			return
		default:
		}

		select {
		case <-modelCtx.Done():
			run.send(Event{Type: EventCanceled})
			return
		case c, ok := <-ch:
			// Re-check cancellation after a send so a late chunk cannot slip through.
			if modelCtx.Err() != nil {
				run.send(Event{Type: EventCanceled})
				return
			}
			if !ok {
				run.send(Event{Type: EventDone})
				return
			}
			if c.Err != nil {
				run.send(Event{Type: EventFailed, Error: "model error"})
				return
			}
			// Re-check the fence and request validity before forwarding each chunk.
			if err := r.checkFence(req); err != nil {
				run.cancel()
				run.send(Event{Type: EventFailed, Error: err.Error()})
				return
			}
			if err := turn.Valid(r.Facts, req); err != nil {
				run.cancel()
				run.send(Event{Type: EventFailed, Error: err.Error()})
				return
			}
			run.send(Event{Type: EventChunk, Text: c.Text})
		}
	}
}

// Run is a started turn. Events yields started, then chunks, then exactly one terminal
// event (done, failed or canceled) and the channel closes.
type Run struct {
	events chan Event
	cancel context.CancelFunc
	once   sync.Once
}

// Events returns the stream of events for this run.
func (r *Run) Events() <-chan Event {
	return r.events
}

// Cancel cancels the model context; the run ends with canceled and nothing more is
// forwarded. Cancel after the end is a no-op.
func (r *Run) Cancel() {
	r.once.Do(r.cancel)
}

// send forwards one event. The channel is only closed by the stream goroutine after the
// terminal event, so send always succeeds while the run is live.
func (r *Run) send(e Event) {
	r.events <- e
}
