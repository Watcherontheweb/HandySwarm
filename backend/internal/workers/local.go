package workers

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Local is the in-process adapter: a deterministic runner with the full job lifecycle (started → tool calls →
// streamed reply → done), real cancellation, and timings scaled by Delay (1 = human-watchable; tests use ~0.01).
// It stands in for skeind until the box is wired to the real worker queue.
type Local struct {
	mu      sync.Mutex
	delay   float64
	running map[string]context.CancelFunc
}

// NewLocal returns a Local adapter.
func NewLocal(delay float64) *Local {
	if delay <= 0 {
		delay = 1
	}
	return &Local{delay: delay, running: map[string]context.CancelFunc{}}
}

// SetDelay changes the timing multiplier for jobs dispatched afterwards.
func (l *Local) SetDelay(d float64) { l.mu.Lock(); l.delay = d; l.mu.Unlock() }

func (l *Local) Name() string { return "local" }

func (l *Local) Health(context.Context) Health {
	l.mu.Lock()
	n := len(l.running)
	l.mu.Unlock()
	return Health{Adapter: "local", OK: true, Workers: 1, Queue: n, Detail: "in-process runner"}
}

func (l *Local) Cancel(_ context.Context, jobID string) error {
	l.mu.Lock()
	c := l.running[jobID]
	l.mu.Unlock()
	if c == nil {
		return fmt.Errorf("job %s is not running", jobID)
	}
	c()
	return nil
}

func (l *Local) Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error) {
	jobCtx, cancel := context.WithCancel(context.Background()) // cancelled only by Cancel
	l.mu.Lock()
	if _, dup := l.running[req.JobID]; dup {
		l.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("job %s is already running", req.JobID)
	}
	l.running[req.JobID] = cancel
	delay := l.delay
	l.mu.Unlock()
	out := make(chan Event, 8)
	go func() {
		defer close(out)
		defer func() { l.mu.Lock(); delete(l.running, req.JobID); l.mu.Unlock(); cancel() }()
		send := func(e Event) bool {
			select {
			case out <- e:
				return true
			case <-ctx.Done(): // the server stopped listening (shutdown)
				return false
			}
		}
		// wait sleeps ms (scaled); false if the job was cancelled or the listener went away.
		wait := func(ms int) bool {
			select {
			case <-time.After(time.Duration(float64(ms)*delay) * time.Millisecond):
				return true
			case <-jobCtx.Done():
				return false
			case <-ctx.Done():
				return false
			}
		}
		canceled := func() { send(Event{Type: EvCanceled, Phase: "canceled"}) }
		if !send(Event{Type: EvStarted, Worker: req.AgentName + " (local runner)", Phase: "starting"}) {
			return
		}
		if !wait(400) {
			canceled()
			return
		}
		n := len(req.Tools)
		for i, t := range req.Tools {
			id := fmt.Sprintf("%s-t%d", req.JobID, i+1)
			send(Event{Type: EvToolStart, Tool: &ToolEvt{ID: id, Name: t.Name, Args: t.Args}, Phase: "tool: " + t.Name, Progress: float64(i) / float64(n+1)})
			ms := toolMS[t.Name]
			if ms == 0 {
				ms = 300
			}
			if !wait(ms) {
				send(Event{Type: EvToolEnd, Tool: &ToolEvt{ID: id, Name: t.Name, Status: "error", Result: "Canceled"}})
				canceled()
				return
			}
			send(Event{Type: EvToolEnd, Tool: &ToolEvt{ID: id, Name: t.Name, Status: "ok", Result: toolResult(t.Name, req), DurationMS: ms}, Progress: float64(i+1) / float64(n+1)})
		}
		words := tokenRE.FindAllString(reply(req), -1)
		for i := 0; i < len(words); i += 3 {
			if !wait(45) {
				canceled()
				return
			}
			chunk := strings.Join(words[i:min(len(words), i+3)], "")
			send(Event{Type: EvChunk, Text: chunk, Phase: "writing", Progress: float64(n)/float64(n+1) + float64(i)/float64(len(words))/float64(n+1), TokensOut: (i + 3) / 2})
		}
		send(Event{Type: EvDone, Phase: "done", Progress: 1, TokensIn: len(strings.Fields(req.Prompt)) * 2, TokensOut: len(words) / 2})
	}()
	return out, nil
}

var tokenRE = regexp.MustCompile(`\s+|\S+`)

var toolMS = map[string]int{"search_web": 640, "web_fetch": 520, "read_file": 400, "run_tests": 5200, "lint": 900, "review_diff": 900, "queue_job": 120, "explain": 200}

func toolResult(name string, req JobRequest) string {
	switch name {
	case "search_web":
		return "3 results from approved sources"
	case "web_fetch":
		return "1 page fetched (text only)"
	case "read_file":
		return "182 lines"
	case "run_tests":
		return "tsc --strict: 0 errors · vite build: ok"
	case "lint", "review_diff":
		return "0 findings"
	case "queue_job":
		return "queued for the next free coder"
	}
	return "ok"
}

func reply(req JobRequest) string {
	short := Shorten(req.Prompt, 60)
	tool := ""
	if len(req.Tools) > 0 {
		tool = req.Tools[0].Name
	}
	switch {
	case req.ApprovedBy != "" && tool == "search_web":
		return fmt.Sprintf("Thank you, %s. Here are three kid-safe results for \"%s\", with captions for the report.", req.ApprovedBy, short)
	case tool == "search_web" || tool == "web_fetch":
		return fmt.Sprintf("I looked that up: three sources agree on \"%s\". Summary and links are above.", short)
	case tool == "run_tests":
		return fmt.Sprintf("Done: I read the relevant files for \"%s\", made the change and the checks are green. Passing the diff to Checker.", short)
	case tool == "lint":
		return "Checked the current diff: no findings. Passing it to Aide."
	case tool == "queue_job":
		return fmt.Sprintf("Logged \"%s\" as a queue item. I'll include it in the next digest.", short)
	case tool == "explain":
		return fmt.Sprintf("Here's how \"%s\" works, explained without the web.", short)
	case req.Kind == "dm":
		return fmt.Sprintf("Understood, %s. \"%s\" — I'll handle it and report back here.", req.RequesterName, short)
	default:
		return fmt.Sprintf("Noted. I'll pick up \"%s\" and report back in this room.", short)
	}
}
