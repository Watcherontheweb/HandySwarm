package runtime

// G7-52 runtime coverage tests (written by the lander after the coder's test
// file added no coverage and repeated an existing tool-set test). The tests
// drive stream directly with a context whose cancellation is observed only
// from the second check on, so the late-cancellation branches run without
// sleeps or timers. Synthetic data only.

import (
	"context"
	"errors"
	"testing"
	"time"

	"skeinworks/shim/internal/node/turn"
)

// g752LateCtx reports not-done on its first Done call and done afterwards.
type g752LateCtx struct {
	context.Context
	calls int
	done  chan struct{}
	// chunkOnly keeps every Done channel nil, so a ready chunk is received
	// and the cancellation is only seen by the check after the receive.
	chunkOnly bool
}

func newG752LateCtx() *g752LateCtx {
	d := make(chan struct{})
	close(d)
	return &g752LateCtx{Context: context.Background(), done: d}
}

func (c *g752LateCtx) Done() <-chan struct{} {
	c.calls++
	if c.calls == 1 || c.chunkOnly {
		return nil
	}
	return c.done
}

func (c *g752LateCtx) Err() error { return context.Canceled }

func g752Run() *Run {
	return &Run{events: make(chan Event, 8), cancel: func() {}}
}

func g752Collect(t *testing.T, run *Run) []Event {
	t.Helper()
	var out []Event
	timeout := time.After(5 * time.Second)
	for {
		select {
		case e, ok := <-run.events:
			if !ok {
				return out
			}
			out = append(out, e)
		case <-timeout:
			t.Fatal("stream did not close its events")
		}
	}
}

func TestG7Runtime52_CancelSeenBySecondSelect(t *testing.T) {
	r := &Runner{Facts: newFacts()}
	run := g752Run()
	ch := make(chan Chunk)
	r.stream(run, newG752LateCtx(), validReq("conv-1", 0), ch)
	ev := g752Collect(t, run)
	if len(ev) != 2 || ev[0].Type != EventStarted || ev[1].Type != EventCanceled {
		t.Fatalf("events = %+v, want started then canceled", ev)
	}
}

func TestG7Runtime52_LateChunkAfterCancelIsDropped(t *testing.T) {
	r := &Runner{Facts: newFacts()}
	run := g752Run()
	ch := make(chan Chunk, 1)
	ch <- Chunk{Text: "late"}
	ctx := newG752LateCtx()
	ctx.chunkOnly = true
	r.stream(run, ctx, validReq("conv-1", 0), ch)
	ev := g752Collect(t, run)
	if len(ev) != 2 || ev[0].Type != EventStarted || ev[1].Type != EventCanceled {
		t.Fatalf("events = %+v, want started then canceled with the late chunk dropped", ev)
	}
}

func TestG7Runtime52_ChunkErrorEndsFailed(t *testing.T) {
	r := &Runner{Facts: newFacts()}
	run := g752Run()
	ch := make(chan Chunk, 1)
	ch <- Chunk{Err: errors.New("synthetic model failure")}
	r.stream(run, context.Background(), turn.Request{Conversation: "conv-1"}, ch)
	ev := g752Collect(t, run)
	if len(ev) != 2 || ev[0].Type != EventStarted || ev[1].Type != EventFailed {
		t.Fatalf("events = %+v, want started then failed", ev)
	}
	if ev[1].Error != "model error" {
		t.Fatalf("failure text = %q, want %q", ev[1].Error, "model error")
	}
}

func TestG7Runtime52_ClosedChannelEndsDone(t *testing.T) {
	r := &Runner{Facts: newFacts()}
	run := g752Run()
	ch := make(chan Chunk)
	close(ch)
	r.stream(run, context.Background(), validReq("conv-1", 0), ch)
	ev := g752Collect(t, run)
	if len(ev) != 2 || ev[0].Type != EventStarted || ev[1].Type != EventDone {
		t.Fatalf("events = %+v, want started then done", ev)
	}
}
