package swarmdecomp

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type queueStubDisp struct {
	started atomic.Int32
}

func (d *queueStubDisp) Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	d.started.Add(1)
	return UnitDispatchResult{DispatchID: req.DispatchID, Content: "ok", FinishReason: "stop"}, nil
}
func (d *queueStubDisp) Cancel(_ context.Context, _ string) error { return nil }

func TestModelQueue_WaitsPolitelyAndDoesNotConsumeExecTimeout(t *testing.T) {
	var busyChecks atomic.Int32
	var waitLabels []string
	mq := NewModelQueue(ModelQueueConfig{
		MaxQueueWait: 5 * time.Second,
		PollInterval: 20 * time.Millisecond,
		BusyProbe: func(_ context.Context, _, _ string) (bool, error) {
			return busyChecks.Add(1) <= 3, nil
		},
		OnWaitChange: func(_ string, label string) {
			waitLabels = append(waitLabels, label)
		},
	})
	inner := &queueStubDisp{}
	qd := &QueuedDispatcher{Inner: inner, Queue: mq}

	res, err := qd.Submit(context.Background(), UnitDispatchRequest{
		JobID:      "j1",
		DispatchID: "d1",
		Worker:     Worker{HostID: "alpha", Model: "nemochonk-nano"},
	})
	if err != nil || res.Content != "ok" {
		t.Fatalf("expected queued submit to succeed once free, got res=%+v err=%v", res, err)
	}
	if inner.started.Load() != 1 {
		t.Fatalf("expected 1 inner call, got %d", inner.started.Load())
	}
	if len(waitLabels) < 2 || waitLabels[0] != "nemochonk-nano" || waitLabels[len(waitLabels)-1] != "" {
		t.Fatalf("expected wait label transition [nemochonk-nano ... ''], got %v", waitLabels)
	}
}

func TestModelQueue_CancelWhileWaiting(t *testing.T) {
	mq := NewModelQueue(ModelQueueConfig{
		MaxQueueWait: 10 * time.Second,
		PollInterval: 20 * time.Millisecond,
		BusyProbe: func(_ context.Context, _, _ string) (bool, error) {
			return true, nil
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()
	_, err := mq.Acquire(ctx, "j2", "alpha", "nemochonk-nano")
	if err == nil {
		t.Fatalf("expected cancel error while waiting for busy model")
	}
}
