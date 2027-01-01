package swarmdecomp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultMaxQueueWait is the generous overall cap for waiting on a busy model
// before execution begins. Waiting never consumes the model's execution timeout.
const DefaultMaxQueueWait = 10 * time.Minute

// ModelBusyProbe reports whether a target (hostID, modelID) is currently busy
// serving another request (for example from a local llama-server /slots check).
type ModelBusyProbe func(ctx context.Context, hostID, modelID string) (busy bool, err error)

// ModelQueueConfig configures polite queueing around model calls.
type ModelQueueConfig struct {
	MaxQueueWait time.Duration
	PollInterval time.Duration
	BusyProbe    ModelBusyProbe
	OnWaitChange func(jobID, waitingForModel string)
	Clock        func() time.Time
}

// ModelQueue serializes access to busy models and waits politely when a model
// server is occupied by another worker, counting execution timeout only once
// the model actually starts.
type ModelQueue struct {
	cfg   ModelQueueConfig
	mu    sync.Mutex
	locks map[string]chan struct{}
}

// NewModelQueue creates a polite model queue with safe defaults.
func NewModelQueue(cfg ModelQueueConfig) *ModelQueue {
	if cfg.MaxQueueWait <= 0 {
		cfg.MaxQueueWait = DefaultMaxQueueWait
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 750 * time.Millisecond
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &ModelQueue{
		cfg:   cfg,
		locks: make(map[string]chan struct{}),
	}
}

func (q *ModelQueue) slotFor(key string) chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	ch, ok := q.locks[key]
	if !ok {
		ch = make(chan struct{}, 1)
		q.locks[key] = ch
	}
	return ch
}

// Acquire waits politely until both the local in-process slot and any external
// BusyProbe report that (hostID, modelID) is free. Honors ctx cancellation
// immediately and enforces cfg.MaxQueueWait separately from execution timeout.
func (q *ModelQueue) Acquire(ctx context.Context, jobID, hostID, modelID string) (func(), error) {
	if q == nil {
		return func() {}, nil
	}
	key := strings.TrimSpace(hostID) + "|" + strings.TrimSpace(modelID)
	label := strings.TrimSpace(modelID)
	if label == "" {
		label = strings.TrimSpace(hostID)
	}
	if label == "" {
		label = "model"
	}

	waitDeadline := q.cfg.Clock().Add(q.cfg.MaxQueueWait)
	notified := false
	notifyWait := func() {
		if !notified && q.cfg.OnWaitChange != nil {
			notified = true
			q.cfg.OnWaitChange(jobID, label)
		}
	}
	clearWait := func() {
		if notified && q.cfg.OnWaitChange != nil {
			notified = false
			q.cfg.OnWaitChange(jobID, "")
		}
	}

	ch := q.slotFor(key)
	for {
		acquired := false
		select {
		case ch <- struct{}{}:
			acquired = true
		default:
		}
		if !acquired {
			notifyWait()
			if q.cfg.Clock().After(waitDeadline) {
				clearWait()
				return nil, fmt.Errorf("timed out waiting for %s to be free", label)
			}
			timer := time.NewTimer(q.cfg.PollInterval)
			select {
			case ch <- struct{}{}:
				timer.Stop()
				acquired = true
			case <-ctx.Done():
				timer.Stop()
				clearWait()
				return nil, ctx.Err()
			case <-timer.C:
				continue
			}
		}

		if q.cfg.BusyProbe != nil {
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			busy, _ := q.cfg.BusyProbe(probeCtx, hostID, modelID)
			cancel()
			if busy {
				<-ch
				notifyWait()
				if q.cfg.Clock().After(waitDeadline) {
					clearWait()
					return nil, fmt.Errorf("timed out waiting for %s to be free", label)
				}
				timer := time.NewTimer(q.cfg.PollInterval)
				select {
				case <-ctx.Done():
					timer.Stop()
					clearWait()
					return nil, ctx.Err()
				case <-timer.C:
					continue
				}
			}
		}

		clearWait()
		var once sync.Once
		return func() {
			once.Do(func() { <-ch })
		}, nil
	}
}

func isTransientBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "machine_busy") ||
		strings.Contains(msg, "429") ||
		strings.Contains(msg, "too many requests") ||
		strings.Contains(msg, "503") ||
		strings.Contains(msg, "server is busy") ||
		strings.Contains(msg, "no slot available")
}

// QueuedDispatcher wraps any UnitDispatcher with polite ModelQueue waiting so
// planner, worker, and checker calls never burn their execution timeout while
// waiting for a busy model, and Cancel works immediately while waiting.
type QueuedDispatcher struct {
	Inner UnitDispatcher
	Queue *ModelQueue
}

func (d *QueuedDispatcher) Submit(ctx context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
	if d == nil || d.Inner == nil {
		return UnitDispatchResult{}, errors.New("dispatcher unavailable")
	}
	if d.Queue == nil {
		return d.Inner.Submit(ctx, req)
	}
	hostID := strings.TrimSpace(req.Worker.HostID)
	modelID := strings.TrimSpace(req.Worker.Model)
	if modelID == "" {
		modelID = strings.TrimSpace(req.Worker.ID)
	}
	waitDeadline := d.Queue.cfg.Clock().Add(d.Queue.cfg.MaxQueueWait)
	for {
		release, err := d.Queue.Acquire(ctx, req.JobID, hostID, modelID)
		if err != nil {
			return UnitDispatchResult{}, err
		}
		res, callErr := d.Inner.Submit(ctx, req)
		release()
		if callErr == nil || !isTransientBusyErr(callErr) || ctx.Err() != nil {
			return res, callErr
		}
		label := modelID
		if label == "" {
			label = hostID
		}
		if d.Queue.cfg.OnWaitChange != nil {
			d.Queue.cfg.OnWaitChange(req.JobID, label)
		}
		if d.Queue.cfg.Clock().After(waitDeadline) {
			if d.Queue.cfg.OnWaitChange != nil {
				d.Queue.cfg.OnWaitChange(req.JobID, "")
			}
			return UnitDispatchResult{}, fmt.Errorf("timed out waiting for %s to be free", label)
		}
		timer := time.NewTimer(d.Queue.cfg.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			if d.Queue.cfg.OnWaitChange != nil {
				d.Queue.cfg.OnWaitChange(req.JobID, "")
			}
			return UnitDispatchResult{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func (d *QueuedDispatcher) Cancel(ctx context.Context, dispatchID string) error {
	if d == nil || d.Inner == nil {
		return nil
	}
	return d.Inner.Cancel(ctx, dispatchID)
}

// ProbeLlamaServerSlotsBusy checks a llama.cpp server's /slots endpoint.
// Returns true when all slots report is_processing == true.
func ProbeLlamaServerSlotsBusy(ctx context.Context, baseEndpoint string) (bool, error) {
	ep := strings.TrimRight(strings.TrimSpace(baseEndpoint), "/")
	if ep == "" {
		return false, nil
	}
	ep = strings.TrimSuffix(ep, "/v1")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep+"/slots", nil)
	if err != nil {
		return false, err
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return false, err
	}
	var slots []struct {
		IsProcessing bool `json:"is_processing"`
	}
	if err := json.Unmarshal(raw, &slots); err != nil || len(slots) == 0 {
		return false, nil
	}
	for _, s := range slots {
		if !s.IsProcessing {
			return false, nil
		}
	}
	return true, nil
}
