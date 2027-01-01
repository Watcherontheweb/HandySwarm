package peer

import (
	"sync"
	"time"
)

const (
	failureDelayBase = 250 * time.Millisecond
	failureDelayMax  = 4000 * time.Millisecond
)

// Sleeper is injected by callers and tests so no production wait sleeps in tests.
type Sleeper func(time.Duration)

// FailureDelay computes a bounded, non-blocking login delay after failures.
// It never refuses a request and never enters a lockout state.
type FailureDelay struct {
	mu       sync.Mutex
	failures map[string]int
}

// NewFailureDelay creates an empty FailureDelay.
func NewFailureDelay() *FailureDelay {
	return &FailureDelay{failures: make(map[string]int)}
}

// Record adds one consecutive failure for key.
func (d *FailureDelay) Record(key string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failures == nil {
		d.failures = make(map[string]int)
	}
	d.failures[key]++
}

// Reset clears the consecutive-failure count for key.
func (d *FailureDelay) Reset(key string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.failures, key)
}

// Delay returns 0 for no failures, then 250 ms doubling per consecutive
// failure, capped at 4 seconds. It never returns an error or refusal.
func (d *FailureDelay) Delay(key string) time.Duration {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	n := d.failures[key]
	d.mu.Unlock()

	if n <= 0 {
		return 0
	}
	if n >= 5 {
		return failureDelayMax
	}
	return failureDelayBase << (n - 1)
}

// Wait asks the injected sleeper to wait the bounded delay. It never refuses.
func (d *FailureDelay) Wait(key string, sleep Sleeper) {
	if sleep == nil {
		return
	}
	sleep(d.Delay(key))
}
