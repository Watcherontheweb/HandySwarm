package server

import (
	"math"
	"sync"
	"time"
)

// G2-39aR2 (M4): sign-in starts are limited per device. A token bucket that refills by an injected clock: it counts
// events (every start spends a token) and only ever refuses, so no time or state can grant more than a fresh device
// has. Memory is bounded: when the table is full, buckets that have refilled completely hold nothing worth keeping and
// are swept; if none can be swept the new device is refused rather than an active one evicted (which would hand the
// newcomer, and the evicted one, a fresh budget).
const (
	startBurst    = 10              // starts a device may make at once
	startRefill   = 6 * time.Second // one more start per this long (ten a minute, sustained)
	startMaxPeers = 1024            // devices tracked at once
)

// limitClock is the limiter's source of time; tests hand it a fixed one.
type limitClock interface{ Now() time.Time }

type clockFunc func() time.Time

func (f clockFunc) Now() time.Time { return f() }

type startBucket struct {
	tokens float64
	at     time.Time
}

type startLimiter struct {
	mu     sync.Mutex
	clock  limitClock
	burst  float64
	refill time.Duration
	max    int
	m      map[string]*startBucket
}

func newStartLimiter(clock limitClock, burst int, refill time.Duration, max int) *startLimiter {
	return &startLimiter{clock: clock, burst: float64(burst), refill: refill, max: max, m: map[string]*startBucket{}}
}

// fill brings b up to now and returns its tokens. A clock that steps back adds nothing.
func (l *startLimiter) fill(b *startBucket, now time.Time) float64 {
	if d := now.Sub(b.at); d > 0 {
		b.tokens = math.Min(l.burst, b.tokens+float64(d)/float64(l.refill))
		b.at = now
	}
	return b.tokens
}

// allow spends one token of key. When it refuses, wait is how long until a token is there.
func (l *startLimiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	b := l.m[key]
	if b == nil {
		if len(l.m) >= l.max {
			soonest := l.sweep(now)
			if len(l.m) >= l.max {
				return false, soonest
			}
		}
		b = &startBucket{tokens: l.burst, at: now}
		l.m[key] = b
	}
	if t := l.fill(b, now); t < 1 {
		return false, time.Duration((1 - t) * float64(l.refill))
	}
	b.tokens--
	return true, 0
}

// sweep drops the buckets that are full again and returns how long until the first remaining one will be.
func (l *startLimiter) sweep(now time.Time) time.Duration {
	soonest := time.Duration(math.MaxInt64)
	for k, b := range l.m {
		t := l.fill(b, now)
		if t >= l.burst {
			delete(l.m, k)
			continue
		}
		if d := time.Duration((l.burst - t) * float64(l.refill)); d < soonest {
			soonest = d
		}
	}
	if soonest == time.Duration(math.MaxInt64) {
		return l.refill
	}
	return soonest
}

func (l *startLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}
