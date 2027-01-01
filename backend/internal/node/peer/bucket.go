package peer

import (
	"sync"
	"time"
)

const maxBucketEntries = 10000

type bucketEntry struct {
	key    string
	tokens float64
	last   int64
	prev   *bucketEntry
	next   *bucketEntry
}

// Bucket is a per-key token bucket used only for brief flood control. It never
// records a failure and never locks an account.
type Bucket struct {
	mu    sync.Mutex
	rate  float64
	burst int
	clock func() int64

	items map[string]*bucketEntry
	head  *bucketEntry
	tail  *bucketEntry
}

// NewBucket creates a bucket. rate is tokens per second; clock returns Unix
// milliseconds. A nil clock falls back to the wall clock only in production.
func NewBucket(rate float64, burst int, clock func() int64) *Bucket {
	if clock == nil {
		clock = func() int64 { return time.Now().UnixMilli() }
	}
	if rate < 0 {
		rate = 0
	}
	if burst < 0 {
		burst = 0
	}
	return &Bucket{
		rate:  rate,
		burst: burst,
		clock: clock,
		items: make(map[string]*bucketEntry),
	}
}

// Allow refills the key's bucket from the injected clock and reports whether
// one token may be spent. When more than 10,000 keys are tracked, the oldest
// idle keys are evicted.
func (b *Bucket) Allow(key string) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock()
	e := b.items[key]
	if e == nil {
		if b.burst <= 0 {
			return false
		}
		e = &bucketEntry{key: key, tokens: float64(b.burst), last: now}
		b.items[key] = e
		b.pushFrontLocked(e)
		b.evictLocked()
	}

	elapsed := now - e.last
	if elapsed > 0 {
		e.tokens += float64(elapsed) * b.rate / 1000
		if e.tokens > float64(b.burst) {
			e.tokens = float64(b.burst)
		}
	}
	e.last = now
	b.moveToFrontLocked(e)

	if e.tokens >= 1 {
		e.tokens--
		return true
	}
	return false
}

func (b *Bucket) pushFrontLocked(e *bucketEntry) {
	e.prev = nil
	e.next = b.head
	if b.head != nil {
		b.head.prev = e
	}
	b.head = e
	if b.tail == nil {
		b.tail = e
	}
}

func (b *Bucket) removeLocked(e *bucketEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		b.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		b.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (b *Bucket) moveToFrontLocked(e *bucketEntry) {
	if b.head == e {
		return
	}
	b.removeLocked(e)
	b.pushFrontLocked(e)
}

func (b *Bucket) evictLocked() {
	for len(b.items) > maxBucketEntries {
		e := b.tail
		if e == nil {
			return
		}
		delete(b.items, e.key)
		b.removeLocked(e)
	}
}
