// G4-01: the queued-turn queue. It holds turn requests in arrival order and
// drops the ones that ended. One idempotency key is one queue slot.
package turn

import (
	"errors"
	"sync"
)

// ErrDuplicate reports an Add whose idempotency key is already queued.
var ErrDuplicate = errors.New("turn: idempotency key is already queued")

// Ended pairs a queued request with every rule that ended it, in the fixed
// order Why returns.
type Ended struct {
	Request Request
	Reasons []error
}

// Queue holds turn requests in arrival order. It is safe for concurrent use;
// it holds no clock and starts no goroutine.
type Queue struct {
	mu   sync.Mutex
	reqs []Request
	keys map[string]bool
}

// NewQueue returns an empty queue.
func NewQueue() *Queue {
	return &Queue{keys: map[string]bool{}}
}

// Add queues r. A duplicate idempotency key is refused with ErrDuplicate so
// one key is one queue slot.
func (q *Queue) Add(r Request) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.keys == nil {
		q.keys = map[string]bool{}
	}
	if q.keys[r.IdempotencyKey] {
		return ErrDuplicate
	}
	q.keys[r.IdempotencyKey] = true
	q.reqs = append(q.reqs, r)
	return nil
}

// Len returns how many requests are queued.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.reqs)
}

// Pending returns the queued requests in arrival order.
func (q *Queue) Pending() []Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]Request, len(q.reqs))
	copy(out, q.reqs)
	return out
}

// Sweep removes every request that is no longer valid under f and returns the
// removed ones, each with every rule that ended it, in arrival order. A valid
// request is untouched and stays queued.
func (q *Queue) Sweep(f Facts) []Ended {
	q.mu.Lock()
	defer q.mu.Unlock()
	var ended []Ended
	kept := q.reqs[:0]
	for _, r := range q.reqs {
		why := Why(f, r)
		if len(why) == 0 {
			kept = append(kept, r)
			continue
		}
		ended = append(ended, Ended{Request: r, Reasons: why})
		delete(q.keys, r.IdempotencyKey)
	}
	q.reqs = kept
	return ended
}
