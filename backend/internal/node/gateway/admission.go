// Package gateway holds admission control for the one shared model memory pool
// of the node (slice G4-07).
package gateway

import (
	"errors"
	"sync"
)

// Refusals of this package. Compare with errors.Is.
var (
	// ErrBadCapacity refuses a pool that holds no tokens at all.
	ErrBadCapacity = errors.New("gateway: pool capacity must be above zero")
	// ErrOverCommit refuses a share table whose shares add up to more than the
	// pool holds, and refuses a share that is not above zero.
	ErrOverCommit = errors.New("gateway: shares over-commit the pool")
	// ErrNoShare refuses a group that has no fixed share in share mode.
	ErrNoShare = errors.New("gateway: group has no share")
	// ErrBadTokens refuses a request for zero or a negative number of tokens.
	ErrBadTokens = errors.New("gateway: token count must be above zero")
	// ErrPoolFull refuses an admission because the pool, or the group's own
	// share, has no room left. The caller may try again later; nothing is held
	// for it and no caller is parked.
	ErrPoolFull = errors.New("gateway: pool is full")
)

// Pool is the one shared model memory pool.
//
// In single-user mode (shares nil, the default) every session draws from the
// same capacity. In share mode each group has a fixed share and may not borrow
// from another group's idle share: fixed shares means fixed. Whether a group
// may borrow idle tokens from another group is not settled by the plan; this
// package takes the default of no borrowing (flag confirmed with the owner).
//
// A Pool is safe for concurrent use. It holds no clock and starts nothing of
// its own: admission is a plain check under one lock.
type Pool struct {
	capacity int
	shares   map[string]int

	mu      sync.Mutex
	used    int
	byGroup map[string]int
	live    map[uint64]bool
	nextID  uint64
}

// NewPool builds a pool of capacity tokens. shares is nil in single-user mode;
// when it is given, every share must be above zero and the shares must not add
// up to more than capacity, which is refused with ErrOverCommit. A non-nil but
// empty share table is share mode with no group in it, so every admission is
// refused with ErrNoShare.
func NewPool(capacity int, shares map[string]int) (*Pool, error) {
	if capacity <= 0 {
		return nil, ErrBadCapacity
	}
	p := &Pool{
		capacity: capacity,
		byGroup:  map[string]int{},
		live:     map[uint64]bool{},
	}
	if shares != nil {
		total := 0
		for _, n := range shares {
			if n <= 0 {
				return nil, ErrOverCommit
			}
			total += n
		}
		if total > capacity {
			return nil, ErrOverCommit
		}
		p.shares = make(map[string]int, len(shares))
		for g, n := range shares {
			p.shares[g] = n
		}
	}
	return p, nil
}

// Ticket is one admitted hold on the pool. It is a value: a copy of a ticket is
// the same hold, and giving it back twice gives the tokens back once.
type Ticket struct {
	pool   *Pool
	id     uint64
	group  string
	tokens int
}

// Admit takes tokens out of the pool for group. In share mode the room checked
// is the group's own share; in single-user mode it is the whole capacity. A
// request of zero or fewer tokens is refused with ErrBadTokens, a group with no
// share in share mode with ErrNoShare, and a request with no room with
// ErrPoolFull, which the caller may act on at once. Nothing is queued and no
// caller waits.
func (p *Pool) Admit(group string, tokens int) (Ticket, error) {
	if tokens <= 0 {
		return Ticket{}, ErrBadTokens
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shares != nil {
		share, ok := p.shares[group]
		if !ok {
			return Ticket{}, ErrNoShare
		}
		if p.byGroup[group]+tokens > share {
			return Ticket{}, ErrPoolFull
		}
	} else if p.used+tokens > p.capacity {
		return Ticket{}, ErrPoolFull
	}
	p.nextID++
	id := p.nextID
	p.used += tokens
	p.byGroup[group] += tokens
	p.live[id] = true
	return Ticket{pool: p, id: id, group: group, tokens: tokens}, nil
}

// Release gives a ticket's tokens back. A second Release of the same ticket
// does nothing, so the pool cannot drift below what is really held. The zero
// Ticket is inert.
func (p *Pool) Release(t Ticket) {
	if p == nil || t.pool == nil || t.id == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.live[t.id] {
		return
	}
	delete(p.live, t.id)
	p.used -= t.tokens
	p.byGroup[t.group] -= t.tokens
}

// Load is a snapshot of the pool: what is held, what the pool holds, and what
// each group holds. It is for skein-node code only. The HTTP API never returns
// it, because a shared pool reveals other sessions' load.
type Load struct {
	Used     int
	Capacity int
	ByGroup  map[string]int
}

// Load reports the current snapshot. Groups holding nothing are left out.
func (p *Pool) Load() Load {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := Load{
		Used:     p.used,
		Capacity: p.capacity,
		ByGroup:  make(map[string]int, len(p.byGroup)),
	}
	for g, n := range p.byGroup {
		if n > 0 {
			out.ByGroup[g] = n
		}
	}
	return out
}
