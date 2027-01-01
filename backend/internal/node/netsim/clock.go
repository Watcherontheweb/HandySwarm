package netsim

import "sync"

// Clock is one node's clock: a plain counter in milliseconds. Nothing in this
// package reads the wall clock and nothing sleeps; every timestamp a node
// produces comes from its Clock, and tests move time by hand.
type Clock struct {
	mu sync.Mutex
	ms int64
}

// Now returns the current counter value in milliseconds.
func (c *Clock) Now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ms
}

// Set moves the clock to ms.
func (c *Clock) Set(ms int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ms = ms
}

// Advance moves the clock forward by ms (ms may be negative).
func (c *Clock) Advance(ms int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ms += ms
}

// Skew moves the clock by ms without saying which way: it is the same counter
// move as Advance, named for the test that uses it to give one node a different
// time from the others.
func (c *Clock) Skew(ms int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ms += ms
}

// Clocks holds one Clock per node id.
type Clocks struct {
	mu    sync.Mutex
	order []string
	nodes map[string]*Clock
}

// NewClocks returns a Clocks holding a fresh zeroed Clock for every id.
func NewClocks(ids ...string) *Clocks {
	cs := &Clocks{nodes: map[string]*Clock{}, order: append([]string(nil), ids...)}
	for _, id := range ids {
		cs.nodes[id] = &Clock{}
	}
	return cs
}

// Node returns the clock of id, or nil for an unknown id.
func (cs *Clocks) Node(id string) *Clock {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.nodes[id]
}

// Set moves the clock of id to ms. An unknown id is ignored.
func (cs *Clocks) Set(id string, ms int64) {
	if c := cs.Node(id); c != nil {
		c.Set(ms)
	}
}

// Advance moves the clock of id forward by ms. An unknown id is ignored.
func (cs *Clocks) Advance(id string, ms int64) {
	if c := cs.Node(id); c != nil {
		c.Advance(ms)
	}
}

// Skew moves the clock of id by ms. An unknown id is ignored.
func (cs *Clocks) Skew(id string, ms int64) {
	if c := cs.Node(id); c != nil {
		c.Skew(ms)
	}
}

// Now returns the counter of id, or 0 for an unknown id.
func (cs *Clocks) Now(id string) int64 {
	if c := cs.Node(id); c != nil {
		return c.Now()
	}
	return 0
}
