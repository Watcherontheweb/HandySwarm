// This file is part of package authsync. It implements the sync-side duplicate
// copy cap (G3-21, plan 3.5 fifth bullet): storage keeps the anchored copy and
// the fault record; beyond one rival, further unsolicited copies are dropped and
// their senders rate-limited; a copy referenced by any checkpoint is a
// dependency and is always fetched and kept.
//
// The cap is registered with the Puller through authsync.SetCopyPolicy, so
// puller.go is not edited. It holds no clock of its own: every time value is
// injected, and the per-peer drop budget is counted in drops, not in time.
package authsync

import (
	"errors"
	"fmt"
	"sync"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

// ErrCopyCap reports a duplicate copy the cap refused to store. Compare with
// errors.Is.
var ErrCopyCap = errors.New("authsync: duplicate copy cap reached")

// CopyCapLimit is the number of copies kept per (signer, signer_seq) slot: the
// anchored copy plus one rival. A third unsolicited copy is dropped.
const CopyCapLimit = 2

// CopyCapDropLimit is how many copies one peer may have dropped before it is
// rate-limited at the connection (S4).
const CopyCapDropLimit = 3

// slotKey identifies one signer sequence slot.
type slotKey struct {
	kind string
	id   string
	seq  uint64
}

// slotState is the copies the cap holds for one slot.
type slotState struct {
	hashes   map[string]bool
	anchored string
}

// CopyCap is the sync-side duplicate copy cap. It is safe for concurrent use.
//
// Allow is the CopyPolicy the Puller consults for every received entry. It
// never drops the anchored copy, never drops a copy referenced by a stored
// checkpoint, and drops a further unsolicited copy once the slot already holds
// CopyCapLimit copies. NoteDrop counts a drop per peer and feeds the per-peer
// drop budget; Limited reports whether a peer has spent it.
type CopyCap struct {
	mu         sync.Mutex
	slots      map[slotKey]*slotState
	referenced map[string]bool
	drops      map[string]int
	limit      int
}

// NewCopyCap returns a CopyCap. dropLimit is how many drops one peer may make
// before Limited reports it rate-limited; zero means CopyCapDropLimit.
func NewCopyCap(dropLimit int) *CopyCap {
	if dropLimit <= 0 {
		dropLimit = CopyCapDropLimit
	}
	return &CopyCap{
		slots:      map[slotKey]*slotState{},
		referenced: map[string]bool{},
		drops:      map[string]int{},
		limit:      dropLimit,
	}
}

// Allow implements CopyPolicy. It returns nil when e may be stored, and
// ErrCopyCap when e is a further unsolicited copy for a full slot.
//
//   - the anchored copy for its slot is never dropped;
//   - a copy referenced by a stored checkpoint is a dependency and is always
//     kept, even when the slot is full;
//   - otherwise, once the slot holds CopyCapLimit copies, a new copy is dropped.
//
// An allowed copy is recorded as held, so the cap counts what it has let
// through.
func (c *CopyCap) Allow(e entry.Entry) error {
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := slotKey{kind: e.Signer.Kind, id: e.Signer.ID, seq: e.SignerSeq}
	s := c.slots[k]
	if s != nil && s.anchored == h {
		return nil
	}
	if c.referenced[h] {
		return nil
	}
	if s != nil && len(s.hashes) >= c.capLimit() {
		return fmt.Errorf("%w: slot %s/%s#%d already holds %d copies", ErrCopyCap, e.Signer.Kind, e.Signer.ID, e.SignerSeq, len(s.hashes))
	}
	if s == nil {
		s = &slotState{hashes: map[string]bool{}}
		c.slots[k] = s
	}
	s.hashes[h] = true
	return nil
}

// capLimit returns the per-slot copy limit.
func (c *CopyCap) capLimit() int {
	if CopyCapLimit <= 0 {
		return 2
	}
	return CopyCapLimit
}

// Anchor marks hash as the anchored copy for e's slot. The anchored copy is
// never dropped, whatever the slot holds.
func (c *CopyCap) Anchor(e entry.Entry, hash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := slotKey{kind: e.Signer.Kind, id: e.Signer.ID, seq: e.SignerSeq}
	s := c.slots[k]
	if s == nil {
		s = &slotState{hashes: map[string]bool{}}
		c.slots[k] = s
	}
	s.anchored = hash
	s.hashes[hash] = true
}

// Checkpoint marks every head of cp as a dependency: a copy referenced by a
// stored checkpoint is always fetched and kept, even when the cap is full.
func (c *CopyCap) Checkpoint(cp authlog.Checkpoint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range cp.Heads {
		c.referenced[h] = true
	}
}

// NoteDrop counts one dropped copy from peerID and feeds the per-peer drop
// budget. It returns the peer's drop count after this drop.
func (c *CopyCap) NoteDrop(peerID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drops[peerID]++
	return c.drops[peerID]
}

// Drops returns how many copies peerID has had dropped.
func (c *CopyCap) Drops(peerID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drops[peerID]
}

// Limited reports whether peerID has spent its drop budget and should be
// rate-limited at the connection (S4).
func (c *CopyCap) Limited(peerID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drops[peerID] >= c.limit
}

// Referenced reports whether hash is referenced by a stored checkpoint.
func (c *CopyCap) Referenced(hash string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.referenced[hash]
}
