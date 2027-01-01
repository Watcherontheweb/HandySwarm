// Package gateway holds the local model gateway pieces for Gate 4. This slice
// pins two model slots and erases a slot whenever the class of the next
// request differs from the class that last used it.
package gateway

import (
	"context"
	"sync"
)

// Slot numbers. The interactive slot serves a person's chat turn; the
// background slot serves the coordinator agent and bots.
const (
	InteractiveSlot = 0
	BackgroundSlot  = 1
)

// Class kinds.
const (
	KindInteractive = "interactive"
	KindBackground  = "background"
)

const slotCount = 2

// Class is the kind of a request plus the principal behind it. Two classes are
// equal when both fields are equal.
type Class struct {
	Kind      string
	Principal string
}

// Backend erases a model slot. The real HTTP client lands in G4-05.
type Backend interface {
	EraseSlot(ctx context.Context, slot int) error
}

// slotState is one pinned slot. The mutex makes the erase decision and the
// class record atomic per slot.
type slotState struct {
	mu    sync.Mutex
	known bool
	last  Class
}

// Slots holds the two pinned slots. Each slot remembers the class that last
// used it; when a different class asks for the slot, the slot is erased before
// the request is served. If the erase fails the request is refused and the old
// class stays recorded.
type Slots struct {
	backend Backend
	slots   [slotCount]slotState
}

// NewSlots returns a Slots manager over b.
func NewSlots(b Backend) *Slots {
	return &Slots{backend: b}
}

// Acquire returns the slot pinned to c. The slot is erased first when the
// class that last used it differs from c, or when the slot has never been used
// since the last reset. A failed erase refuses the request: c is not recorded.
func (s *Slots) Acquire(ctx context.Context, c Class) (int, error) {
	slot := slotFor(c)
	st := &s.slots[slot]
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.known && st.last == c {
		return slot, nil
	}
	if err := s.backend.EraseSlot(ctx, slot); err != nil {
		return 0, err
	}
	st.known = true
	st.last = c
	return slot, nil
}

// Reset marks every slot's last class unknown, as after a model-server
// restart. The next Acquire for each slot erases it.
func (s *Slots) Reset() {
	for i := range s.slots {
		st := &s.slots[i]
		st.mu.Lock()
		st.known = false
		st.last = Class{}
		st.mu.Unlock()
	}
}

// slotFor pins a class to its slot: background classes only ever get the
// background slot, every other class only ever gets the interactive slot.
func slotFor(c Class) int {
	if c.Kind == KindBackground {
		return BackgroundSlot
	}
	return InteractiveSlot
}
