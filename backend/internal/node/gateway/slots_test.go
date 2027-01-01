package gateway

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeBackend records every erase call and can be made to fail.
type fakeBackend struct {
	mu     sync.Mutex
	erased []int
	fail   error
}

func (f *fakeBackend) EraseSlot(_ context.Context, slot int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.erased = append(f.erased, slot)
	return nil
}

func (f *fakeBackend) calls() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.erased...)
}

func (f *fakeBackend) setFail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

var (
	ownerClass = Class{Kind: KindInteractive, Principal: "owner-1"}
	adultClass = Class{Kind: KindInteractive, Principal: "adult-1"}
	agentClass = Class{Kind: KindBackground, Principal: "agent-1"}
	botClass   = Class{Kind: KindBackground, Principal: "bot-1"}
)

// TestG4Slots_EraseOnClassSwitch checks that a different principal on the
// interactive slot erases it before the request is served.
func TestG4Slots_EraseOnClassSwitch(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	if slot, err := s.Acquire(ctx, ownerClass); err != nil || slot != InteractiveSlot {
		t.Fatalf("first acquire: slot=%d err=%v", slot, err)
	}
	if slot, err := s.Acquire(ctx, adultClass); err != nil || slot != InteractiveSlot {
		t.Fatalf("switch acquire: slot=%d err=%v", slot, err)
	}
	got := b.calls()
	want := []int{InteractiveSlot, InteractiveSlot}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("erase calls = %v, want %v", got, want)
	}
}

// TestG4Slots_NoEraseWhenSameClass checks that the same class asking again
// does not erase the slot.
func TestG4Slots_NoEraseWhenSameClass(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if slot, err := s.Acquire(ctx, ownerClass); err != nil || slot != InteractiveSlot {
			t.Fatalf("acquire %d: slot=%d err=%v", i, slot, err)
		}
	}
	got := b.calls()
	if len(got) != 1 || got[0] != InteractiveSlot {
		t.Fatalf("erase calls = %v, want exactly one erase of the interactive slot", got)
	}
}

// TestG4Slots_EraseOnPrincipalChange checks that two bots never share the
// background slot's KV: a principal change there erases it.
func TestG4Slots_EraseOnPrincipalChange(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	if slot, err := s.Acquire(ctx, agentClass); err != nil || slot != BackgroundSlot {
		t.Fatalf("first background acquire: slot=%d err=%v", slot, err)
	}
	if slot, err := s.Acquire(ctx, botClass); err != nil || slot != BackgroundSlot {
		t.Fatalf("second background acquire: slot=%d err=%v", slot, err)
	}
	got := b.calls()
	if len(got) != 2 || got[0] != BackgroundSlot || got[1] != BackgroundSlot {
		t.Fatalf("erase calls = %v, want two erases of the background slot", got)
	}
}

// TestG4Slots_FirstUseErases checks that the first use after a restart, when
// the last class is unknown, erases the slot.
func TestG4Slots_FirstUseErases(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	if _, err := s.Acquire(ctx, ownerClass); err != nil {
		t.Fatalf("interactive first use: %v", err)
	}
	if _, err := s.Acquire(ctx, agentClass); err != nil {
		t.Fatalf("background first use: %v", err)
	}
	got := b.calls()
	if len(got) != 2 || got[0] != InteractiveSlot || got[1] != BackgroundSlot {
		t.Fatalf("erase calls = %v, want one erase per slot on first use", got)
	}
}

// TestG4Slots_EraseFailureRefusesAndKeepsOldClass is the negative test for
// fail-closed: a failed erase refuses the request and the old class stays
// recorded, so the old class needs no erase afterwards.
func TestG4Slots_EraseFailureRefusesAndKeepsOldClass(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	if _, err := s.Acquire(ctx, ownerClass); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	boom := errors.New("erase refused")
	b.setFail(boom)
	if slot, err := s.Acquire(ctx, adultClass); !errors.Is(err, boom) {
		t.Fatalf("acquire after failed erase: slot=%d err=%v, want %v", slot, err, boom)
	}
	b.setFail(nil)
	if slot, err := s.Acquire(ctx, ownerClass); err != nil || slot != InteractiveSlot {
		t.Fatalf("acquire of the old class after a failed erase: slot=%d err=%v", slot, err)
	}
	got := b.calls()
	if len(got) != 1 || got[0] != InteractiveSlot {
		t.Fatalf("erase calls = %v, want exactly one erase; the failed one is not recorded", got)
	}
}

// TestG4Slots_InteractiveNeverGetsBackgroundSlot checks the pin: an
// interactive class only ever receives the interactive slot.
func TestG4Slots_InteractiveNeverGetsBackgroundSlot(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	classes := []Class{ownerClass, adultClass, ownerClass, agentClass, ownerClass}
	for i, c := range classes {
		slot, err := s.Acquire(ctx, c)
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		if c.Kind == KindInteractive && slot != InteractiveSlot {
			t.Fatalf("interactive class %+v got slot %d", c, slot)
		}
	}
}

// TestG4Slots_BackgroundNeverGetsInteractiveSlot checks the pin from the
// other side: a background class only ever receives the background slot.
func TestG4Slots_BackgroundNeverGetsInteractiveSlot(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	classes := []Class{agentClass, ownerClass, botClass, agentClass}
	for i, c := range classes {
		slot, err := s.Acquire(ctx, c)
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		if c.Kind == KindBackground && slot != BackgroundSlot {
			t.Fatalf("background class %+v got slot %d", c, slot)
		}
	}
}

// TestG4Slots_ResetErasesNextUse checks that Reset makes the last class
// unknown, so the next Acquire erases even for the same class.
func TestG4Slots_ResetErasesNextUse(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	if _, err := s.Acquire(ctx, ownerClass); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	s.Reset()
	if slot, err := s.Acquire(ctx, ownerClass); err != nil || slot != InteractiveSlot {
		t.Fatalf("acquire after reset: slot=%d err=%v", slot, err)
	}
	got := b.calls()
	if len(got) != 2 || got[0] != InteractiveSlot || got[1] != InteractiveSlot {
		t.Fatalf("erase calls = %v, want an erase before and after the reset", got)
	}
}

// TestG4Slots_ConcurrentAcquireRace runs many goroutines at one class under
// -race: the erase and the class record are atomic per slot, so exactly one
// goroutine erases and every caller gets the pinned slot.
func TestG4Slots_ConcurrentAcquireRace(t *testing.T) {
	b := &fakeBackend{}
	s := NewSlots(b)
	ctx := context.Background()
	const n = 64
	slots := make([]int, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			slots[i], errs[i] = s.Acquire(ctx, ownerClass)
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || slots[i] != InteractiveSlot {
			t.Fatalf("goroutine %d: slot=%d err=%v", i, slots[i], errs[i])
		}
	}
	if got := b.calls(); len(got) != 1 || got[0] != InteractiveSlot {
		t.Fatalf("erase calls = %v, want exactly one erase for the same class", got)
	}

	// A mixed phase: two interactive classes race each other. Every caller
	// still gets the interactive slot and every erase targets it.
	for i := 0; i < n; i++ {
		c := ownerClass
		if i%2 == 1 {
			c = adultClass
		}
		wg.Add(1)
		go func(i int, c Class) {
			defer wg.Done()
			slots[i], errs[i] = s.Acquire(ctx, c)
		}(i, c)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || slots[i] != InteractiveSlot {
			t.Fatalf("mixed goroutine %d: slot=%d err=%v", i, slots[i], errs[i])
		}
	}
	for _, slot := range b.calls() {
		if slot != InteractiveSlot {
			t.Fatalf("erase targeted slot %d in the mixed phase", slot)
		}
	}
}

// TestG4Slots_NoTimersInPackage greps the non-test source of this package for
// timers, sleeps and wall-clock reads: time comes from an injected clock only
// where a slice names it, and this slice names none.
func TestG4Slots_NoTimersInPackage(t *testing.T) {
	src, err := os.ReadFile("slots.go")
	if err != nil {
		t.Fatalf("read slots.go: %v", err)
	}
	text := string(src)
	forbidden := []string{
		"time.Now",
		"time.Sleep",
		"time.After",
		"time.NewTimer",
		"time.NewTicker",
		"time.Tick",
		"time.AfterFunc",
		"\"time\"",
	}
	for _, w := range forbidden {
		if strings.Contains(text, w) {
			t.Errorf("slots.go contains %q; no timers or wall-clock reads in the package", w)
		}
	}
}
