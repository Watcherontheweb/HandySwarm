package approvalctx

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

func capIdentities(t *testing.T) (map[string]ed25519.PrivateKey, func(string) (ed25519.PublicKey, bool)) {
	t.Helper()
	privs := map[string]ed25519.PrivateKey{}
	for _, name := range []string{"owner-1", "adult-1"} {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		privs[name] = priv
	}
	lookup := func(p string) (ed25519.PublicKey, bool) {
		priv, ok := privs[p]
		if !ok {
			return nil, false
		}
		return priv.Public().(ed25519.PublicKey), true
	}
	return privs, lookup
}

func signedCap(t *testing.T, privs map[string]ed25519.PrivateKey, principal string, cap int) CapChange {
	t.Helper()
	cc, err := SignCapChange(privs[principal], principal, cap)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cc
}

func TestG3ApprovalAskCapDefault(t *testing.T) {
	c := NewCounter()
	if c.Cap() != DefaultAskCap {
		t.Fatalf("default cap = %d, want %d", c.Cap(), DefaultAskCap)
	}
	if DefaultAskCap != 20 {
		t.Fatalf("default cap %d does not match the proposed default 20", DefaultAskCap)
	}
}

func TestG3ApprovalAskCapZeroValueUsesDefault(t *testing.T) {
	var c Counter
	if c.Cap() != DefaultAskCap {
		t.Fatalf("zero value cap = %d, want %d", c.Cap(), DefaultAskCap)
	}
	h, err := c.Ask("task-a", "tool_read")
	if err != nil {
		t.Fatalf("ask on a zero value counter: %v", err)
	}
	if h.Status != StatusShown {
		t.Fatalf("status = %v, want shown", h.Status)
	}
	if err := c.Deny("task-a", "tool_send"); err != nil {
		t.Fatalf("deny on a zero value counter: %v", err)
	}
	if !c.Denied("task-a", "tool_send") {
		t.Fatal("denial is not recorded on a zero value counter")
	}
}

func TestG3ApprovalAskCapUserSet(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	if err := c.Change(signedCap(t, privs, "owner-1", 3)); err != nil {
		t.Fatalf("signed cap change: %v", err)
	}
	if c.Cap() != 3 {
		t.Fatalf("cap = %d, want 3", c.Cap())
	}
	for i := 0; i < 3; i++ {
		h, err := c.Ask("task-a", "tool_read")
		if err != nil {
			t.Fatalf("ask: %v", err)
		}
		if h.Status != StatusShown {
			t.Fatalf("ask %d status = %v, want shown", i, h.Status)
		}
	}
	h, err := c.Ask("task-a", "tool_read")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if h.Status != StatusHeld {
		t.Fatalf("ask past the user-set cap status = %v, want held", h.Status)
	}
}

func TestG3ApprovalAskCapChangeLogged(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	if err := c.Change(signedCap(t, privs, "owner-1", 7)); err != nil {
		t.Fatalf("signed cap change: %v", err)
	}
	got := c.Changes()
	if len(got) != 1 {
		t.Fatalf("changes = %d, want 1", len(got))
	}
	if got[0].Seq != 1 || got[0].Principal != "owner-1" || got[0].Cap != 7 {
		t.Fatalf("change record = %+v", got[0])
	}
	if len(got[0].Principal) == 0 {
		t.Fatal("change record names no principal")
	}
}

func TestG3ApprovalAskCapUnsignedRefused(t *testing.T) {
	_, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	err := c.Change(CapChange{Principal: "owner-1", Cap: 5})
	if !errors.Is(err, ErrUnsignedCapChange) {
		t.Fatalf("unsigned change err = %v, want %v", err, ErrUnsignedCapChange)
	}
	if c.Cap() != DefaultAskCap {
		t.Fatalf("cap = %d after a refused change, want %d", c.Cap(), DefaultAskCap)
	}
	if len(c.Changes()) != 0 {
		t.Fatalf("changes = %d after a refused change, want 0", len(c.Changes()))
	}
}

func TestG3ApprovalAskCapBadSignatureRefused(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	cc := signedCap(t, privs, "adult-1", 5)
	cc.Principal = "owner-1"
	err := c.Change(cc)
	if !errors.Is(err, ErrBadCapSignature) {
		t.Fatalf("bad signature err = %v, want %v", err, ErrBadCapSignature)
	}
	if c.Cap() != DefaultAskCap {
		t.Fatalf("cap = %d after a refused change, want %d", c.Cap(), DefaultAskCap)
	}
}

func TestG3ApprovalAskCapUnknownPrincipalRefused(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	err := c.Change(CapChange{Principal: "agent-1", Cap: 5, Signature: ed25519.Sign(privs["owner-1"], CapChangePreimage("agent-1", 5))})
	if !errors.Is(err, ErrUnknownCapPrincipal) {
		t.Fatalf("unknown principal err = %v, want %v", err, ErrUnknownCapPrincipal)
	}
	if c.Cap() != DefaultAskCap {
		t.Fatalf("cap = %d, want %d", c.Cap(), DefaultAskCap)
	}
}

func TestG3ApprovalAskCapNoKeysInstalledRefused(t *testing.T) {
	privs, _ := capIdentities(t)
	c := NewCounter()
	err := c.Change(CapChange{Principal: "owner-1", Cap: 5, Signature: ed25519.Sign(privs["owner-1"], CapChangePreimage("owner-1", 5))})
	if !errors.Is(err, ErrUnknownCapPrincipal) {
		t.Fatalf("no keys err = %v, want %v", err, ErrUnknownCapPrincipal)
	}
	if c.Cap() != DefaultAskCap {
		t.Fatalf("cap = %d, want %d", c.Cap(), DefaultAskCap)
	}
}

func TestG3ApprovalAskCapBadValueRefused(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	for _, bad := range []int{0, -1} {
		if err := c.Change(signedCap(t, privs, "owner-1", bad)); !errors.Is(err, ErrBadCapValue) {
			t.Fatalf("cap %d err = %v, want %v", bad, err, ErrBadCapValue)
		}
		if _, err := NewCounterWithCap(bad); !errors.Is(err, ErrBadCapValue) {
			t.Fatalf("NewCounterWithCap(%d) err = %v, want %v", bad, err, ErrBadCapValue)
		}
	}
	if c.Cap() != DefaultAskCap {
		t.Fatalf("cap = %d, want %d", c.Cap(), DefaultAskCap)
	}
}

func TestG3ApprovalAskCapEmptyNamesRefused(t *testing.T) {
	c := NewCounter()
	if _, err := c.Ask("  ", "tool_read"); !errors.Is(err, ErrEmptyTask) {
		t.Fatalf("empty task err = %v, want %v", err, ErrEmptyTask)
	}
	if _, err := c.Ask("task-a", ""); !errors.Is(err, ErrEmptyAskAction) {
		t.Fatalf("empty action err = %v, want %v", err, ErrEmptyAskAction)
	}
	if err := c.Deny("", "tool_read"); !errors.Is(err, ErrEmptyTask) {
		t.Fatalf("deny empty task err = %v, want %v", err, ErrEmptyTask)
	}
	if err := c.Deny("task-a", "  "); !errors.Is(err, ErrEmptyAskAction) {
		t.Fatalf("deny empty action err = %v, want %v", err, ErrEmptyAskAction)
	}
	privs, lookup := capIdentities(t)
	c.SetAdminKeys(lookup)
	if err := c.Change(CapChange{Principal: "", Cap: 5, Signature: ed25519.Sign(privs["owner-1"], CapChangePreimage("", 5))}); !errors.Is(err, ErrEmptyPrincipal) {
		t.Fatalf("empty principal err = %v, want %v", err, ErrEmptyPrincipal)
	}
}

func TestG3ApprovalAskCapHoldsAndBatches(t *testing.T) {
	c := NewCounter()
	for i := 0; i < DefaultAskCap; i++ {
		if _, err := c.Ask("task-a", "tool_read"); err != nil {
			t.Fatalf("ask: %v", err)
		}
	}
	for i := 0; i < 4; i++ {
		h, err := c.Ask("task-a", "tool_read")
		if err != nil {
			t.Fatalf("ask: %v", err)
		}
		if h.Status != StatusHeld {
			t.Fatalf("held ask %d status = %v, want held", i, h.Status)
		}
	}
	batch, err := c.Take("task-a")
	if err != nil {
		t.Fatalf("take: %v", err)
	}
	if len(batch) != 4 {
		t.Fatalf("batch = %d asks, want 4", len(batch))
	}
	for _, h := range batch {
		if h.Status != StatusHeld || h.TaskID != "task-a" || h.ID == "" {
			t.Fatalf("batch ask = %+v", h)
		}
	}
	if left := c.Held("task-a"); len(left) != 0 {
		t.Fatalf("held after take = %d, want 0", len(left))
	}
	if _, err := c.Take("task-a"); !errors.Is(err, ErrNoHeld) {
		t.Fatalf("take on an empty list err = %v, want %v", err, ErrNoHeld)
	}
}

func TestG3ApprovalAskCapNeverAllows(t *testing.T) {
	c := NewCounter()
	for i := 0; i < DefaultAskCap+3; i++ {
		h, err := c.Ask("task-a", "tool_read")
		if err != nil {
			t.Fatalf("ask: %v", err)
		}
		if h.Status.Permits() {
			t.Fatalf("ask %d reports that it permits something", i)
		}
	}
	if c.Shown("task-a") != DefaultAskCap {
		t.Fatalf("shown = %d, want %d", c.Shown("task-a"), DefaultAskCap)
	}
	if len(c.Held("task-a")) != 3 {
		t.Fatalf("held = %d, want 3", len(c.Held("task-a")))
	}
	for _, s := range []AskStatus{StatusShown, StatusHeld, StatusSuppressed} {
		if s.Permits() {
			t.Fatalf("status %v permits something", s)
		}
	}
}

func TestG3ApprovalAskCapDenialSuppressesReAsk(t *testing.T) {
	c := NewCounter()
	if _, err := c.Ask("task-a", "tool_send"); err != nil {
		t.Fatalf("ask: %v", err)
	}
	if err := c.Deny("task-a", "tool_send"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if !c.Denied("task-a", "tool_send") {
		t.Fatal("denial is not recorded")
	}
	h, err := c.Ask("task-a", "tool_send")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if h.Status != StatusSuppressed {
		t.Fatalf("re-ask status = %v, want suppressed", h.Status)
	}
	if len(c.Held("task-a")) != 0 {
		t.Fatalf("held = %d after a suppressed ask, want 0", len(c.Held("task-a")))
	}
	if c.Shown("task-a") != 1 {
		t.Fatalf("shown = %d, want 1", c.Shown("task-a"))
	}
	other, err := c.Ask("task-a", "tool_read")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if other.Status != StatusShown {
		t.Fatalf("a different action status = %v, want shown", other.Status)
	}
}

func TestG3ApprovalAskCapOtherTaskUnaffected(t *testing.T) {
	c := NewCounter()
	for i := 0; i < DefaultAskCap; i++ {
		if _, err := c.Ask("task-a", "tool_read"); err != nil {
			t.Fatalf("ask: %v", err)
		}
	}
	if err := c.Deny("task-a", "tool_read"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	h, err := c.Ask("task-b", "tool_read")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if h.Status != StatusShown {
		t.Fatalf("task-b status = %v, want shown", h.Status)
	}
	if c.Shown("task-b") != 1 || c.Shown("task-a") != DefaultAskCap {
		t.Fatalf("counts: task-a %d task-b %d", c.Shown("task-a"), c.Shown("task-b"))
	}
	if len(c.Held("task-b")) != 0 {
		t.Fatalf("task-b held = %d, want 0", len(c.Held("task-b")))
	}
	if !c.Denied("task-a", "tool_read") {
		t.Fatal("a denial in one task was lost")
	}
}

func TestG3ApprovalAskCapLoweredCapHoldsFurtherAsks(t *testing.T) {
	privs, lookup := capIdentities(t)
	c := NewCounter()
	c.SetAdminKeys(lookup)
	for i := 0; i < 5; i++ {
		if _, err := c.Ask("task-a", "tool_read"); err != nil {
			t.Fatalf("ask: %v", err)
		}
	}
	if err := c.Change(signedCap(t, privs, "owner-1", 2)); err != nil {
		t.Fatalf("signed cap change: %v", err)
	}
	if c.Shown("task-a") != 5 {
		t.Fatalf("shown = %d after a cap change, want 5", c.Shown("task-a"))
	}
	h, err := c.Ask("task-a", "tool_read")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if h.Status != StatusHeld {
		t.Fatalf("status = %v, want held", h.Status)
	}
	if len(c.Changes()) != 1 {
		t.Fatalf("changes = %d, want 1", len(c.Changes()))
	}
}

func TestG3ApprovalAskCapConcurrentAsks(t *testing.T) {
	c := NewCounter()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := c.Ask("task-a", "tool_read"); err != nil {
					t.Errorf("ask: %v", err)
					return
				}
				_ = c.Held("task-a")
				_ = c.Cap()
			}
		}()
	}
	wg.Wait()
	if c.Shown("task-a") != DefaultAskCap {
		t.Fatalf("shown = %d, want %d", c.Shown("task-a"), DefaultAskCap)
	}
	if len(c.Held("task-a")) != 40-DefaultAskCap {
		t.Fatalf("held = %d, want %d", len(c.Held("task-a")), 40-DefaultAskCap)
	}
}
