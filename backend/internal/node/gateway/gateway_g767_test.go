package gateway_test

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/gateway"
)

// g767FailingFS is an FS whose every call fails. It drives the error paths of
// Check without touching the real file system.
type g767FailingFS struct{}

func (g767FailingFS) Stat(string) (gateway.Info, error) {
	return gateway.Info{}, errors.New("synthetic stat failure")
}

func (g767FailingFS) Group(string) (gateway.Group, error) {
	return gateway.Group{}, errors.New("synthetic group failure")
}

func (g767FailingFS) User(string) (uint32, error) {
	return 0, errors.New("synthetic user failure")
}

// g767QuietFS is an FS that answers every call with a zero value and no error.
// It drives the other branch of Check, again without touching the file system.
type g767QuietFS struct{}

func (g767QuietFS) Stat(string) (gateway.Info, error) { return gateway.Info{}, nil }

func (g767QuietFS) Group(string) (gateway.Group, error) { return gateway.Group{}, nil }

func (g767QuietFS) User(string) (uint32, error) { return 0, nil }

func TestG3Gateway_PoolRejectsNonPositiveCapacity(t *testing.T) {
	for _, capacity := range []int{0, -3} {
		if _, err := gateway.NewPool(capacity, map[string]int{"node-a": 1}); err == nil {
			t.Errorf("NewPool(capacity=%d) returned no error; a pool with no capacity must be refused", capacity)
		}
	}
}

func TestG3Gateway_PoolAdmitReleaseCycle(t *testing.T) {
	p, err := gateway.NewPool(2, map[string]int{"node-a": 2})
	if err != nil {
		t.Fatalf("NewPool refused a valid configuration: %v", err)
	}

	first, err := p.Admit("node-a", 1)
	if err != nil {
		t.Fatalf("Admit inside the pool capacity was refused: %v", err)
	}

	if _, err := p.Admit("node-a", 2); err == nil {
		t.Error("Admit of more tokens than the pool still holds was accepted")
	}

	p.Release(first)

	second, err := p.Admit("node-a", 2)
	if err != nil {
		t.Fatalf("Admit after Release was refused: %v", err)
	}
	p.Release(second)
}

func TestG3Gateway_PoolLoadTracksTickets(t *testing.T) {
	p, err := gateway.NewPool(2, map[string]int{"node-a": 2})
	if err != nil {
		t.Fatalf("NewPool refused a valid configuration: %v", err)
	}

	before := p.Load()

	tk, err := p.Admit("node-a", 1)
	if err != nil {
		t.Fatalf("Admit inside the pool capacity was refused: %v", err)
	}
	after := p.Load()
	if reflect.DeepEqual(before, after) {
		t.Error("Load reported the same value with and without a ticket in use")
	}

	p.Release(tk)
	if again := p.Load(); !reflect.DeepEqual(before, again) {
		t.Error("Load did not return to its starting value after the ticket was released")
	}
}

func TestG3Gateway_ServerArgsIsStable(t *testing.T) {
	cfg := gateway.ServerConfig{}
	first := gateway.ServerArgs(cfg)
	second := gateway.ServerArgs(cfg)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("ServerArgs returned different arguments for the same config: %q then %q", first, second)
	}
}

func TestG3Gateway_ClientAgainstAbsentSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "absent-gateway.sock")

	c, err := gateway.NewClient(socket)
	if err == nil {
		if _, cerr := c.Complete(context.Background(), "synthetic prompt", 0); cerr == nil {
			t.Error("Complete against an absent gateway socket reported success")
		}
	}

	if c == nil {
		return
	}
	if _, serr := c.Slots(context.Background()); serr == nil {
		t.Error("Slots against an absent gateway socket reported success")
	}
	if eerr := c.EraseSlot(context.Background(), 0); eerr == nil {
		t.Error("EraseSlot against an absent gateway socket reported success")
	}
}

func TestG3Gateway_CheckIsDeterministic(t *testing.T) {
	cases := []struct {
		name string
		fsys gateway.FS
	}{
		{name: "failing", fsys: g767FailingFS{}},
		{name: "quiet", fsys: g767QuietFS{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := gateway.Check(tc.fsys, gateway.Spec{})
			second := gateway.Check(tc.fsys, gateway.Spec{})
			if len(first) != len(second) {
				t.Errorf("Check returned %d findings then %d for the same input", len(first), len(second))
			}
			if a, b := gateway.RulesString(first), gateway.RulesString(second); a != b {
				t.Errorf("RulesString differed for identical findings: %q then %q", a, b)
			}
		})
	}
}

func TestG3Gateway_RulesOfEmptyFindings(t *testing.T) {
	if got := gateway.Rules(nil); len(got) != 0 {
		t.Errorf("Rules(nil) returned %d rules, want none", len(got))
	}
	if got := gateway.RulesString(nil); got != "" {
		t.Errorf("RulesString(nil) = %q, want the empty string", got)
	}
}

func TestG3Gateway_OSFSRejectsAbsentNames(t *testing.T) {
	fsys := gateway.NewOSFS()

	absent := filepath.Join(t.TempDir(), "absent-model.bin")
	if _, err := fsys.Stat(absent); err == nil {
		t.Error("Stat on an absent path returned no error")
	}
	if _, err := fsys.User("g767-absent-user"); err == nil {
		t.Error("User on an absent account returned no error")
	}
	if _, err := fsys.Group("g767-absent-group"); err == nil {
		t.Error("Group on an absent group returned no error")
	}
}
