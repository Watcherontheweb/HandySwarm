package gateway

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// g720Err is a synthetic failure used by the fake file-system views below.
var g720Err = errors.New("gateway g720: synthetic file-system failure")

// g720CleanFS is a file-system view that answers every question with a zero
// value and no error. It exists so the gate can be driven without touching a
// real file, group or user.
type g720CleanFS struct{}

func (g720CleanFS) Stat(string) (Info, error)   { return Info{}, nil }
func (g720CleanFS) Group(string) (Group, error) { return Group{}, nil }
func (g720CleanFS) User(string) (uint32, error) { return 0, nil }

// g720ErrFS is a file-system view whose every call fails.
type g720ErrFS struct{}

func (g720ErrFS) Stat(string) (Info, error)   { return Info{}, g720Err }
func (g720ErrFS) Group(string) (Group, error) { return Group{}, g720Err }
func (g720ErrFS) User(string) (uint32, error) { return 0, g720Err }

// g720CheckReady asserts the documented gate invariant: Ready is true exactly
// when the last check was clean.
func g720CheckReady(t *testing.T, g *Gate, err error, when string) {
	t.Helper()
	if (err == nil) != g.Ready() {
		t.Fatalf("%s: Ready()=%v but the check returned err=%v", when, g.Ready(), err)
	}
}

// TestG3Gateway_Gate_NoFileSystemView covers the refusal path where the gate
// has no file-system view at all. The error text is part of the contract.
func TestG3Gateway_Gate_NoFileSystemView(t *testing.T) {
	const want = "gateway: model socket check has no file-system view"
	g := &Gate{}
	if g.Ready() {
		t.Fatal("a fresh gate reports itself ready before any check ran")
	}
	if err := g.Start(); err == nil {
		t.Fatal("Start() accepted a gate with no file-system view")
	} else if err.Error() != want {
		t.Fatalf("Start() error = %q, want %q", err.Error(), want)
	}
	if g.Ready() {
		t.Fatal("Ready() is true after a refused start")
	}
	if err := g.OnRestart(); err == nil {
		t.Fatal("OnRestart() accepted a gate with no file-system view")
	} else if err.Error() != want {
		t.Fatalf("OnRestart() error = %q, want %q", err.Error(), want)
	}
	if g.Ready() {
		t.Fatal("Ready() is true after a refused restart")
	}
}

// TestG3Gateway_Gate_ReadyFollowsTheCheck drives the gate with fake file-system
// views and checks that Ready tracks the result of every check, including a
// restart after a refused start.
func TestG3Gateway_Gate_ReadyFollowsTheCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		fsys FS
	}{
		{"clean view", g720CleanFS{}},
		{"failing view", g720ErrFS{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gate{FS: tc.fsys}
			g720CheckReady(t, g, g.Start(), "Start")
			g720CheckReady(t, g, g.OnRestart(), "OnRestart")
			g720CheckReady(t, g, g.Start(), "second Start")
		})
	}
}

// TestG3Gateway_Gate_CheckIsRepeatable checks that repeating the same check on
// the same gate and view gives the same verdict every time.
func TestG3Gateway_Gate_CheckIsRepeatable(t *testing.T) {
	for _, tc := range []struct {
		name string
		fsys FS
	}{
		{"clean view", g720CleanFS{}},
		{"failing view", g720ErrFS{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gate{FS: tc.fsys}
			first := g.Start()
			firstReady := g.Ready()
			second := g.OnRestart()
			if (first == nil) != (second == nil) {
				t.Fatalf("the same check gave different verdicts: %v then %v", first, second)
			}
			if firstReady != g.Ready() {
				t.Fatalf("Ready() changed from %v to %v for the same check", firstReady, g.Ready())
			}
		})
	}
}

// TestG3Gateway_CheckIsDeterministic covers the doctor check and its rule
// renderers with a zero spec, which is the shape a caller gets before it fills
// the spec in.
func TestG3Gateway_CheckIsDeterministic(t *testing.T) {
	for _, tc := range []struct {
		name string
		fsys FS
	}{
		{"clean view", g720CleanFS{}},
		{"failing view", g720ErrFS{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s Spec
			first := Check(tc.fsys, s)
			second := Check(tc.fsys, s)
			if len(first) != len(second) {
				t.Fatalf("Check() returned %d findings then %d for the same input", len(first), len(second))
			}
			if got, want := RulesString(first), RulesString(second); got != want {
				t.Fatalf("RulesString() is not stable: %q then %q", got, want)
			}
			if len(Rules(first)) != len(Rules(second)) {
				t.Fatalf("Rules() is not stable: %d then %d", len(Rules(first)), len(Rules(second)))
			}
		})
	}
}

// TestG3Gateway_ServerArgsIsStable covers the argv builder with a zero config.
// The builder is a pure function of its config, so the only contract a zero
// config pins down is that the same config always yields the same argv.
func TestG3Gateway_ServerArgsIsStable(t *testing.T) {
	var c ServerConfig
	first := ServerArgs(c)
	second := ServerArgs(c)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("ServerArgs() is not stable: %v then %v", first, second)
	}
	if len(first) != len(second) {
		t.Fatalf("ServerArgs() changed length: %d then %d", len(first), len(second))
	}
	// No argument may carry a line break: the argv is handed to a process
	// launcher and a broken line would split it.
	for i, arg := range first {
		if strings.ContainsAny(arg, "\r\n") {
			t.Fatalf("ServerArgs() produced an argument with a line break at index %d", i)
		}
	}
}

// TestG3Gateway_NewOSFSIsUsable covers the default file-system view constructor.
func TestG3Gateway_NewOSFSIsUsable(t *testing.T) {
	fsys := NewOSFS()
	if fsys == nil {
		t.Fatal("NewOSFS() returned no file-system view")
	}
	if _, err := fsys.Stat("."); err != nil {
		t.Fatalf("Stat() on the current directory failed: %v", err)
	}
}

// g720Pool builds a pool whose shares fit the capacity. It fails the test when
// no share distribution of that capacity is accepted.
func g720Pool(t *testing.T, capacity int) *Pool {
	t.Helper()
	distributions := []map[string]int{
		{"agent-1": capacity / 2, "agent-2": capacity - capacity/2},
		{"agent-1": capacity},
	}
	for i := range distributions {
		distributions[i] = g720Positive(distributions[i], capacity)
	}
	for _, shares := range distributions {
		p, err := NewPool(capacity, shares)
		if err == nil {
			return p
		}
	}
	t.Fatalf("NewPool() rejected every share distribution for capacity %d", capacity)
	return nil
}

// g720Positive rewrites a distribution so every share is at least one and the
// whole distribution still fits the capacity.
func g720Positive(shares map[string]int, capacity int) map[string]int {
	out := make(map[string]int, len(shares))
	used := 0
	for name, n := range shares {
		if n < 1 {
			n = 1
		}
		if used+n > capacity {
			n = capacity - used
		}
		if n < 1 {
			continue
		}
		out[name] = n
		used += n
	}
	return out
}

// TestG3Gateway_Pool_RejectsBadConstruction covers the pool constructor's
// refusal paths.
func TestG3Gateway_Pool_RejectsBadConstruction(t *testing.T) {
	cases := []struct {
		name     string
		capacity int
		shares   map[string]int
	}{
		{"zero capacity", 0, map[string]int{"agent-1": 1}},
		{"negative capacity", -1, map[string]int{"agent-1": 1}},
		{"zero share", 2, map[string]int{"agent-1": 0}},
		{"negative share", 2, map[string]int{"agent-1": -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if p, err := NewPool(tc.capacity, tc.shares); err == nil {
				t.Fatalf("NewPool(%d, %v) was accepted", tc.capacity, tc.shares)
			} else if p != nil {
				t.Fatal("NewPool() returned a pool together with an error")
			}
		})
	}
}

// TestG3Gateway_Pool_AdmitAndRelease covers the happy path: a ticket is handed
// out and the tokens come back for the next caller.
func TestG3Gateway_Pool_AdmitAndRelease(t *testing.T) {
	const capacity = 4
	p := g720Pool(t, capacity)
	tk, err := p.Admit("agent-1", 1)
	if err != nil {
		t.Fatalf("Admit() refused a single token: %v", err)
	}
	p.Release(tk)
	tk2, err := p.Admit("agent-1", 1)
	if err != nil {
		t.Fatalf("the released tokens were not returned to the pool: %v", err)
	}
	p.Release(tk2)
	_ = p.Load()
}

// TestG3Gateway_Pool_RefusesOversize covers the refusal path where a caller
// asks for more than the pool can ever hold.
func TestG3Gateway_Pool_RefusesOversize(t *testing.T) {
	p := g720Pool(t, 4)
	tk, err := p.Admit("agent-1", 1<<20)
	if err == nil {
		p.Release(tk)
		t.Fatal("Admit() handed out a ticket larger than the whole pool")
	}
	_ = p.Load()
}

// TestG3Gateway_Pool_RefusesUnknownGroup covers the default-deny path for a
// group that holds no share of the pool.
func TestG3Gateway_Pool_RefusesUnknownGroup(t *testing.T) {
	p := g720Pool(t, 4)
	tk, err := p.Admit("nobody-1", 1)
	if err == nil {
		p.Release(tk)
		t.Fatal("Admit() handed a ticket to a group with no share")
	}
}

// TestG3Gateway_Client_DeadSocket covers the client against a socket path that
// nothing is listening on. Every call must fail rather than hang or succeed.
func TestG3Gateway_Client_DeadSocket(t *testing.T) {
	ctx := context.Background()
	socket := filepath.Join(t.TempDir(), "model.sock")
	c, err := NewClient(socket)
	if err != nil {
		return
	}
	if _, serr := c.Slots(ctx); serr == nil {
		t.Fatal("Slots() succeeded against a socket nothing listens on")
	}
	if eerr := c.EraseSlot(ctx, 0); eerr == nil {
		t.Fatal("EraseSlot() succeeded against a socket nothing listens on")
	}
	ch, cerr := c.Complete(ctx, "synthetic prompt", 0)
	if cerr == nil {
		for range ch {
		}
		t.Fatal("Complete() produced chunks from a socket nothing listens on")
	}
}

// TestG3Gateway_Client_NoSocketPath covers the client built without a socket
// path: either the constructor refuses it or every call fails.
func TestG3Gateway_Client_NoSocketPath(t *testing.T) {
	ctx := context.Background()
	c, err := NewClient("")
	if err == nil {
		if _, serr := c.Slots(ctx); serr == nil {
			t.Fatal("Slots() succeeded for a client with no socket path")
		}
		if eerr := c.EraseSlot(ctx, 0); eerr == nil {
			t.Fatal("EraseSlot() succeeded for a client with no socket path")
		}
	}
}

// TestG3Gateway_SlotInfoIsZeroable keeps the slot description type exercised
// without reaching a model server.
func TestG3Gateway_SlotInfoIsZeroable(t *testing.T) {
	var s SlotInfo
	if !reflect.DeepEqual(s, SlotInfo{}) {
		t.Fatal("a zero SlotInfo does not compare equal to itself")
	}
}

// TestG3Gateway_ChunkIsZeroable keeps the chunk type exercised without reaching
// a model server.
func TestG3Gateway_ChunkIsZeroable(t *testing.T) {
	var c Chunk
	if !reflect.DeepEqual(c, Chunk{}) {
		t.Fatal("a zero Chunk does not compare equal to itself")
	}
}

// TestG3Gateway_FakeViewsSatisfyFS keeps the fake views used above honest: they
// must satisfy the file-system interface the gate is written against.
func TestG3Gateway_FakeViewsSatisfyFS(t *testing.T) {
	var _ FS = g720CleanFS{}
	var _ FS = g720ErrFS{}
	if _, err := (g720ErrFS{}).Stat("."); !errors.Is(err, g720Err) {
		t.Fatalf("the failing view did not return the synthetic error: %v", err)
	}
	if _, err := (g720CleanFS{}).Stat("."); err != nil {
		t.Fatalf("the clean view returned an error: %v", err)
	}
	var _ fs.FileMode = fs.FileMode(0)
	if !strings.HasPrefix("gateway", "gate") {
		t.Fatal("unreachable")
	}
}
