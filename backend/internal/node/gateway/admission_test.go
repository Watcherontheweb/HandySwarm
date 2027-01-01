package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func newTestPool(t *testing.T, capacity int, shares map[string]int) *Pool {
	t.Helper()
	p, err := NewPool(capacity, shares)
	if err != nil {
		t.Fatalf("NewPool(%d, %v) refused: %v", capacity, shares, err)
	}
	return p
}

func TestG4Admission_AdmitsUntilFull(t *testing.T) {
	p := newTestPool(t, 100, nil)
	if _, err := p.Admit("owner-1", 60); err != nil {
		t.Fatalf("first admission refused: %v", err)
	}
	l := p.Load()
	if l.Used != 60 || l.Capacity != 100 {
		t.Fatalf("load after one admission = %+v, want 60 used of 100", l)
	}
	if l.ByGroup["owner-1"] != 60 {
		t.Fatalf("by group = %v, want owner-1 at 60", l.ByGroup)
	}
	if _, err := p.Admit("adult-1", 40); err != nil {
		t.Fatalf("an admission that exactly fills the pool was refused: %v", err)
	}
	if _, err := p.Admit("agent-1", 1); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("admission past capacity = %v, want ErrPoolFull", err)
	}
	if got := p.Load().Used; got != 100 {
		t.Fatalf("used = %d after a refusal, want 100", got)
	}
}

func TestG4Admission_FullIsRetryableAndDoesNotWait(t *testing.T) {
	p := newTestPool(t, 10, nil)
	held, err := p.Admit("owner-1", 10)
	if err != nil {
		t.Fatalf("filling the pool refused: %v", err)
	}
	const callers = 8
	results := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.Admit("adult-1", 1)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, ErrPoolFull) {
			t.Fatalf("a caller on a full pool got %v, want ErrPoolFull", err)
		}
	}
	if got := p.Load().Used; got != 10 {
		t.Fatalf("used = %d after refusals, want 10: a refusal must hold nothing", got)
	}
	p.Release(held)
	if _, err := p.Admit("adult-1", 10); err != nil {
		t.Fatalf("the refusal is not retryable once room is free: %v", err)
	}
}

func TestG4Admission_ReleaseFrees(t *testing.T) {
	p := newTestPool(t, 50, nil)
	a, err := p.Admit("owner-1", 30)
	if err != nil {
		t.Fatalf("admission refused: %v", err)
	}
	b, err := p.Admit("adult-1", 20)
	if err != nil {
		t.Fatalf("admission refused: %v", err)
	}
	if _, err := p.Admit("agent-1", 1); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("a full pool admitted anyway: %v", err)
	}
	p.Release(a)
	l := p.Load()
	if l.Used != 20 || l.ByGroup["owner-1"] != 0 {
		t.Fatalf("after release load = %+v by group %v, want 20 used and owner-1 gone", l, l.ByGroup)
	}
	c, err := p.Admit("owner-1", 30)
	if err != nil {
		t.Fatalf("released tokens were not given back: %v", err)
	}
	p.Release(b)
	p.Release(c)
	if got := p.Load().Used; got != 0 {
		t.Fatalf("used = %d after every release, want 0", got)
	}
}

func TestG4Admission_DoubleReleaseNoDrift(t *testing.T) {
	p := newTestPool(t, 20, nil)
	a, err := p.Admit("owner-1", 20)
	if err != nil {
		t.Fatalf("admission refused: %v", err)
	}
	p.Release(a)
	p.Release(a)
	p.Release(a)
	p.Release(Ticket{})
	if got := p.Load().Used; got != 0 {
		t.Fatalf("used = %d after repeated releases, want 0", got)
	}
	b, err := p.Admit("adult-1", 15)
	if err != nil {
		t.Fatalf("admission after the repeated releases refused: %v", err)
	}
	p.Release(b)
	p.Release(b)
	l := p.Load()
	if l.Used != 0 {
		t.Fatalf("used = %d, want 0: a second release moved the pool", l.Used)
	}
	if len(l.ByGroup) != 0 {
		t.Fatalf("by group = %v, want an empty snapshot", l.ByGroup)
	}
}

func TestG4Admission_SharesCapEachGroup(t *testing.T) {
	p := newTestPool(t, 100, map[string]int{"adult-1": 40, "agent-1": 60})
	if _, err := p.Admit("adult-1", 40); err != nil {
		t.Fatalf("a group's own share was refused: %v", err)
	}
	if _, err := p.Admit("adult-1", 1); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("a group past its share got %v, want ErrPoolFull", err)
	}
	l := p.Load()
	if l.Used != 40 || l.Capacity != 100 {
		t.Fatalf("load = %+v, want 40 used of 100", l)
	}
	if l.ByGroup["adult-1"] != 40 {
		t.Fatalf("by group = %v, want adult-1 at 40", l.ByGroup)
	}
	if _, err := p.Admit("agent-1", 60); err != nil {
		t.Fatalf("the other group's share was refused: %v", err)
	}
	if got := p.Load().Used; got != 100 {
		t.Fatalf("used = %d, want 100", got)
	}
}

func TestG4Admission_SharesDoNotBorrow(t *testing.T) {
	p := newTestPool(t, 100, map[string]int{"adult-1": 40, "agent-1": 60})
	if _, err := p.Admit("adult-1", 40); err != nil {
		t.Fatalf("admission refused: %v", err)
	}
	if _, err := p.Admit("adult-1", 1); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("a group borrowed an idle share: %v", err)
	}
	if got := p.Load().Used; got != 40 {
		t.Fatalf("used = %d, want 40: the idle share of agent-1 stayed out of reach", got)
	}
}

func TestG4Admission_SharesOverCommitRefused(t *testing.T) {
	if _, err := NewPool(100, map[string]int{"adult-1": 60, "agent-1": 60}); !errors.Is(err, ErrOverCommit) {
		t.Fatalf("shares adding past capacity gave %v, want ErrOverCommit", err)
	}
	if _, err := NewPool(100, map[string]int{"adult-1": 0, "agent-1": 10}); !errors.Is(err, ErrOverCommit) {
		t.Fatalf("a zero share gave %v, want ErrOverCommit", err)
	}
	if _, err := NewPool(100, map[string]int{"adult-1": -5, "agent-1": 10}); !errors.Is(err, ErrOverCommit) {
		t.Fatalf("a negative share gave %v, want ErrOverCommit", err)
	}
	if _, err := NewPool(0, nil); !errors.Is(err, ErrBadCapacity) {
		t.Fatalf("a pool with no capacity gave %v, want ErrBadCapacity", err)
	}
	if _, err := NewPool(-1, nil); !errors.Is(err, ErrBadCapacity) {
		t.Fatalf("a pool with a negative capacity gave %v, want ErrBadCapacity", err)
	}
	if _, err := NewPool(100, map[string]int{"adult-1": 100}); err != nil {
		t.Fatalf("shares exactly filling the pool were refused: %v", err)
	}
}

func TestG4Admission_NoShareRefused(t *testing.T) {
	p := newTestPool(t, 100, map[string]int{"adult-1": 50})
	if _, err := p.Admit("minor-1", 10); !errors.Is(err, ErrNoShare) {
		t.Fatalf("a group with no share got %v, want ErrNoShare", err)
	}
	if _, err := p.Admit("", 10); !errors.Is(err, ErrNoShare) {
		t.Fatalf("an empty group got %v, want ErrNoShare", err)
	}
	if got := p.Load().Used; got != 0 {
		t.Fatalf("used = %d after refusals, want 0", got)
	}
	empty := newTestPool(t, 100, map[string]int{})
	if _, err := empty.Admit("adult-1", 1); !errors.Is(err, ErrNoShare) {
		t.Fatalf("an empty share table admitted a group: %v", err)
	}
	single := newTestPool(t, 10, nil)
	if _, err := single.Admit("owner-1", 10); err != nil {
		t.Fatalf("single-user mode refused a group: %v", err)
	}
}

func TestG4Admission_ZeroAndNegativeTokensRefused(t *testing.T) {
	p := newTestPool(t, 10, nil)
	for _, n := range []int{0, -1, -1000} {
		if _, err := p.Admit("owner-1", n); !errors.Is(err, ErrBadTokens) {
			t.Fatalf("Admit with %d tokens gave %v, want ErrBadTokens", n, err)
		}
	}
	if got := p.Load().Used; got != 0 {
		t.Fatalf("used = %d after bad requests, want 0", got)
	}
	shared := newTestPool(t, 10, map[string]int{"adult-1": 10})
	if _, err := shared.Admit("adult-1", 0); !errors.Is(err, ErrBadTokens) {
		t.Fatalf("Admit with 0 tokens in share mode gave %v, want ErrBadTokens", err)
	}
	if _, err := shared.Admit("adult-1", -1); !errors.Is(err, ErrBadTokens) {
		t.Fatalf("Admit with -1 tokens in share mode gave %v, want ErrBadTokens", err)
	}
}

func TestG4Admission_ConcurrentAdmitRelease(t *testing.T) {
	const (
		workers   = 8
		rounds    = 200
		perCall   = 10
		capacity  = 200
		maxHeld   = 2
		groupName = "owner-1"
	)
	p := newTestPool(t, capacity, nil)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var held []Ticket
			for i := 0; i < rounds; i++ {
				tk, err := p.Admit(groupName, perCall)
				if err != nil {
					if !errors.Is(err, ErrPoolFull) {
						t.Errorf("admission gave %v, want ErrPoolFull", err)
						return
					}
				} else {
					held = append(held, tk)
					if used := p.Load().Used; used > capacity {
						t.Errorf("used = %d, past the capacity of %d", used, capacity)
						return
					}
				}
				for len(held) > maxHeld {
					p.Release(held[0])
					held = held[1:]
				}
			}
			for _, tk := range held {
				p.Release(tk)
			}
		}()
	}
	wg.Wait()
	snap := p.Load()
	if snap.Used != 0 {
		t.Fatalf("used = %d after every worker let go, want 0", snap.Used)
	}
	if len(snap.ByGroup) != 0 {
		t.Fatalf("by group = %v, want an empty snapshot", snap.ByGroup)
	}
}

func TestG4Admission_ConcurrentSharesRespectCaps(t *testing.T) {
	const (
		workers  = 6
		rounds   = 100
		perCall  = 5
		capacity = 60
	)
	shares := map[string]int{"adult-1": 20, "agent-1": 20, "owner-1": 20}
	p := newTestPool(t, capacity, shares)
	var wg sync.WaitGroup
	for _, g := range []string{"adult-1", "agent-1", "owner-1"} {
		group := g
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < rounds; i++ {
					tk, err := p.Admit(group, perCall)
					if err != nil {
						if !errors.Is(err, ErrPoolFull) {
							t.Errorf("admission for %s gave %v, want ErrPoolFull", group, err)
							return
						}
						continue
					}
					p.Release(tk)
				}
			}()
		}
	}
	wg.Wait()
	snap := p.Load()
	if snap.Used != 0 {
		t.Fatalf("used = %d after every worker let go, want 0", snap.Used)
	}
	for g, n := range snap.ByGroup {
		if n > shares[g] {
			t.Errorf("group %s held %d, past its share of %d", g, n, shares[g])
		}
	}
}

func TestG4Admission_LoadNotExposedByAPI(t *testing.T) {
	dir := filepath.Join("..", "api")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	// The HTTP API reaches the pool only through this package; none of its non-test files imports it.
	patterns := []*regexp.Regexp{
		regexp.MustCompile("\"skeinworks/shim/internal/node/gateway\""),
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("reading %s/%s: %v", dir, name, err)
		}
		for _, re := range patterns {
			if re.Match(raw) {
				t.Errorf("internal/node/api/%s imports the gateway package; the HTTP API must never reach the pool snapshot", name)
			}
		}
	}
}

func TestG4Admission_NoClockOrParkedCallerInPackage(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("reading the package directory: %v", err)
	}
	forbidden := []struct {
		what string
		re   *regexp.Regexp
	}{
		{"the time package", regexp.MustCompile(`\btime\.`)},
		{"the word time", regexp.MustCompile(`\btime\b`)},
		{"a sleep", regexp.MustCompile(`\bSleep\(`)},
		{"a ticker", regexp.MustCompile(`\bTicker\b`)},
		{"a timer", regexp.MustCompile(`\bTimer\b`)},
		{"a wall clock read", regexp.MustCompile(`\.Now\(`)},
		{"a context deadline", regexp.MustCompile(`\bcontext\.`)},
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name != "admission.go" {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		for _, f := range forbidden {
			if f.re.Match(raw) {
				t.Errorf("%s mentions %s; admission takes no clock and parks no caller", name, f.what)
			}
		}
	}
}
