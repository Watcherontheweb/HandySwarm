package turn

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// memStore is the test fake for Store. It keeps the saved map and can be
// told to fail every save.
type memStore struct {
	mu    sync.Mutex
	data  map[string]uint64
	fail  bool
	saves int
}

func (s *memStore) Load() (map[string]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]uint64, len(s.data))
	for conv, tok := range s.data {
		out[conv] = tok
	}
	return out, nil
}

func (s *memStore) Save(m map[string]uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("turn: store save failed")
	}
	s.data = m
	s.saves++
	return nil
}

func newTestTable(t *testing.T, store Store) *Table {
	t.Helper()
	tbl, err := NewTable(store)
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	return tbl
}

// TestG4Lease_TokensIncrease checks that the first grant is 1, that every
// later grant is exactly one more, and that re-granting the same holder is
// still a new token.
func TestG4Lease_TokensIncrease(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-a"

	first, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("first Grant: %v", err)
	}
	if first.Token != 1 {
		t.Fatalf("first grant token = %d, want 1", first.Token)
	}
	if first.Conversation != conv || first.Holder != "agent-1" {
		t.Fatalf("first lease = %+v, want conversation %q holder agent-1", first, conv)
	}

	second, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("second Grant: %v", err)
	}
	if second.Token != 2 {
		t.Fatalf("re-grant to the same holder token = %d, want 2", second.Token)
	}

	third, err := tbl.Grant(conv, "adult-1")
	if err != nil {
		t.Fatalf("third Grant: %v", err)
	}
	if third.Token != 3 {
		t.Fatalf("third grant token = %d, want 3", third.Token)
	}

	cur := tbl.Current(conv)
	if cur.Token != 3 || cur.Holder != "adult-1" {
		t.Fatalf("Current = %+v, want token 3 holder adult-1", cur)
	}
}

// TestG4Lease_StaleRefused is the negative test for the fencing rule: once a
// newer lease exists, the older token is refused.
func TestG4Lease_StaleRefused(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-a"

	old, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	fresh, err := tbl.Grant(conv, "adult-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}

	if err := tbl.Check(conv, old.Token); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("Check(old token) = %v, want ErrStaleLease", err)
	}
	if err := tbl.Check(conv, fresh.Token); err != nil {
		t.Fatalf("Check(current token) = %v, want nil", err)
	}
	// A token that was never granted is also refused, not accepted.
	if err := tbl.Check(conv, fresh.Token+1); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("Check(ungranted higher token) = %v, want ErrStaleLease", err)
	}
}

// TestG4Lease_NoLeaseRefused is the negative test for the no-lease rule: a
// conversation that was never granted refuses every token, and Do does not
// run its operation.
func TestG4Lease_NoLeaseRefused(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-never"

	if err := tbl.Check(conv, 0); !errors.Is(err, ErrNoLease) {
		t.Fatalf("Check(token 0, no lease) = %v, want ErrNoLease", err)
	}
	if err := tbl.Check(conv, 1); !errors.Is(err, ErrNoLease) {
		t.Fatalf("Check(token 1, no lease) = %v, want ErrNoLease", err)
	}
	if got := tbl.Current(conv); got != (Lease{}) {
		t.Fatalf("Current(no lease) = %+v, want zero Lease", got)
	}

	ran := false
	err := tbl.Do(conv, 1, func() error { ran = true; return nil })
	if !errors.Is(err, ErrNoLease) {
		t.Fatalf("Do(no lease) = %v, want ErrNoLease", err)
	}
	if ran {
		t.Fatal("Do ran its operation although no lease exists")
	}
}

// TestG4Lease_FenceRunsOnlyOnCurrent checks that Do runs the operation only
// for the current token, propagates the operation's error, and refuses a
// stale token without running the operation.
func TestG4Lease_FenceRunsOnlyOnCurrent(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-a"

	first, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	second, err := tbl.Grant(conv, "adult-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}

	ranCurrent := false
	if err := tbl.Do(conv, second.Token, func() error { ranCurrent = true; return nil }); err != nil {
		t.Fatalf("Do(current token) = %v, want nil", err)
	}
	if !ranCurrent {
		t.Fatal("Do did not run the operation for the current token")
	}

	ranStale := false
	err = tbl.Do(conv, first.Token, func() error { ranStale = true; return nil })
	if !errors.Is(err, ErrStaleLease) {
		t.Fatalf("Do(stale token) = %v, want ErrStaleLease", err)
	}
	if ranStale {
		t.Fatal("Do ran the operation for a stale token")
	}

	wantErr := errors.New("turn: operation failed")
	ranFailing := false
	err = tbl.Do(conv, second.Token, func() error { ranFailing = true; return wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("Do(failing op) = %v, want the operation's error", err)
	}
	if !ranFailing {
		t.Fatal("Do did not run the failing operation")
	}
}

// TestG4Lease_GrantWaitsForRunningOp checks the fence guarantee: while a
// fenced operation holds the table lock, a Grant waits and only completes
// after the operation has returned.
func TestG4Lease_GrantWaitsForRunningOp(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-a"

	first, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}

	opStarted := make(chan struct{})
	opRelease := make(chan struct{})
	opDone := make(chan error, 1)
	var finished atomic.Bool
	go func() {
		opDone <- tbl.Do(conv, first.Token, func() error {
			close(opStarted)
			<-opRelease
			finished.Store(true)
			return nil
		})
	}()
	<-opStarted

	type grantResult struct {
		token       uint64
		err         error
		sawFinished bool
	}
	grantReturned := make(chan grantResult, 1)
	go func() {
		l, err := tbl.Grant(conv, "adult-1")
		grantReturned <- grantResult{token: l.Token, err: err, sawFinished: finished.Load()}
	}()

	// Give the Grant goroutine a chance to block on the table lock. It must
	// not complete while the operation holds it.
	for i := 0; i < 8; i++ {
		runtime.Gosched()
	}
	select {
	case <-grantReturned:
		t.Fatal("Grant completed while a fenced operation was running")
	default:
	}

	close(opRelease)
	if err := <-opDone; err != nil {
		t.Fatalf("Do: %v", err)
	}
	res := <-grantReturned
	if res.err != nil {
		t.Fatalf("Grant after op: %v", res.err)
	}
	if res.token != first.Token+1 {
		t.Fatalf("Grant after op token = %d, want %d", res.token, first.Token+1)
	}
	if !res.sawFinished {
		t.Fatal("Grant completed before the running operation returned")
	}
}

// TestG4Lease_SaveFailureHandsOutNoLease is the negative test for the
// persistence rule: when the save fails, no lease is handed out, the
// in-memory counter does not advance, and the next successful grant still
// starts from the token the store actually holds.
func TestG4Lease_SaveFailureHandsOutNoLease(t *testing.T) {
	st := &memStore{fail: true}
	tbl := newTestTable(t, st)
	const conv = "conv-a"

	l, err := tbl.Grant(conv, "agent-1")
	if err == nil {
		t.Fatalf("Grant with failing store returned lease %+v, want an error", l)
	}
	if l != (Lease{}) {
		t.Fatalf("Grant with failing store returned %+v, want zero Lease", l)
	}
	if got := tbl.Current(conv); got != (Lease{}) {
		t.Fatalf("Current after failed save = %+v, want zero Lease", got)
	}
	if err := tbl.Check(conv, 1); !errors.Is(err, ErrNoLease) {
		t.Fatalf("Check after failed save = %v, want ErrNoLease", err)
	}

	st.mu.Lock()
	st.fail = false
	st.mu.Unlock()
	next, err := tbl.Grant(conv, "agent-1")
	if err != nil {
		t.Fatalf("Grant after store recovered: %v", err)
	}
	if next.Token != 1 {
		t.Fatalf("token after failed save = %d, want 1 (the counter must not advance on failure)", next.Token)
	}
}

// TestG4Lease_RestartContinuesAfterLoad checks that a new Table over the
// same Store never reissues a token: the saved counter continues from where
// it left off.
func TestG4Lease_RestartContinuesAfterLoad(t *testing.T) {
	st := &memStore{}
	tbl1 := newTestTable(t, st)
	const convA = "conv-a"
	const convB = "conv-b"

	if _, err := tbl1.Grant(convA, "agent-1"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	last, err := tbl1.Grant(convA, "adult-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if last.Token != 2 {
		t.Fatalf("token before restart = %d, want 2", last.Token)
	}
	if _, err := tbl1.Grant(convB, "agent-1"); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	tbl2 := newTestTable(t, st)
	if got := tbl2.Current(convA); got.Token != 2 {
		t.Fatalf("Current after restart token = %d, want 2", got.Token)
	}
	if err := tbl2.Check(convA, 2); err != nil {
		t.Fatalf("Check(restored token) = %v, want nil", err)
	}
	if err := tbl2.Check(convA, 1); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("Check(pre-restart token) = %v, want ErrStaleLease", err)
	}
	after, err := tbl2.Grant(convA, "agent-1")
	if err != nil {
		t.Fatalf("Grant after restart: %v", err)
	}
	if after.Token != 3 {
		t.Fatalf("token after restart grant = %d, want 3 (never reissued)", after.Token)
	}
	if got := tbl2.Current(convB); got.Token != 1 {
		t.Fatalf("Current(conv-b) after restart token = %d, want 1", got.Token)
	}
}

// TestG4Lease_ConversationsIndependent checks that each conversation counts
// on its own: two conversations both start at 1 and do not share a counter.
func TestG4Lease_ConversationsIndependent(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const convA = "conv-a"
	const convB = "conv-b"

	a1, err := tbl.Grant(convA, "agent-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	b1, err := tbl.Grant(convB, "adult-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if a1.Token != 1 || b1.Token != 1 {
		t.Fatalf("first grants = %d and %d, want both 1", a1.Token, b1.Token)
	}
	a2, err := tbl.Grant(convA, "agent-1")
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if a2.Token != 2 {
		t.Fatalf("conv-a second token = %d, want 2", a2.Token)
	}
	if err := tbl.Check(convB, 1); err != nil {
		t.Fatalf("Check(conv-b, 1) = %v, want nil (conv-b was not re-granted)", err)
	}
	if err := tbl.Check(convA, 1); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("Check(conv-a, 1) = %v, want ErrStaleLease", err)
	}
}

// TestG4Lease_ConcurrentGrantsUnique runs many concurrent grants on one
// conversation and checks that every token is unique and the set is exactly
// 1..N. Run under -race.
func TestG4Lease_ConcurrentGrantsUnique(t *testing.T) {
	tbl := newTestTable(t, &memStore{})
	const conv = "conv-a"
	const workers = 8
	const per = 25
	total := workers * per
	totalTok := uint64(total)

	tokens := make(chan uint64, total)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < per; j++ {
				l, err := tbl.Grant(conv, "agent-1")
				if err != nil {
					t.Errorf("Grant: %v", err)
					return
				}
				tokens <- l.Token
			}
		}()
	}
	wg.Wait()
	close(tokens)

	seen := make(map[uint64]bool, total)
	for tok := range tokens {
		if seen[tok] {
			t.Fatalf("duplicate token %d", tok)
		}
		seen[tok] = true
	}
	if len(seen) != total {
		t.Fatalf("saw %d distinct tokens, want %d", len(seen), total)
	}
	for i := uint64(1); i <= totalTok; i++ {
		if !seen[i] {
			t.Fatalf("missing token %d", i)
		}
	}
	if got := tbl.Current(conv); got.Token != totalTok {
		t.Fatalf("Current token = %d, want %d", got.Token, totalTok)
	}
}

// TestG4Lease_NoClockInPackage greps every non-test Go file of this package
// for a clock: it fails if any file imports "time" or mentions a time call.
func TestG4Lease_NoClockInPackage(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	scanned := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		scanned++
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if p == "time" {
				t.Errorf("%s imports %q; this package must not take power from a clock", path, p)
			}
		}
		text := string(src)
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.NewTimer", "time.NewTicker", "time.Tick"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s mentions %q; this package must not read a clock or sleep", path, bad)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("no non-test .go files scanned in the package")
	}
}
