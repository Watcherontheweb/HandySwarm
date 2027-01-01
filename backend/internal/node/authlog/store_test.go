package authlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/keystore"
)

// stateDir returns a fresh private state directory.
func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fakeClock() func() int64 {
	var mu sync.Mutex
	var now int64 = 1_700_000_000_000
	return func() int64 {
		mu.Lock()
		defer mu.Unlock()
		now += 10
		return now
	}
}

func openLog(t *testing.T, dir string) *Log {
	t.Helper()
	l, err := OpenWithClock(dir, fakeClock())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func mkEntry(signerID string, seq uint64, body string) entry.Entry {
	return entry.Entry{
		V:         1,
		Kind:      "test.entry",
		Household: "household-1",
		Signer:    entry.Signer{Kind: "node", ID: signerID},
		SignerSeq: seq,
		Body:      json.RawMessage(body),
	}
}

func hashOf(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestG2AuthLog_AppendGetAllOrder(t *testing.T) {
	l := openLog(t, stateDir(t))
	var want []entry.Entry
	for i := 1; i <= 5; i++ {
		e := mkEntry("node-1", uint64(i), fmt.Sprintf(`{"n":%d}`, i))
		seq, err := l.Append(e)
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		if seq != int64(i) {
			t.Fatalf("append %d: seq %d", i, seq)
		}
		want = append(want, e)
	}
	all, err := l.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 {
		t.Fatalf("want 5 entries, got %d", len(all))
	}
	for i, e := range all {
		if hashOf(t, e) != hashOf(t, want[i]) {
			t.Fatalf("entry %d is out of order or changed", i)
		}
	}
	got, err := l.Get(hashOf(t, want[2]))
	if err != nil {
		t.Fatal(err)
	}
	if hashOf(t, got) != hashOf(t, want[2]) {
		t.Fatal("Get returned another entry")
	}
	seq, hash, err := l.HeadErr()
	if err != nil || seq != 5 || hash != hashOf(t, want[4]) {
		t.Fatalf("head: %d %s %v", seq, hash, err)
	}
	s2, h2 := l.Head()
	if s2 != seq || h2 != hash {
		t.Fatal("Head and HeadErr disagree")
	}
}

func TestG2AuthLog_EmptyHead(t *testing.T) {
	l := openLog(t, stateDir(t))
	seq, hash := l.Head()
	if seq != 0 || hash != "" {
		t.Fatalf("empty log head: %d %q", seq, hash)
	}
	all, err := l.All()
	if err != nil || len(all) != 0 {
		t.Fatalf("empty log: %v %v", all, err)
	}
}

func TestG2AuthLog_GetUnknown(t *testing.T) {
	l := openLog(t, stateDir(t))
	if _, err := l.Get("00ff"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestG2AuthLog_StoresSignaturesAndRoundTrips(t *testing.T) {
	l := openLog(t, stateDir(t))
	e := mkEntry("node-1", 1, `{"a":1}`)
	e.Parents = []string{"aa"}
	e.Admission = &entry.Admission{Node: "node-1", Parents: []string{"bb"}, CheckpointSeq: 3, Nonce: "n"}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "ed25519", Sig: []byte{1, 2, 3}}}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	got, err := l.Get(hashOf(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Signatures) != 1 || !reflect.DeepEqual(got.Signatures[0].Sig, []byte{1, 2, 3}) {
		t.Fatalf("signatures were not stored: %+v", got.Signatures)
	}
	if got.Admission == nil || got.Admission.CheckpointSeq != 3 || got.Admission.Nonce != "n" {
		t.Fatalf("admission was not stored: %+v", got.Admission)
	}
}

func TestG2AuthLog_IdenticalReappendIsIdempotent(t *testing.T) {
	l := openLog(t, stateDir(t))
	e := mkEntry("node-1", 1, `{"a":1}`)
	first, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	other := mkEntry("node-1", 2, `{"a":2}`)
	if _, err := l.Append(other); err != nil {
		t.Fatal(err)
	}
	again, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatalf("re-append returned seq %d, want %d", again, first)
	}
	all, _ := l.All()
	if len(all) != 2 {
		t.Fatalf("re-append added a row: %d entries", len(all))
	}
}

func TestG2AuthLog_UpdateRefused(t *testing.T) {
	l := openLog(t, stateDir(t))
	if _, err := l.Append(mkEntry("node-1", 1, `{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.Exec("UPDATE entries SET kind = 'x'"); err == nil {
		t.Fatal("UPDATE on entries was allowed")
	}
	if _, err := l.db.Exec("UPDATE entries SET bytes = x'00'"); err == nil {
		t.Fatal("UPDATE of bytes was allowed")
	}
}

func TestG2AuthLog_DeleteRefused(t *testing.T) {
	l := openLog(t, stateDir(t))
	if _, err := l.Append(mkEntry("node-1", 1, `{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.Exec("DELETE FROM entries"); err == nil {
		t.Fatal("DELETE on entries was allowed")
	}
	all, _ := l.All()
	if len(all) != 1 {
		t.Fatal("the row is gone")
	}
}

func TestG2AuthLog_DuplicatePairIsStored(t *testing.T) {
	l := openLog(t, stateDir(t))
	a := mkEntry("node-1", 1, `{"v":"a"}`)
	b := mkEntry("node-1", 1, `{"v":"b"}`)
	sa, err := l.Append(a)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := l.Append(b)
	if err != nil {
		t.Fatalf("a duplicate pair must be storable: %v", err)
	}
	if sa == sb {
		t.Fatal("both entries got one seq")
	}
	all, _ := l.All()
	if pairs := entry.FindDuplicates(all); len(pairs) != 1 {
		t.Fatalf("want one duplicate pair, got %+v", pairs)
	}
}

func TestG2AuthLog_VerifyPassesOnHonestLog(t *testing.T) {
	l := openLog(t, stateDir(t))
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(mkEntry("node-1", uint64(i), fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestG2AuthLog_VerifyCatchesEditedBytes(t *testing.T) {
	l := openLog(t, stateDir(t))
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(mkEntry("node-1", uint64(i), fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.db.Exec("DROP TRIGGER entries_no_update"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	var raw []byte
	if err := l.db.QueryRow("SELECT bytes FROM entries WHERE seq = 2").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	edited := []byte(strings.Replace(string(raw), `"n":2`, `"n":9`, 1))
	if string(edited) == string(raw) {
		t.Fatal("test edit did not change the bytes")
	}
	if _, err := l.db.Exec("UPDATE entries SET bytes = ? WHERE seq = 2", edited); err != nil {
		t.Fatal(err)
	}
	err := l.Verify()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("want ErrTampered, got %v", err)
	}
	var te *TamperError
	if !errors.As(err, &te) || te.Seq != 2 {
		t.Fatalf("want the tampered seq 2, got %+v", te)
	}
	if !strings.Contains(err.Error(), "2") {
		t.Fatalf("error does not name the sequence number: %v", err)
	}
}

func TestG2AuthLog_VerifyCatchesEditedColumnsAndDeletedRows(t *testing.T) {
	l := openLog(t, stateDir(t))
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(mkEntry("node-1", uint64(i), `{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.db.Exec("DROP TRIGGER entries_no_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.Exec("UPDATE entries SET signer_seq = 7 WHERE seq = 3"); err != nil {
		t.Fatal(err)
	}
	var te *TamperError
	if err := l.Verify(); !errors.As(err, &te) || te.Seq != 3 {
		t.Fatalf("edited column: got %v", err)
	}

	l2 := openLog(t, stateDir(t))
	for i := 1; i <= 3; i++ {
		if _, err := l2.Append(mkEntry("node-1", uint64(i), `{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l2.db.Exec("DROP TRIGGER entries_no_delete"); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.db.Exec("DELETE FROM entries WHERE seq = 2"); err != nil {
		t.Fatal(err)
	}
	if err := l2.Verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("deleted row: got %v", err)
	}
}

func TestG2AuthLog_FileMode0644Refused(t *testing.T) {
	dir := stateDir(t)
	path := filepath.Join(dir, "authority.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if l, err := OpenWithClock(dir, fakeClock()); !errors.Is(err, ErrUnsafeFile) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("want ErrUnsafeFile, got %v", err)
	}
}

func TestG2AuthLog_NewFileIs0600(t *testing.T) {
	dir := stateDir(t)
	l := openLog(t, dir)
	if _, err := l.Append(mkEntry("node-1", 1, `{}`)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"authority.db", "authority.db-wal"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			continue // the WAL may already be checkpointed away
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %o", name, info.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "authority.db")); err != nil {
		t.Fatal(err)
	}
}

func TestG2AuthLog_SymlinkedFileRefused(t *testing.T) {
	dir := stateDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "authority.db")); err != nil {
		t.Fatal(err)
	}
	if l, err := OpenWithClock(dir, fakeClock()); !errors.Is(err, ErrUnsafeFile) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("want ErrUnsafeFile, got %v", err)
	}
}

func TestG2AuthLog_UnsafeStateDirRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(dir); !errors.Is(err, keystore.ErrUnsafeDir) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("want keystore.ErrUnsafeDir, got %v", err)
	}
}

func TestG2AuthLog_PragmasAreSet(t *testing.T) {
	l := openLog(t, stateDir(t))
	var mode string
	var sync, fk, busy int
	if err := l.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := l.db.QueryRow("PRAGMA synchronous").Scan(&sync); err != nil {
		t.Fatal(err)
	}
	if err := l.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if err := l.db.QueryRow("PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || sync != 2 || fk != 1 || busy != 5000 {
		t.Fatalf("pragmas: journal %s synchronous %d foreign_keys %d busy_timeout %d", mode, sync, fk, busy)
	}
}

func TestG2AuthLog_ReopenSeesSameHead(t *testing.T) {
	dir := stateDir(t)
	l, err := OpenWithClock(dir, fakeClock())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(mkEntry("node-1", uint64(i), fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	seq, hash := l.Head()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2 := openLog(t, dir)
	s2, h2 := l2.Head()
	if s2 != seq || h2 != hash || seq != 3 {
		t.Fatalf("head after reopen: %d %s, before: %d %s", s2, h2, seq, hash)
	}
	next, err := l2.Append(mkEntry("node-1", 4, `{}`))
	if err != nil || next != 4 {
		t.Fatalf("append after reopen: %d %v", next, err)
	}
}

func TestG2AuthLog_AppendedAtComesFromInjectedClock(t *testing.T) {
	l := openLog(t, stateDir(t))
	if _, err := l.Append(mkEntry("node-1", 1, `{}`)); err != nil {
		t.Fatal(err)
	}
	var at int64
	if err := l.db.QueryRow("SELECT appended_at FROM entries WHERE seq = 1").Scan(&at); err != nil {
		t.Fatal(err)
	}
	if at != 1_700_000_000_010 {
		t.Fatalf("appended_at %d did not come from the injected clock", at)
	}
}

func TestG2AuthLog_ConcurrentAppendsGetDistinctIncreasingSeq(t *testing.T) {
	l := openLog(t, stateDir(t))
	const workers, each = 4, 25
	results := make([][]int64, workers)
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 1; i <= each; i++ {
				seq, err := l.Append(mkEntry(fmt.Sprintf("node-%d", w), uint64(i), fmt.Sprintf(`{"w":%d,"i":%d}`, w, i)))
				if err != nil {
					errs <- err
					return
				}
				results[w] = append(results[w], seq)
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var all []int64
	for w, r := range results {
		if !sort.SliceIsSorted(r, func(i, j int) bool { return r[i] < r[j] }) {
			t.Fatalf("worker %d saw non-increasing seq: %v", w, r)
		}
		all = append(all, r...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	for i, s := range all {
		if s != int64(i+1) {
			t.Fatalf("seq values are not 1..%d without repeats: %v", workers*each, all)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
}
