package projection_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/projection"
)

// g763Verifier is a permissive fold verifier so tests can drive production
// code paths that need a fold.Verifier without authorising anything real.
type g763Verifier struct{}

func (g763Verifier) Authorize(_ *fold.State, _ entry.Entry) error { return nil }

func g763Open(t *testing.T) *projection.DB {
	t.Helper()
	db, err := projection.Open(t.TempDir())
	if err != nil {
		t.Fatalf("projection.Open: %v", err)
	}
	return db
}

func TestG3Projection_OpenApplyHashDeterministic(t *testing.T) {
	db := g763Open(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("projection.DB.Close: %v", err)
		}
	}()

	st := fold.NewState()
	if err := db.Apply(st, 0); err != nil {
		t.Fatalf("projection.DB.Apply: %v", err)
	}

	first, err := projection.ProjectionHash(db)
	if err != nil {
		t.Fatalf("projection.ProjectionHash: %v", err)
	}
	second, err := projection.ProjectionHash(db)
	if err != nil {
		t.Fatalf("projection.ProjectionHash (second call): %v", err)
	}

	if first == "" {
		t.Error("projection hash is empty after applying a state")
	}
	if first != second {
		t.Errorf("projection hash is not stable: %q then %q", first, second)
	}
}

func TestG3Projection_HashMatchesAcrossDatabases(t *testing.T) {
	st := fold.NewState()
	hashes := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		db := g763Open(t)
		if err := db.Apply(st, 0); err != nil {
			t.Fatalf("projection.DB.Apply: %v", err)
		}
		h, err := projection.ProjectionHash(db)
		if err != nil {
			t.Fatalf("projection.ProjectionHash: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("projection.DB.Close: %v", err)
		}
		hashes = append(hashes, h)
	}
	if hashes[0] == "" || hashes[1] == "" {
		t.Fatalf("projection hash is empty: %q, %q", hashes[0], hashes[1])
	}
	if hashes[0] != hashes[1] {
		t.Errorf("two databases folded from the same state disagree: %q vs %q", hashes[0], hashes[1])
	}
}

func TestG3Projection_HashSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := projection.Open(dir)
	if err != nil {
		t.Fatalf("projection.Open: %v", err)
	}
	st := fold.NewState()
	if err := db.Apply(st, 0); err != nil {
		t.Fatalf("projection.DB.Apply: %v", err)
	}
	before, err := projection.ProjectionHash(db)
	if err != nil {
		t.Fatalf("projection.ProjectionHash: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("projection.DB.Close: %v", err)
	}

	reopened, err := projection.Open(dir)
	if err != nil {
		t.Fatalf("projection.Open (reopen): %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("projection.DB.Close (reopen): %v", err)
		}
	}()
	after, err := projection.ProjectionHash(reopened)
	if err != nil {
		t.Fatalf("projection.ProjectionHash (reopen): %v", err)
	}
	if before != after {
		t.Errorf("projection hash changed across a reopen: %q then %q", before, after)
	}
}

func TestG3Projection_ReaderIsUsable(t *testing.T) {
	db := g763Open(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("projection.DB.Close: %v", err)
		}
	}()

	rd := db.Reader()
	if rd == nil {
		t.Fatal("projection.DB.Reader returned nil")
	}
	if err := rd.Ping(); err != nil {
		t.Errorf("reader ping: %v", err)
	}
}

func TestG3Projection_NoticeIDIsStableAndDiscriminating(t *testing.T) {
	a := projection.NoticeID("entry-hash-a", "notice.kind")
	b := projection.NoticeID("entry-hash-a", "notice.kind")
	c := projection.NoticeID("entry-hash-b", "notice.kind")
	d := projection.NoticeID("entry-hash-a", "notice.other")

	if a == "" {
		t.Fatal("projection.NoticeID returned an empty id")
	}
	if a != b {
		t.Errorf("projection.NoticeID is not deterministic: %q then %q", a, b)
	}
	if a == c {
		t.Errorf("projection.NoticeID ignores the entry hash: %q", a)
	}
	if a == d {
		t.Errorf("projection.NoticeID ignores the kind: %q", a)
	}
}

func TestG3Projection_RouteWithoutEventsIsEmpty(t *testing.T) {
	rows, cards := projection.Route(fold.NewState(), nil)
	if len(rows) != 0 {
		t.Errorf("Route with no events returned %d notice rows", len(rows))
	}
	if len(cards) != 0 {
		t.Errorf("Route with no events returned %d owner card rows", len(cards))
	}
}

func TestG3Projection_RecipientsForKeysAreUnique(t *testing.T) {
	st := fold.NewState()
	got := projection.RecipientsFor(st, "owner-1", "cred-1")
	again := projection.RecipientsFor(st, "owner-1", "cred-1")

	if len(got) != len(again) {
		t.Fatalf("RecipientsFor is not deterministic: %d then %d", len(got), len(again))
	}
	seen := map[string]bool{}
	for i, r := range got {
		key := r.Key()
		if key == "" {
			t.Errorf("recipient %d has an empty key", i)
			continue
		}
		if seen[key] {
			t.Errorf("duplicate recipient key %q", key)
		}
		seen[key] = true
		if key != again[i].Key() {
			t.Errorf("recipient %d key changed between calls: %q then %q", i, key, again[i].Key())
		}
	}
}

func TestG3Projection_StoreNoticesEmptyThenReadBack(t *testing.T) {
	db := g763Open(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("projection.DB.Close: %v", err)
		}
	}()

	if err := projection.StoreNotices(db, nil, nil); err != nil {
		t.Fatalf("projection.StoreNotices with no rows: %v", err)
	}

	banners, err := projection.Banners(db, "owner-1")
	if err != nil {
		t.Fatalf("projection.Banners: %v", err)
	}
	if len(banners) != 0 {
		t.Errorf("Banners returned %d rows for a database with no notices", len(banners))
	}

	cards, err := projection.OwnerCardRows(db)
	if err != nil {
		t.Fatalf("projection.OwnerCardRows: %v", err)
	}
	if len(cards) != 0 {
		t.Errorf("OwnerCardRows returned %d rows for a database with no cards", len(cards))
	}
}

func TestG3Projection_BannersForUnknownPrincipalIsEmpty(t *testing.T) {
	db := g763Open(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("projection.DB.Close: %v", err)
		}
	}()

	banners, err := projection.Banners(db, "nobody-1")
	if err != nil {
		t.Fatalf("projection.Banners: %v", err)
	}
	if len(banners) != 0 {
		t.Errorf("Banners returned %d rows for an unknown principal", len(banners))
	}
}

func TestG3Projection_NilDatabaseIsRefused(t *testing.T) {
	const want = "projection: no database"

	if _, err := projection.ProjectionHash(nil); err == nil {
		t.Error("ProjectionHash(nil): want an error, got nil")
	} else if err.Error() != want {
		t.Errorf("ProjectionHash(nil): got error %q, want %q", err.Error(), want)
	}

	if _, err := projection.Banners(nil, "owner-1"); err == nil {
		t.Error("Banners(nil): want an error, got nil")
	} else if err.Error() != want {
		t.Errorf("Banners(nil): got error %q, want %q", err.Error(), want)
	}

	if _, err := projection.OwnerCardRows(nil); err == nil {
		t.Error("OwnerCardRows(nil): want an error, got nil")
	} else if err.Error() != want {
		t.Errorf("OwnerCardRows(nil): got error %q, want %q", err.Error(), want)
	}

	if err := projection.StoreNotices(nil, nil, nil); err == nil {
		t.Error("StoreNotices(nil): want an error, got nil")
	} else if err.Error() != want {
		t.Errorf("StoreNotices(nil): got error %q, want %q", err.Error(), want)
	}
}

func TestG3Projection_OpenRefusesUnusablePaths(t *testing.T) {
	if db, err := projection.Open(""); err == nil {
		db.Close()
		t.Error("projection.Open with an empty path succeeded")
	}

	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if db, err := projection.Open(file); err == nil {
		db.Close()
		t.Error("projection.Open on a regular file succeeded")
	}
}

func TestG3Projection_RebuildOfEmptyLogIsRefused(t *testing.T) {
	db := g763Open(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("projection.DB.Close: %v", err)
		}
	}()

	dir := filepath.Join(t.TempDir(), "authlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	lg, err := authlog.Open(dir)
	if err != nil {
		t.Fatalf("authlog.Open: %v", err)
	}
	defer lg.Close()

	if _, err := db.Rebuild(lg, g763Verifier{}); !errors.Is(err, projection.ErrNoEntries) {
		t.Errorf("Rebuild on an empty log = %v, want ErrNoEntries", err)
	}
}
