package projection

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// G3-FX5: annotations are keyed by (entry, kind, subject); a projection
// written with the older (entry, kind) key is migrated in place. Synthetic
// ids only.

func fx5PK(t *testing.T, q *sql.DB) string {
	t.Helper()
	rows, err := q.Query("SELECT name FROM pragma_table_info('annotations') WHERE pk > 0 ORDER BY pk")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	return strings.Join(cols, ",")
}

func TestG3FX5_AnnotationsKeyedBySubject(t *testing.T) {
	db := openG3DB(t)
	if pk := fx5PK(t, db.Reader()); pk != "entry,kind,subject" {
		t.Fatalf("annotations key %q", pk)
	}
}

func TestG3FX5_MigratesOldKeyInPlace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, dbName)
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec("CREATE TABLE annotations (entry TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY (entry, kind)); " +
		"INSERT INTO annotations VALUES ('e-1','removal_void','node-b','live'), ('e-2','total_loss','node-n','reset')"); err != nil {
		t.Fatal(err)
	}
	old.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 2; round++ { // a second open is a no-op
		db, err := Open(dir)
		if err != nil {
			t.Fatalf("open %d: %v", round, err)
		}
		if pk := fx5PK(t, db.Reader()); pk != "entry,kind,subject" {
			t.Fatalf("open %d: annotations key %q", round, pk)
		}
		var rows string
		if rows, err = dumpTable(db.Reader(), "annotations"); err != nil {
			t.Fatal(err)
		}
		if rows != "e-1\tremoval_void\tnode-b\tlive\ne-2\ttotal_loss\tnode-n\treset\n" {
			t.Fatalf("open %d: rows not kept: %q", round, rows)
		}
		var left int
		if err := db.Reader().QueryRow("SELECT count(*) FROM sqlite_master WHERE name LIKE 'annotations_%'").Scan(&left); err != nil || left != 0 {
			t.Fatalf("open %d: leftover migration table (%d, %v)", round, left, err)
		}
		db.Close()
	}
	// The migrated file takes both removal voids of one entry.
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := fold.NewState()
	st.Annotations = []fold.AnnotationRecord{
		{Kind: fold.AnnotationRemovalVoid, Subject: "node-b", Entry: "replace-1", Reason: "live"},
		{Kind: fold.AnnotationRemovalVoid, Subject: "node-c", Entry: "replace-1", Reason: "live"},
	}
	if err := db.Apply(st, 0); err != nil {
		t.Fatal(err)
	}
	if n := g3Count(t, db, "annotations"); n != 2 {
		t.Fatalf("annotations rows %d, want 2", n)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("mode after migration: %v %v", fi.Mode().Perm(), err)
	}
}
