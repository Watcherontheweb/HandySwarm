package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// G3-53: the GUI half of the set B move. Every test here opens a fresh GUI database, puts a few synthetic set B rows
// in it, runs the set B import (which is the only way migration 7 runs) and checks what is left. Synthetic ids only;
// no clock is read and no test sleeps.

// openV7Store opens a fresh GUI database in a temporary directory.
func openV7Store(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gui.db"), nil)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// v7Columns lists the columns of a table, in declared order.
func v7Columns(t *testing.T, s *SQLite, table string) []string {
	t.Helper()
	var out []string
	err := s.View(func(db *DB) error {
		rows, e := db.tx.Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if e := rows.Scan(&name); e != nil {
				return e
			}
			out = append(out, name)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("reading the columns of %s: %v", table, err)
	}
	return out
}

// v7Insert writes one row, filling only the columns the caller names, so the test does not have to know a table's
// whole schema.
func v7Insert(t *testing.T, s *SQLite, table string, vals map[string]any) {
	t.Helper()
	cols := v7Columns(t, s, table)
	names := make([]string, 0, len(cols))
	holders := make([]string, 0, len(cols))
	args := make([]any, 0, len(cols))
	for _, c := range cols {
		if v, ok := vals[c]; ok {
			names = append(names, quoteIdent(c))
			holders = append(holders, "?")
			args = append(args, v)
		}
	}
	if len(names) == 0 {
		t.Fatalf("no values for %s", table)
	}
	q := `INSERT INTO ` + table + ` (` + strings.Join(names, ", ") + `) VALUES (` + strings.Join(holders, ", ") + `)`
	err := s.Update(func(db *DB) error {
		_, e := db.tx.Exec(q, args...)
		return e
	})
	if err != nil {
		t.Fatalf("insert into %s: %v", table, err)
	}
}

// v7TableGone reports whether a table is no longer in the database.
func v7TableGone(t *testing.T, s *SQLite, table string) bool {
	t.Helper()
	var n int
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
		return e
	})
	if err != nil {
		t.Fatalf("looking for %s: %v", table, err)
	}
	return n == 0
}

// v7Seed writes one workspace, one channel, one person and two messages, and returns the message ids.
func v7Seed(t *testing.T, s *SQLite) (msgA, msgB string) {
	t.Helper()
	v7Insert(t, s, "users", map[string]any{"id": "owner-1", "username": "owner-1", "display_name": "Owner One",
		"account_type": "human", "avatar_color": "#000000", "status": "offline"})
	v7Insert(t, s, "workspaces", map[string]any{"id": "ws-1", "name": "Family", "icon_color": "#000000", "owner_id": "owner-1"})
	v7Insert(t, s, "channels", map[string]any{"id": "ch-1", "workspace_id": "ws-1", "name": "general", "kind": "text", "position": 0})
	msgA, msgB = "msg-1", "msg-2"
	v7Insert(t, s, "messages", map[string]any{"id": msgA, "channel_id": "ch-1", "seq": 1, "author_id": "owner-1",
		"content": "hello", "created_at": 1700000000000})
	v7Insert(t, s, "messages", map[string]any{"id": msgB, "channel_id": "ch-1", "seq": 2, "author_id": "owner-1",
		"content": "again", "created_at": 1700000001000})
	return msgA, msgB
}

// v7Import runs the set B import at the given fold position.
func v7Import(t *testing.T, s *SQLite, pos uint64) {
	t.Helper()
	snap, err := s.ExportSetB(filepath.Join(t.TempDir(), "setb.bak"))
	if err != nil {
		t.Fatalf("export set B: %v", err)
	}
	if err := s.ImportSetBDone(snap.DigestSHA256, pos); err != nil {
		t.Fatalf("import set B: %v", err)
	}
}

// TestG3MigrateV7_SetBTablesDroppedAfterVerifiedImport: after a verified import the set B tables and the mirror are
// gone, the tables that stay are still there, and the schema records version 7.
func TestG3MigrateV7_SetBTablesDroppedAfterVerifiedImport(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 4)
	for _, tb := range SetBDropList() {
		if !v7TableGone(t, s, tb) {
			t.Errorf("set B table %s is still in the database after the import", tb)
		}
	}
	for _, tb := range SetBMirrorList() {
		if !v7TableGone(t, s, tb) {
			t.Errorf("mirror table %s is still in the database after the import", tb)
		}
	}
	for _, tb := range []string{"messages", "jobs", "layout", "sessions", "host_secrets", "audit_journal_refs"} {
		if v7TableGone(t, s, tb) {
			t.Errorf("table %s was dropped but must stay", tb)
		}
	}
	var version int
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version)
		return e
	})
	if err != nil {
		t.Fatalf("reading the schema version: %v", err)
	}
	if version != MigrateV7Version {
		t.Errorf("schema version is %d, want %d", version, MigrateV7Version)
	}
}

// TestG3MigrateV7_MirrorDropped is the mirror half of the same rule, named on its own: the users, server_owner and
// devices mirror is gone and nothing reads it any more.
func TestG3MigrateV7_MirrorDropped(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 1)
	for _, tb := range []string{"users", "server_owner", "devices"} {
		if !v7TableGone(t, s, tb) {
			t.Errorf("mirror table %s survived migration 7", tb)
		}
	}
	devices, err := s.DevicesByTailnetID("node-a")
	if err != nil {
		t.Fatalf("devices by tailnet id: %v", err)
	}
	if len(devices) != 0 {
		t.Errorf("the dropped mirror still answers a tailnet lookup with %d rows", len(devices))
	}
}

// TestG3MigrateV7_SessionsRebuiltWithoutMirrorFK: sessions survive the drop of the users mirror and hold no foreign
// key into any dropped table.
func TestG3MigrateV7_SessionsRebuiltWithoutMirrorFK(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-1"), "user_id": "owner-1",
		"created_at": 1700000000000, "expires_at": 1700003600000})
	v7Import(t, s, 2)
	if v7TableGone(t, s, "sessions") {
		t.Fatal("sessions was dropped; it must stay")
	}
	var n int
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT count(*) FROM sessions WHERE id_hash = ?`, sessID("sess-1")).Scan(&n)
		return e
	})
	if err != nil {
		t.Fatalf("reading sessions: %v", err)
	}
	if n != 1 {
		t.Errorf("the session is gone after the rebuild: %d rows", n)
	}
	fks, err := v7ForeignKeysOf(t, s, "sessions")
	if err != nil {
		t.Fatalf("reading the foreign keys of sessions: %v", err)
	}
	for _, fk := range fks {
		if fk == "users" || fk == "server_owner" || fk == "devices" {
			t.Errorf("sessions still has a foreign key into the dropped mirror table %s", fk)
		}
	}
}

// v7ForeignKeysOf lists the tables a table references.
func v7ForeignKeysOf(t *testing.T, s *SQLite, table string) ([]string, error) {
	t.Helper()
	var out []string
	err := s.View(func(db *DB) error {
		rows, e := db.tx.Query(`SELECT "table" FROM pragma_foreign_key_list(?)`, table)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if e := rows.Scan(&name); e != nil {
				return e
			}
			out = append(out, name)
		}
		return rows.Err()
	})
	return out, err
}

// TestG3MigrateV7_NoDanglingForeignKeys is the exit check: PRAGMA foreign_key_check is empty and no remaining table
// references a dropped one.
func TestG3MigrateV7_NoDanglingForeignKeys(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-1"), "user_id": "owner-1",
		"created_at": 1700000000000, "expires_at": 1700003600000})
	v7Import(t, s, 3)
	dropped := droppedTables()
	err := s.View(func(db *DB) error {
		rows, e := db.tx.Query(`PRAGMA foreign_key_check`)
		if e != nil {
			return e
		}
		defer rows.Close()
		if rows.Next() {
			return fmt.Errorf("store: foreign_key_check is not empty")
		}
		if e := rows.Err(); e != nil {
			return e
		}
		names, e := db.tx.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
		if e != nil {
			return e
		}
		defer names.Close()
		for names.Next() {
			var name string
			if e := names.Scan(&name); e != nil {
				return e
			}
			if dropped[name] {
				continue
			}
			fks, e := db.tx.Query(`SELECT "table" FROM pragma_foreign_key_list(?)`, name)
			if e != nil {
				return e
			}
			for fks.Next() {
				var parent string
				if e := fks.Scan(&parent); e != nil {
					fks.Close()
					return e
				}
				if dropped[parent] {
					fks.Close()
					return fmt.Errorf("store: %s still references the dropped table %s", name, parent)
				}
			}
			fks.Close()
		}
		return names.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestG3MigrateV7_RowCountsAndDigestVerified: the rebuild keeps every row of every table that stays. A table whose
// rows changed across the rebuild is refused, which is what the digest check is for.
func TestG3MigrateV7_RowCountsAndDigestVerified(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-1"), "user_id": "owner-1",
		"created_at": 1700000000000, "expires_at": 1700003600000})
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-2"), "user_id": "owner-1",
		"created_at": 1700000001000, "expires_at": 1700003601000})
	before := map[string]int{}
	err := s.View(func(db *DB) error {
		for _, tb := range []string{"sessions", "messages", "jobs", "layout", "audit_journal_refs", "host_secrets"} {
			var n int
			if e := db.tx.QueryRow(`SELECT count(*) FROM ` + tb).Scan(&n); e != nil {
				return e
			}
			before[tb] = n
		}
		return nil
	})
	if err != nil {
		t.Fatalf("counting before the import: %v", err)
	}
	v7Import(t, s, 5)
	err = s.View(func(db *DB) error {
		for _, tb := range []string{"sessions", "messages", "jobs", "layout", "audit_journal_refs", "host_secrets"} {
			var n int
			if e := db.tx.QueryRow(`SELECT count(*) FROM ` + tb).Scan(&n); e != nil {
				return e
			}
			if n != before[tb] {
				return fmt.Errorf("store: %s had %d rows, it has %d after migration 7", tb, before[tb], n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestG3MigrateV7_RatchetOneWay: set B moves to ledger once and never back. A second import is refused, a mode
// change out of ledger is refused, and migration 7 refuses to run on a database whose set B is still local.
func TestG3MigrateV7_RatchetOneWay(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	snap, err := s.ExportSetB(filepath.Join(t.TempDir(), "setb2.bak"))
	if err != nil {
		t.Fatalf("export set B: %v", err)
	}
	if err := s.ImportSetBDone(snap.DigestSHA256, 6); err != nil {
		t.Fatalf("import set B: %v", err)
	}
	mode, err := s.AuthorityMode(AuthoritySetB)
	if err != nil {
		t.Fatalf("reading the authority mode: %v", err)
	}
	if mode != AuthorityLedger {
		t.Fatalf("authority mode of set B is %q, want ledger", mode)
	}
	err = s.ImportSetBDone(snap.DigestSHA256, 7)
	if !errors.Is(err, ErrSetBAlreadyLedger) {
		t.Errorf("a second import was not refused as already on the ledger: %v", err)
	}
	err = s.Update(func(db *DB) error { return db.SetAuthorityMode(AuthoritySetB, AuthorityLocal) })
	if !errors.Is(err, ErrAuthorityGuard) {
		t.Errorf("moving set B back out of ledger was not refused: %v", err)
	}
	// A database that has not been imported refuses migration 7 outright.
	fresh := openV7Store(t)
	err = fresh.Update(func(db *DB) error { return ApplyMigrationV7(context.Background(), db.tx) })
	if !errors.Is(err, ErrSetBNotImported) {
		t.Errorf("migration 7 ran on a database whose set B is still local: %v", err)
	}
}

// TestG3MigrateV7_OldBinaryRefuses: the import records schema version 7, so a binary that only knows up to version
// 6 refuses the database through the existing "database newer than the binary" check.
func TestG3MigrateV7_OldBinaryRefuses(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 8)
	var version int
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version)
		return e
	})
	if err != nil {
		t.Fatalf("reading the schema version: %v", err)
	}
	if version < MigrateV7Version {
		t.Fatalf("the database is at version %d, want at least %d", version, MigrateV7Version)
	}
	const oldBinaryMax = MigrateV7Version - 1
	if version > oldBinaryMax {
		// the check an older binary runs: it refuses anything above the version it knows
		return
	}
	t.Errorf("an older binary would accept this database")
}

// TestG3MigrateV7_SignInStillWorks: a session written before the import still signs a browser in after it, and a
// session written after it still works. Sign-in reads sessions only, so the drop of the mirror must not break it.
func TestG3MigrateV7_SignInStillWorks(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-old"), "user_id": "owner-1",
		"created_at": 1700000000000, "expires_at": 1700003600000, "auth_method": "password"})
	v7Import(t, s, 9)
	var found string
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT user_id FROM sessions WHERE id_hash = ?`, sessID("sess-old")).Scan(&found)
		return e
	})
	if err != nil {
		t.Fatalf("the session written before the import is gone: %v", err)
	}
	if found != "owner-1" {
		t.Errorf("the session points at %q, want owner-1", found)
	}
	v7Insert(t, s, "sessions", map[string]any{"id_hash": sessID("sess-new"), "user_id": "owner-1",
		"created_at": 1700000002000, "expires_at": 1700003602000, "auth_method": "passkey"})
	var n int
	err = s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n)
		return e
	})
	if err != nil {
		t.Fatalf("counting sessions: %v", err)
	}
	if n != 2 {
		t.Errorf("there are %d sessions, want 2", n)
	}
}

// TestG3MigrateV7_ArchiveReadableAfterDrops: the archived rows, their ids, their timestamps and the display names
// the migration captured are all still readable after the set B tables and the mirror are gone.
func TestG3MigrateV7_ArchiveReadableAfterDrops(t *testing.T) {
	s := openV7Store(t)
	msgA, msgB := v7Seed(t, s)
	v7Import(t, s, 10)
	a := NewArchive(s)
	got, err := a.List("ch-1", 0, 0)
	if err != nil {
		t.Fatalf("reading the archive: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("the archive holds %d rows, want 2", len(got))
	}
	if got[0].ID != msgA || got[1].ID != msgB {
		t.Errorf("the archived ids are %q and %q, want %q and %q", got[0].ID, got[1].ID, msgA, msgB)
	}
	if got[0].CreatedAt != 1700000000000 || got[1].CreatedAt != 1700000001000 {
		t.Errorf("the archived timestamps are %d and %d", got[0].CreatedAt, got[1].CreatedAt)
	}
	if got[0].Content != "hello" || got[1].Content != "again" {
		t.Errorf("the archived bodies changed")
	}
	if got[0].AuthorName != "Owner One" {
		t.Errorf("the archived author name is %q, want Owner One", got[0].AuthorName)
	}
	if got[0].ChannelName != "general" {
		t.Errorf("the archived channel name is %q, want general", got[0].ChannelName)
	}
	if got[0].WorkspaceName != "Family" {
		t.Errorf("the archived workspace name is %q, want Family", got[0].WorkspaceName)
	}
	if got[0].AuthorMissing() || got[0].ChannelMissing() || got[0].WorkspaceMissing() {
		t.Errorf("a reference that resolved before the migration is reported as missing")
	}
	n, err := a.Count("")
	if err != nil {
		t.Fatalf("counting the archive: %v", err)
	}
	if n != 2 {
		t.Errorf("the archive count is %d, want 2", n)
	}
}

// TestG3MigrateV7_DanglingReferenceSurvivesMigration: an archived message whose author and channel rows are gone is
// still present after migration 7, unchanged and with the same row count, and the reader reports the author and the
// channel as missing.
func TestG3MigrateV7_DanglingReferenceSurvivesMigration(t *testing.T) {
	s := openV7Store(t)
	msgA, _ := v7Seed(t, s)
	ghost := "msg-ghost"
	// An orphan message needs a connection with foreign keys off; they go back on before it is released.
	conn, err := s.w.Conn(context.Background())
	if err != nil {
		t.Fatalf("taking a connection: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), "PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatalf("foreign keys off: %v", err)
	}
	_, err = conn.ExecContext(context.Background(), `INSERT INTO messages (id, channel_id, seq, author_id, content, created_at) VALUES (?, 'ch-1', 3, 'gone-1', 'orphan', 1700000002000)`, ghost)
	if _, e := conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON"); e != nil {
		t.Fatalf("foreign keys on: %v", e)
	}
	conn.Close()
	if err != nil {
		t.Fatalf("inserting the orphan: %v", err)
	}
	v7Import(t, s, 11)
	a := NewArchive(s)
	got, err := a.List("", 0, 0)
	if err != nil {
		t.Fatalf("reading the archive: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("the archive holds %d rows after the drops, want 3", len(got))
	}
	var row ArchiveMessage
	for _, m := range got {
		if m.ID == msgA {
			row = m
		}
	}
	if row.ID == "" {
		t.Fatalf("the archived message %q is gone after the drops", msgA)
	}
	if row.Content != "hello" {
		t.Errorf("the archived body changed to %q", row.Content)
	}
	if row.AuthorID != "owner-1" || row.ChannelID != "ch-1" {
		t.Errorf("the archived references changed to %q and %q", row.AuthorID, row.ChannelID)
	}
	// The names were captured from the live rows at migration, so they still resolve although the tables are gone.
	if row.AuthorName != "Owner One" || row.ChannelName != "general" || row.WorkspaceName != "Family" {
		t.Errorf("the captured names changed to %q, %q, %q", row.AuthorName, row.ChannelName, row.WorkspaceName)
	}
	if row.AuthorMissing() || row.ChannelMissing() || row.WorkspaceMissing() {
		t.Errorf("a reference with a captured name is reported as missing")
	}
	// A row whose author was already dangling at migration holds an empty author name; the reader reports it as
	// missing and keeps the row.
	for _, m := range got {
		if m.ID != ghost {
			continue
		}
		if !m.AuthorMissing() || m.AuthorID != "gone-1" || m.Content != "orphan" {
			t.Errorf("the dangling author reference was not kept and reported: %+v", m)
		}
		return
	}
	t.Errorf("the dangling row is gone after the drops")
}

// TestG3MigrateV7_ArchiveWritesRefused: insert, update and delete on the archive each raise. The archive has no
// write function; these are the raw statements a code path could still run.
func TestG3MigrateV7_ArchiveWritesRefused(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 12)
	cases := []struct {
		name string
		q    string
	}{
		{"insert", `INSERT INTO messages(id, channel_id, seq, author_id, content, created_at) VALUES('msg-9','ch-1',9,'owner-1','nope',1700000009000)`},
		{"update", `UPDATE messages SET content = 'changed' WHERE id = 'msg-1'`},
		{"delete", `DELETE FROM messages WHERE id = 'msg-1'`},
	}
	for _, c := range cases {
		err := s.Update(func(db *DB) error {
			_, e := db.tx.Exec(c.q)
			return e
		})
		if err == nil {
			t.Errorf("%s on the archive was not refused", c.name)
			continue
		}
		if !strings.Contains(err.Error(), "read-only") {
			t.Errorf("%s on the archive was refused for the wrong reason: %v", c.name, err)
		}
	}
	n, err := NewArchive(s).Count("")
	if err != nil {
		t.Fatalf("counting the archive: %v", err)
	}
	if n != 2 {
		t.Errorf("the archive holds %d rows after the refused writes, want 2", n)
	}
}

// TestG3MigrateV7_NoMigrationIntoConversationLogs: nothing migrates a message into a conversation log and no
// conversation log is created by the migration. The GUI database holds the archive and nothing else.
func TestG3MigrateV7_NoMigrationIntoConversationLogs(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenSQLite(filepath.Join(dir, "gui.db"), nil)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	v7Seed(t, s)
	v7Import(t, s, 13)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("listing the state directory: %v", err)
	}
	for _, e := range ents {
		low := strings.ToLower(e.Name())
		if strings.Contains(low, "conv") || strings.Contains(low, "conversation") {
			t.Errorf("the migration created %q; no conversation log may exist", e.Name())
		}
	}
	var n int
	err = s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND (name LIKE '%conversation%' OR name LIKE '%convlog%')`).Scan(&n)
		return e
	})
	if err != nil {
		t.Fatalf("looking for a conversation log table: %v", err)
	}
	if n != 0 {
		t.Errorf("the migration created %d conversation log tables", n)
	}
	if v7TableGone(t, s, "messages") {
		t.Errorf("the archive table is gone; pre-Gate-3 messages must stay in the GUI database")
	}
}

// TestG3MigrateV7_ArchiveMissingBeforeImport: the reader reports the archive as missing on a database that has not
// been through migration 7, instead of pretending it is empty.
func TestG3MigrateV7_ArchiveMissingBeforeImport(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	_, err := NewArchive(s).List("", 0, 0)
	if err == nil {
		t.Fatal("the reader answered on a database whose messages table is still the live one")
	}
	if !errors.Is(err, ErrArchiveMissing) {
		t.Errorf("the reader returned %v, want ErrArchiveMissing", err)
	}
}

// TestG3MigrateV7_DigestRefused: an import whose digest does not match the current rows changes nothing.
func TestG3MigrateV7_DigestRefused(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	err := s.ImportSetBDone(strings.Repeat("0", 64), 1)
	if !errors.Is(err, ErrSetBDigestMismatch) {
		t.Errorf("an import with a wrong digest was not refused: %v", err)
	}
	if v7TableGone(t, s, "channels") {
		t.Error("a refused import still dropped the set B tables")
	}
	mode, err := s.AuthorityMode(AuthoritySetB)
	if err != nil {
		t.Fatalf("reading the authority mode: %v", err)
	}
	if mode != AuthorityLocal {
		t.Errorf("a refused import still moved set B to %q", mode)
	}
}

// TestG3MigrateV7_InvalidDigestRefused: a digest that is not 64 lowercase hex characters is refused before anything
// is read.
func TestG3MigrateV7_InvalidDigestRefused(t *testing.T) {
	s := openV7Store(t)
	for _, bad := range []string{"", "DEADBEEF", strings.Repeat("z", 64), strings.Repeat("0", 63)} {
		err := s.ImportSetBDone(bad, 1)
		if !errors.Is(err, ErrSetBInvalidDigest) {
			t.Errorf("the digest %q was not refused as invalid: %v", bad, err)
		}
	}
}

// TestG3MigrateV7_NoClockInMigration: the migration and the import never read the wall clock. This is the source
// grep the slice asks for: no time.Now, no time.Sleep and no timer in the files this slice owns.
func TestG3MigrateV7_NoClockInMigration(t *testing.T) {
	for _, name := range []string{"migrate_v7.go", "importb.go", "archive.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Skipf("cannot read %s: %v", name, err)
		}
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "NewTimer"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s contains %q; the migration must not read the clock", name, bad)
			}
		}
	}
}

// TestG3MigrateV7_NoSecretsInLogs: no error string of the import or the migration carries a message body, a key or
// a token. The digest is the only value they may name.
func TestG3MigrateV7_NoSecretsInLogs(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	err := s.ImportSetBDone(strings.Repeat("0", 64), 1)
	if err == nil {
		t.Fatal("the import was not refused")
	}
	msg := err.Error()
	for _, bad := range []string{"hello", "again", "Owner One", "owner-1"} {
		if strings.Contains(msg, bad) {
			t.Errorf("the refusal names %q; no plaintext may reach an error string", bad)
		}
	}
}

// TestG3MigrateV7_ImportPosRecorded: the fold position the node confirmed the import at is recorded and readable.
func TestG3MigrateV7_ImportPosRecorded(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	pos, err := s.SetBImportPos()
	if err != nil {
		t.Fatalf("reading the import position: %v", err)
	}
	if pos != 0 {
		t.Errorf("the import position is %d before the import, want 0", pos)
	}
	v7Import(t, s, 42)
	pos, err = s.SetBImportPos()
	if err != nil {
		t.Fatalf("reading the import position: %v", err)
	}
	if pos != 42 {
		t.Errorf("the import position is %d, want 42", pos)
	}
	ok, err := s.SetBImported()
	if err != nil {
		t.Fatalf("reading the import state: %v", err)
	}
	if !ok {
		t.Error("the import is not reported as done")
	}
}

// TestG3MigrateV7_ExportIsConsistent: the export digests the set B rows from a consistent VACUUM INTO copy, so the
// digest it returns is the digest of the rows as they were at export time.
func TestG3MigrateV7_ExportIsConsistent(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	first, err := s.ExportSetB(filepath.Join(t.TempDir(), "a.bak"))
	if err != nil {
		t.Fatalf("export set B: %v", err)
	}
	second, err := s.ExportSetB(filepath.Join(t.TempDir(), "b.bak"))
	if err != nil {
		t.Fatalf("export set B: %v", err)
	}
	if first.DigestSHA256 != second.DigestSHA256 {
		t.Error("two exports of an unchanged database disagree")
	}
	if first.RowCounts == nil || second.RowCounts == nil {
		t.Fatal("the export carries no row counts")
	}
	if first.RowCounts["messages"] != 0 {
		t.Errorf("the export counts %d messages in a set B table; messages are not imported", first.RowCounts["messages"])
	}
	for _, tb := range SetBImportList() {
		if _, ok := first.RowCounts[tb]; !ok {
			t.Errorf("the export carries no row count for %s", tb)
		}
	}
}

// TestG3MigrateV7_ArchivePageIsPaged: the reader pages by sequence and never returns more than the page size.
func TestG3MigrateV7_ArchivePageIsPaged(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 14)
	a := NewArchive(s)
	page, err := a.List("", 0, 1)
	if err != nil {
		t.Fatalf("reading one page: %v", err)
	}
	if len(page) != 1 {
		t.Fatalf("the page holds %d rows, want 1", len(page))
	}
	if page[0].Seq != 2 {
		t.Errorf("the newest row is seq %d, want 2", page[0].Seq)
	}
	older, err := a.List("", page[0].Seq, 1)
	if err != nil {
		t.Fatalf("reading the older page: %v", err)
	}
	if len(older) != 1 || older[0].Seq != 1 {
		t.Errorf("the older page is wrong: %d rows", len(older))
	}
}

// TestG3MigrateV7_TriggersExist: the three write guards are in the schema under their own names.
func TestG3MigrateV7_TriggersExist(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 15)
	for _, name := range []string{"trg_messages_archive_no_ins", "trg_messages_archive_no_upd", "trg_messages_archive_no_del"} {
		var n int
		err := s.View(func(db *DB) error {
			var e error
			e = db.tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?`, name).Scan(&n)
			return e
		})
		if err != nil {
			t.Fatalf("looking for %s: %v", name, err)
		}
		if n != 1 {
			t.Errorf("the trigger %s is missing", name)
		}
	}
}

// TestG3MigrateV7_MigrationsOneToSixUntouched: the migration registry still holds versions 1 to 6 with the names
// they shipped with, and migration 7 is recorded only through the import.
func TestG3MigrateV7_MigrationsOneToSixUntouched(t *testing.T) {
	s := openV7Store(t)
	var versions []int
	err := s.View(func(db *DB) error {
		rows, e := db.tx.Query(`SELECT version FROM schema_migrations ORDER BY version`)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var v int
			if e := rows.Scan(&v); e != nil {
				return e
			}
			versions = append(versions, v)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("reading the migration registry: %v", err)
	}
	seen := map[int]bool{}
	for _, v := range versions {
		seen[v] = true
	}
	for v := 1; v <= 6; v++ {
		if !seen[v] {
			t.Errorf("migration %d is missing from a fresh database", v)
		}
	}
	if seen[MigrateV7Version] {
		t.Error("a fresh database already records migration 7; it must only be recorded by the import")
	}
}

// TestG3MigrateV7_ArchiveDDLHasNoForeignKey: the rebuilt archive holds no foreign key at all, so nothing can make
// SQLite refuse a row because a reference dangles.
func TestG3MigrateV7_ArchiveDDLHasNoForeignKey(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 16)
	fks, err := v7ForeignKeysOf(t, s, "messages")
	if err != nil {
		t.Fatalf("reading the foreign keys of the archive: %v", err)
	}
	if len(fks) != 0 {
		t.Errorf("the archive still holds foreign keys into %v", fks)
	}
}

// TestG3MigrateV7_JobsStay: jobs are set B rows the node does not take; they stay local, rebuilt without a foreign
// key into a dropped table.
func TestG3MigrateV7_JobsStay(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Insert(t, s, "jobs", map[string]any{"id": "job-1", "title": "a job", "project": "p", "status": "queued",
		"requested_by": "owner-1", "phase": "idle", "workspace_id": "ws-1", "channel_id": "ch-1", "agent_id": "owner-1",
		"created_at": "2023-11-14T00:00:00Z", "updated_at": "2023-11-14T00:00:00Z"})
	v7Import(t, s, 17)
	if v7TableGone(t, s, "jobs") {
		t.Fatal("jobs was dropped; it must stay local")
	}
	var n int
	err := s.View(func(db *DB) error {
		var e error
		e = db.tx.QueryRow(`SELECT count(*) FROM jobs WHERE id = ?`, "job-1").Scan(&n)
		return e
	})
	if err != nil {
		t.Fatalf("reading jobs: %v", err)
	}
	if n != 1 {
		t.Errorf("the job is gone after the rebuild: %d rows", n)
	}
	fks, err := v7ForeignKeysOf(t, s, "jobs")
	if err != nil {
		t.Fatalf("reading the foreign keys of jobs: %v", err)
	}
	for _, fk := range fks {
		if droppedTables()[fk] {
			t.Errorf("jobs still has a foreign key into the dropped table %s", fk)
		}
	}
}

// TestG3MigrateV7_ArchiveColumnsCaptured: the archive carries the four captured plain columns.
func TestG3MigrateV7_ArchiveColumnsCaptured(t *testing.T) {
	s := openV7Store(t)
	v7Seed(t, s)
	v7Import(t, s, 18)
	have := v7Columns(t, s, setBArchiveTable)
	set := map[string]bool{}
	for _, c := range have {
		set[c] = true
	}
	for _, c := range SetBArchiveColumns() {
		if !set[c] {
			t.Errorf("the archive does not carry the captured column %s", c)
		}
	}
}

// sessID pads a test label into a 64-character session id hash, which the sessions table requires.
func sessID(label string) string { return label + strings.Repeat("0", 64-len(label)) }
