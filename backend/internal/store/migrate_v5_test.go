package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
)

// buildV4 creates a version-4 database file with the sample rows: the version-3 database of buildV3 with
// migration 4 applied the way the previous binary applied it.
func buildV4(t *testing.T, path string) *sql.DB {
	t.Helper()
	db := buildV3(t, path)
	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatal(err)
	}
	for _, q := range migrateV4 {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("applying migration 4: %v (%s)", err, firstLine(q))
		}
	}
	m := migrations[3]
	if _, err := db.Exec("INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(?,?,?,?,0)", m.version, m.name, m.sha(), AppVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		t.Fatal(err)
	}
	return db
}

// sampleStore is an in-memory store holding the sample rows with both authority sets still local.
func sampleStore(t *testing.T) *SQLite {
	t.Helper()
	s := NewMemory(nil)
	t.Cleanup(func() { s.Close() })
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatalf("%v (%s)", err, firstLine(q))
		}
	}
	return s
}

// inLock runs one raw statement inside the apply lock.
func inLock(s *SQLite, q string, args ...any) error {
	return s.WithApplyLock(func(db *DB) error { _, err := db.tx.Exec(q, args...); return err })
}

// ledgerStore is sampleStore with set A moved to ledger through the lock, as the cutover will do.
func ledgerStore(t *testing.T) *SQLite {
	t.Helper()
	s := sampleStore(t)
	if err := s.WithApplyLock(func(db *DB) error { return db.SetAuthorityMode("A", "ledger") }); err != nil {
		t.Fatalf("moving set A to ledger: %v", err)
	}
	if m, err := s.AuthorityMode("A"); err != nil || m != "ledger" {
		t.Fatalf("set A mode = %q (%v), want ledger", m, err)
	}
	return s
}

func isGuard(err error) bool {
	return err != nil && strings.Contains(err.Error(), "authority set A is ledger-owned")
}

// A fresh database lands on version 5 with both sets local, an empty apply_lock and the devices mirror.
func TestMigrateV5_FreshDatabaseIsAtV5(t *testing.T) {
	for name, s := range map[string]*SQLite{"file": open(t, filepath.Join(t.TempDir(), "fresh.db")), "memory": NewMemory(nil)} {
		if SchemaVersion != 7 {
			t.Errorf("SchemaVersion = %d, want 7", SchemaVersion)
		}
		if got := ledger(t, s); got != "[1 2 3 4 5 6 7]" {
			t.Fatalf("%s: schema_migrations = %s, want [1 2 3 4 5 6 7]", name, got)
		}
		for _, set := range []string{"A", "B"} {
			if m, err := s.AuthorityMode(set); err != nil || m != "local" {
				t.Errorf("%s: set %s mode = %q (%v), want local", name, set, m, err)
			}
		}
		var n int
		_ = s.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
		if n != 0 {
			t.Errorf("%s: apply_lock has %d rows", name, n)
		}
		cols := columnNames(t, s.w, "devices")
		if len(cols) != 4 || cols["node_id"] != "TEXT" || cols["tier"] != "TEXT" || cols["status"] != "TEXT" || cols["tailnet_id"] != "TEXT" {
			t.Errorf("%s: devices columns = %v, want node_id, tier, status (TEXT) and tailnet_id from migration 7", name, cols)
		}
		if err := s.IntegrityCheck(); err != nil {
			t.Fatal(err)
		}
		// the table shapes refuse values outside the contract
		for _, q := range []string{
			"INSERT INTO authority_mode(set_name, mode) VALUES ('C','local')",
			"UPDATE authority_mode SET mode = 'sideways' WHERE set_name = 'B'",
			"INSERT INTO apply_lock(id) VALUES (2)",
		} {
			if err := s.Exec(q); err == nil {
				t.Errorf("%s: %s was accepted", name, q)
			}
		}
		s.Close()
	}
}

// A version-4 database upgrades to 5 inside one transaction after a backup: every existing row is identical, set A
// and set B start local, so nothing the GUI did before changes.
func TestMigrateV5_V4DatabaseUpgradesPreservingDigests(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v4.db")
	raw := buildV4(t, p)
	before := rawDigests(t, raw, dataTables())
	raw.Close()
	s := open(t, p)
	if got := ledger(t, s); got != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations = %s, want [1 2 3 4 5]", got)
	}
	if b, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-v5-*.db")); len(b) != 1 {
		t.Fatalf("pre-migration backups: %v", b)
	}
	after := rawDigests(t, s.w, dataTables())
	for _, tb := range dataTables() {
		if before[tb] != after[tb] {
			t.Errorf("table %s changed by migration 5: %s -> %s", tb, before[tb], after[tb])
		}
	}
	var devices int
	_ = s.w.QueryRow("SELECT count(*) FROM devices").Scan(&devices)
	if devices != 0 {
		t.Errorf("devices has %d rows after the upgrade, want 0", devices)
	}
	for _, set := range []string{"A", "B"} {
		if m, _ := s.AuthorityMode(set); m != "local" {
			t.Errorf("set %s = %q after the upgrade, want local", set, m)
		}
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	// local mode changes nothing about how the GUI writes
	if err := s.Exec("INSERT INTO users(id, username, display_name, account_type, avatar_color, status) VALUES ('later-1','later1','Later','human','#000000','offline')"); err != nil {
		t.Errorf("a user insert outside the lock with set A local: %v", err)
	}
	if v, _ := s.Pragma("foreign_keys"); v != "1" {
		t.Errorf("foreign_keys = %q after the upgrade, want 1", v)
	}
}

// The migration text is pinned like migration 4's, and an edited recorded hash refuses to start.
func TestMigrateV5_TextPinnedAndEditedHashRefused(t *testing.T) {
	if len(migrations) != 7 || migrations[4].version != 5 || migrations[4].name != "gate 2 prep: authority mode" {
		t.Fatalf("migration 5 is not registered: %d migrations", len(migrations))
	}
	const pinned = "873b7c8f133f37097dc886c6de9e2a928ac5cfe8a8545964fd09f5b213d9a991"
	if got := migrations[4].sha(); got != pinned {
		t.Errorf("migration 5 text changed: sha256 %s, pinned %s (never edit a shipped migration)", got, pinned)
	}
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Exec("DROP TRIGGER trg_schema_migrations_no_update"); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec("UPDATE schema_migrations SET sql_sha256 = ? WHERE version = 5", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, nil); !errors.Is(err, ErrMigrationTampered) || !strings.Contains(err.Error(), "version 5") {
		t.Fatalf("opened a database whose migration 5 hash was edited: %v", err)
	}
}

type setATable struct {
	name       string
	insert     string // a row that is valid on its own
	update     string // changes an existing row
	deleteOut  string // deletes an existing row (outside the lock the guard must stop it first)
	deleteIn   string // deletes a row inside the lock; "" when another rule forbids it
	insertInOK bool
}

func setACases() []setATable {
	return []setATable{
		{"users", "INSERT INTO users(id, username, display_name, account_type, avatar_color, status) VALUES ('new-1','new1','New','human','#000000','offline')",
			"UPDATE users SET display_name = 'Renamed' WHERE id = 'minor-1'", "DELETE FROM users WHERE id = 'minor-1'", "DELETE FROM users WHERE id = 'new-1'", true},
		{"server_owner", "INSERT INTO server_owner(singleton, user_id) VALUES (1,'owner-1')",
			"UPDATE server_owner SET user_id = 'owner-1'", "DELETE FROM server_owner", "", false},
		{"webauthn_credentials", "INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, created_at) VALUES ('cred-fedcba9876543210','owner-1','node-a.example',x'01',1800000000000)",
			"UPDATE webauthn_credentials SET label = 'laptop' WHERE credential_id = 'cred-0123456789abcdef'", "DELETE FROM webauthn_credentials WHERE credential_id = 'cred-0123456789abcdef'",
			"DELETE FROM webauthn_credentials WHERE credential_id = 'cred-fedcba9876543210'", true},
		{"devices", "INSERT INTO devices(node_id, tier, status) VALUES ('node-b.example','admin','active')",
			"UPDATE devices SET status = 'revoked' WHERE node_id = 'node-a.example'", "DELETE FROM devices WHERE node_id = 'node-a.example'",
			"DELETE FROM devices WHERE node_id = 'node-b.example'", true},
		{"invites", "INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, created_at, expires_at) VALUES ('inv-2','" + strings.Repeat("9", 64) + "','ws-1','owner-1',0,1800000000000,1800086400000)",
			"UPDATE invites SET expires_at = 1800090000000 WHERE id = 'inv-1'", "DELETE FROM invites WHERE id = 'inv-1'", "DELETE FROM invites WHERE id = 'inv-2'", true},
	}
}

// With set A at ledger, every INSERT, UPDATE and DELETE on every set A table is refused outside the apply lock, and
// the rows are untouched; inside WithApplyLock the guard lets the statement through (the table's own rules still apply).
func TestMigrateV5_SetATablesAreGuardedAtLedger(t *testing.T) {
	for _, tb := range setACases() {
		t.Run(tb.name, func(t *testing.T) {
			s := ledgerStore(t)
			// a device row to update and delete (the table starts empty)
			if err := inLock(s, "INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','active')"); err != nil {
				t.Fatal(err)
			}
			digest := func() string { return rawDigests(t, s.w, []string{tb.name})[tb.name] }
			base := digest()
			for kind, q := range map[string]string{"insert": tb.insert, "update": tb.update, "delete": tb.deleteOut} {
				if err := s.Exec(q); !isGuard(err) {
					t.Errorf("%s outside the lock: %v, want the set A guard", kind, err)
				}
			}
			if digest() != base {
				t.Errorf("table %s changed although every write was refused", tb.name)
			}
			// a failed write inside the lock's own transaction also leaves the lock row out of the table
			if err := inLock(s, tb.update); err != nil {
				t.Errorf("update inside the lock: %v", err)
			}
			if tb.insertInOK {
				if err := inLock(s, tb.insert); err != nil {
					t.Errorf("insert inside the lock: %v", err)
				}
			} else if err := inLock(s, tb.insert); err == nil || isGuard(err) {
				t.Errorf("insert inside the lock: %v, want the table's own refusal (not the guard)", err)
			}
			if tb.deleteIn != "" {
				if err := inLock(s, tb.deleteIn); err != nil {
					t.Errorf("delete inside the lock: %v", err)
				}
			} else if err := inLock(s, tb.deleteOut); err == nil || isGuard(err) {
				t.Errorf("delete inside the lock: %v, want the table's own refusal (not the guard)", err)
			}
			var n int
			_ = s.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
			if n != 0 {
				t.Errorf("apply_lock has %d rows after the calls", n)
			}
		})
	}
}

// With set A local nothing is guarded: the GUI writes users, owners, passkeys, devices and invites as before.
func TestMigrateV5_SetATablesAreOpenWhileLocal(t *testing.T) {
	for _, tb := range setACases() {
		t.Run(tb.name, func(t *testing.T) {
			s := sampleStore(t)
			if err := s.Exec("INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','active')"); err != nil {
				t.Fatal(err)
			}
			if err := s.Exec(tb.update); err != nil {
				t.Errorf("update with set A local: %v", err)
			}
			if tb.insertInOK {
				if err := s.Exec(tb.insert); err != nil {
					t.Errorf("insert with set A local: %v", err)
				}
			}
			if tb.deleteIn != "" {
				if err := s.Exec(tb.deleteIn); err != nil {
					t.Errorf("delete with set A local: %v", err)
				}
			}
		})
	}
}

// The recursive-trigger setting makes the guard hold one level down: a REPLACE that deletes a guarded row and an
// upsert that updates one are refused outside the lock too.
func TestMigrateV5_ReplaceAndUpsertAreGuarded(t *testing.T) {
	s := ledgerStore(t)
	if err := inLock(s, "INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','active')"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT OR REPLACE INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','revoked')",
		"INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','revoked') ON CONFLICT(node_id) DO UPDATE SET status = excluded.status",
	} {
		if err := s.Exec(q); !isGuard(err) {
			t.Errorf("%s: %v, want the set A guard", q, err)
		}
	}
	var st string
	_ = s.w.QueryRow("SELECT status FROM devices WHERE node_id = 'node-a.example'").Scan(&st)
	if st != "active" {
		t.Errorf("device status = %q, want active", st)
	}
}

// Set B (chat and workspace data) and sessions keep working with set A at ledger, including rows that reference a
// set A user.
func TestMigrateV5_SetBAndSessionsStayWritable(t *testing.T) {
	s := ledgerStore(t)
	for _, q := range []string{
		"INSERT INTO workspaces(id, name, icon_color, owner_id) VALUES ('ws-2','Second','#445566','owner-1')",
		"INSERT INTO roles(id, workspace_id, name, position, scope) VALUES ('role-9','ws-2','Role',0,'any')",
		"INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('ws-2','owner-1',1800000000000)",
		"INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('chan-2','ws-2','room','text',0)",
		"INSERT INTO messages(id, channel_id, seq, author_id, content, created_at) VALUES ('msg-9','chan-2',1,'owner-1','hello',1800000009000)",
		"UPDATE messages SET content = 'edited' WHERE id = 'msg-9'",
		"INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES ('" + strings.Repeat("7", 64) + "','owner-1',1800000000000,1800003000000)",
		"UPDATE sessions SET expires_at = 1800009000000 WHERE id_hash = '" + strings.Repeat("7", 64) + "'",
		"DELETE FROM sessions WHERE id_hash = '" + strings.Repeat("7", 64) + "'",
		"DELETE FROM messages WHERE id = 'msg-9'",
	} {
		if err := s.Exec(q); err != nil {
			t.Errorf("%s: %v (set B and sessions are not guarded)", firstLine(q), err)
		}
	}
	// and through the store API: a sign-in session and a chat message
	err := s.Update(func(db *DB) error {
		db.PutSession(&Session{IDHash: strings.Repeat("8", 64), UserID: "owner-1", CreatedAt: db.Now(), ExpiresAt: db.Now().Add(time.Hour)})
		db.AddMessage(&model.Message{ID: "msg-api", ChannelID: "chan-1", AuthorID: "owner-1", Content: "api write", CreatedAt: db.NowISO()})
		return nil
	})
	if err != nil {
		t.Errorf("store API writes to sessions and messages at ledger: %v", err)
	}
}

// The store API's own user write is a set A write: outside the lock it aborts the whole transaction at ledger, and
// inside the lock it lands (the lock row is deleted only after the pending rows are flushed).
func TestMigrateV5_StoreAPIUserWriteNeedsTheLock(t *testing.T) {
	s := ledgerStore(t)
	u := &model.User{ID: "api-1", Username: "api1", DisplayName: "Api One", AccountType: model.Human, AvatarColor: "#000000", Status: "offline"}
	err := s.Update(func(db *DB) error { db.AddUser(u); return nil })
	if err == nil || !IsTxError(err) || !isGuard(err) {
		t.Fatalf("AddUser outside the lock at ledger: %v, want a transaction error from the guard", err)
	}
	if err := s.WithApplyLock(func(db *DB) error { db.AddUser(u); return nil }); err != nil {
		t.Fatalf("AddUser inside the lock: %v", err)
	}
	var n int
	_ = s.w.QueryRow("SELECT count(*) FROM users WHERE id = 'api-1'").Scan(&n)
	if n != 1 {
		t.Errorf("api-1 rows = %d, want 1", n)
	}
	_ = s.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
	if n != 0 {
		t.Errorf("apply_lock rows = %d after WithApplyLock, want 0", n)
	}
}

// The mode row is a one-way ratchet and never leaves ledger, inside the lock or out; its rows cannot be deleted or
// re-inserted around the ratchet; moving A to ledger needs the lock.
func TestMigrateV5_AuthorityModeIsAOneWayRatchet(t *testing.T) {
	s := sampleStore(t)
	// local -> ledger for A is refused outside the lock, and nothing moves
	if err := s.SetAuthorityMode("A", "ledger"); !errors.Is(err, ErrAuthorityGuard) {
		t.Fatalf("SetAuthorityMode(A, ledger) outside the lock: %v, want ErrAuthorityGuard", err)
	}
	if err := s.Exec("UPDATE authority_mode SET mode = 'ledger' WHERE set_name = 'A'"); err == nil {
		t.Error("raw UPDATE of the A row outside the lock was accepted")
	}
	if m, _ := s.AuthorityMode("A"); m != "local" {
		t.Fatalf("set A = %q after refused changes, want local", m)
	}
	// inside the lock it moves
	if err := s.WithApplyLock(func(db *DB) error { return db.SetAuthorityMode("A", "ledger") }); err != nil {
		t.Fatal(err)
	}
	// ledger -> local is refused everywhere
	for name, run := range map[string]func() error{
		"outside the lock":     func() error { return s.SetAuthorityMode("A", "local") },
		"inside the lock":      func() error { return s.WithApplyLock(func(db *DB) error { return db.SetAuthorityMode("A", "local") }) },
		"raw outside the lock": func() error { return s.Exec("UPDATE authority_mode SET mode = 'local' WHERE set_name = 'A'") },
		"raw inside the lock":  func() error { return inLock(s, "UPDATE authority_mode SET mode = 'local' WHERE set_name = 'A'") },
		"raw, every row":       func() error { return inLock(s, "UPDATE authority_mode SET mode = 'local'") },
	} {
		if err := run(); err == nil {
			t.Errorf("ledger -> local %s was accepted", name)
		}
		if m, _ := s.AuthorityMode("A"); m != "ledger" {
			t.Fatalf("set A = %q after ledger -> local %s, want ledger", m, name)
		}
	}
	if err := s.WithApplyLock(func(db *DB) error { return db.SetAuthorityMode("A", "local") }); err == nil || !strings.Contains(err.Error(), "never leaves ledger") {
		t.Errorf("ledger -> local inside the lock: %v, want the ratchet's refusal", err)
	}
	// the ratchet also holds for set B, which can move to ledger on its own (it has no write guard)
	if err := s.SetAuthorityMode("B", "ledger"); err != nil {
		t.Fatalf("SetAuthorityMode(B, ledger): %v", err)
	}
	if err := s.SetAuthorityMode("B", "local"); err == nil {
		t.Error("ledger -> local for set B was accepted")
	}
	// the rows cannot be deleted and put back, nor renamed
	for _, q := range []string{
		"DELETE FROM authority_mode WHERE set_name = 'A'",
		"INSERT INTO authority_mode(set_name, mode) VALUES ('A','local')",
		"UPDATE authority_mode SET set_name = 'B' WHERE set_name = 'A'",
	} {
		if err := s.Exec(q); err == nil {
			t.Errorf("%s was accepted outside the lock", q)
		}
		if err := inLock(s, q); err == nil {
			t.Errorf("%s was accepted inside the lock", q)
		}
	}
	// bad arguments never reach SQL
	for _, c := range [][2]string{{"C", "ledger"}, {"A", "sideways"}, {"", ""}} {
		if err := s.SetAuthorityMode(c[0], c[1]); err == nil {
			t.Errorf("SetAuthorityMode(%q, %q) was accepted", c[0], c[1])
		}
	}
	if _, err := s.AuthorityMode("C"); err == nil {
		t.Error("AuthorityMode(C) did not fail")
	}
}

// WithApplyLock: the lock row exists exactly while the function runs; an error rolls everything back and returns the
// function's own error; a panic rolls back and propagates; a transaction that dies before COMMIT leaves nothing.
func TestMigrateV5_ApplyLockLifecycleAndCrash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	var during int
	if err := s.WithApplyLock(func(db *DB) error {
		return db.tx.QueryRow("SELECT count(*) FROM apply_lock").Scan(&during)
	}); err != nil || during != 1 {
		t.Fatalf("lock rows inside the function = %d (%v), want 1", during, err)
	}
	count := func(q string) int {
		var n int
		if err := s.w.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT count(*) FROM apply_lock"); n != 0 {
		t.Fatalf("lock rows after the function = %d, want 0", n)
	}

	// the function's error: rolled back, returned as is
	boom := errors.New("boom")
	err := s.WithApplyLock(func(db *DB) error {
		if _, e := db.tx.Exec("INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','active')"); e != nil {
			return e
		}
		return boom
	})
	if err != boom {
		t.Errorf("WithApplyLock returned %v, want the function's own error", err)
	}
	if n := count("SELECT count(*) FROM devices") + count("SELECT count(*) FROM apply_lock"); n != 0 {
		t.Errorf("%d rows survived the error (devices + lock)", n)
	}

	// a panic between inserting the lock row and COMMIT: the transaction rolls back and the panic goes on
	func() {
		defer func() {
			if r := recover(); r != "crash" {
				t.Errorf("recovered %v, want the panic to propagate", r)
			}
		}()
		_ = s.WithApplyLock(func(db *DB) error {
			if _, e := db.tx.Exec("INSERT INTO devices(node_id, tier, status) VALUES ('node-a.example','admin','active')"); e != nil {
				return e
			}
			panic("crash")
		})
	}()
	s.Close()
	s2 := open(t, p)
	var n int
	_ = s2.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
	var d int
	_ = s2.w.QueryRow("SELECT count(*) FROM devices").Scan(&d)
	if n != 0 || d != 0 {
		t.Errorf("after a panic and reopen: %d lock rows, %d devices, want 0 and 0", n, d)
	}
	// and the store still works afterwards (the writer was released)
	if err := s2.WithApplyLock(func(db *DB) error { return nil }); err != nil {
		t.Errorf("WithApplyLock after a panic: %v", err)
	}

	// a transaction that inserts the lock row and never reaches COMMIT (the process dies) leaves nothing behind
	s2.Close()
	raw, err := sql.Open("sqlite3", "file:"+p+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := raw.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO apply_lock(id) VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	raw.Close()
	s3 := open(t, p)
	_ = s3.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
	if n != 0 {
		t.Errorf("apply_lock has %d rows after an uncommitted insert and reopen", n)
	}
}

// A non-empty apply_lock at open is refused and never cleared: it cannot exist after a crash, so it means the file
// was edited.
func TestMigrateV5_OpenRefusesAStaleLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Exec("INSERT INTO apply_lock(id) VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s2, err := OpenSQLite(p, nil); !errors.Is(err, ErrApplyLockStale) {
		if err == nil {
			s2.Close()
		}
		t.Fatalf("opened a database with a stale apply lock: %v", err)
	}
	raw, err := sql.Open("sqlite3", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	_ = raw.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n)
	if n != 1 {
		t.Errorf("the stale lock row was cleared (%d rows left), it must stay for the owner to see", n)
	}
}

// v1 -> v5 and v3 -> v5 chains end at version 5 with the guard objects in place and the foreign keys clean.
func TestMigrateV5_ChainsReachV5(t *testing.T) {
	p := filepath.Join(t.TempDir(), "household.db")
	copyFile(t, "testdata/v1-household.db", p)
	s, err := OpenSQLite(p, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := ledger(t, s); got != "[1 2 3 4 5 6 7]" {
		t.Fatalf("v1 chain: schema_migrations = %s, want [1 2 3 4 5 6 7]", got)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	var triggers int
	_ = s.w.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'trg_authA_%'").Scan(&triggers)
	if triggers != 15 {
		t.Errorf("%d set A guard triggers, want 15 (insert, update, delete on each of five tables)", triggers)
	}
	if m, _ := s.AuthorityMode("A"); m != "local" {
		t.Errorf("set A = %q after the chain, want local", m)
	}
	// the v3 fixture goes the whole way too
	p3 := filepath.Join(t.TempDir(), "v3.db")
	raw := buildV3(t, p3)
	raw.Close()
	s3 := open(t, p3)
	if got := ledger(t, s3); got != "[1 2 3 4 5]" {
		t.Fatalf("v3 chain: schema_migrations = %s, want [1 2 3 4 5]", got)
	}
}
