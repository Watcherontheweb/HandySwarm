package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "skeinworks/shim/internal/sqlitedrv" // pure-Go SQLite: CGO_ENABLED=0 builds work

	"skeinworks/shim/internal/seed"
)

// SQLite is the persistent Store: typed relational tables in one WAL-mode database file, and nothing else.
//
//   - Writes go through a dedicated handle limited to one connection (SetMaxOpenConns(1)) whose transactions begin
//     IMMEDIATE, so writers queue in Go instead of failing with SQLITE_BUSY, and every Update is exactly one
//     transaction: it commits when the closure returns (even with an error, so a refused request keeps the "blocked"
//     audit row it wrote) and rolls back on a SQL error, a schema trigger refusing a write, or a panic.
//   - Reads go through a separate read-only handle (query_only), each View one deferred transaction: a consistent
//     WAL snapshot that never blocks the writer.
//   - There is no in-memory copy of the data, so nothing has to be reloaded when a transaction fails, and changes
//     made by another process (the host bootstrap/recovery commands) are visible to the next transaction.
//
// ":memory:" (tests) uses one shared connection for both.
type SQLite struct {
	w, r *sql.DB
	path string
	now  func() time.Time
	seed seed.Data
}

// SchemaVersion is the schema this binary writes. Version 6 is the set A ledger marker: a database that has been
// through the set A import records it, and a binary that predates the ledger (max version 5) refuses such a database
// through the "database newer than the binary" check.
//
// Version 7 adds the tailnet id column to the devices mirror (G2-54c).
const SchemaVersion = 7

// autoSchemaVersion is the highest schema version migrate() applies on its own to an existing database. Version 6 is
// the set A ledger marker: it is recorded by the import (ImportSetADone), not by opening the database, so a Gate 1
// database stays at version 5 until its set A is imported. A fresh database still lands on SchemaVersion in one
// transaction, with migration 6 as a no-op marker.
const autoSchemaVersion = 5

// setAMarkerVersion is the migration the set A import records. A database that carries it is past the import, so the
// migrations after it are applied when the database is opened.
const setAMarkerVersion = 6

// maxSchemaVersion is the highest schema version this binary accepts. Tests lower it to simulate an older binary
// refusing a newer database; production code never changes it.
var maxSchemaVersion = setBMarkerVersion

// setBMarkerVersion is the ledger marker the set B import (G3-53) records, like 6 for set A. Opening a database never
// applies it, so SchemaVersion and the migration list stop at 7; a binary that predates the marker (max 7) refuses a
// database that carries it through the "database newer than the binary" check.
const setBMarkerVersion = 8

const setBMarkerName = "set B ledger marker"

// setBMarkerSHA is the hash recorded for the marker, over its name.
func setBMarkerSHA() string {
	h := sha256.Sum256([]byte(setBMarkerName))
	return hex.EncodeToString(h[:])
}

// AppVersion is recorded with every applied migration.
var AppVersion = "m6-gate1"

// v1Baseline stands in for the legacy schema's text: version 1 has no SQL of its own here (it is only ever read,
// by migration 2), so its ledger hash is the hash of this description.
const v1Baseline = "skeinworks v1: legacy id + JSON-blob tables (internal/store/old), read once by migration 2"

type migration struct {
	version int
	name    string
	sql     string // the embedded text whose SHA-256 is recorded
}

var migrations = []migration{
	{1, "legacy JSON-blob tables", v1Baseline},
	{2, "typed relational tables", strings.Join(schemaV2, ";\n")},
	{3, "gate 1f", strings.Join(migrateV3, ";\n")},
	{4, "gate 2 prep: restrict", strings.Join(migrateV4, ";\n")},
	{5, "gate 2 prep: authority mode", strings.Join(migrateV5, ";\n")},
	{6, "set A ledger", strings.Join(migrateV6, ";\n")},
	{7, "mirror devices: tailnet id", strings.Join(migrateV7, ";\n")},
}

func (m migration) sha() string { s := sha256.Sum256([]byte(m.sql)); return hex.EncodeToString(s[:]) }

// statements is the SQL a migration applies (version 1 has none: it is only ever read).
func (m migration) statements() []string {
	switch m.version {
	case 2:
		return schemaV2
	case 3:
		return migrateV3
	case 4:
		return migrateV4
	case 5:
		return migrateV5
	case 6:
		return migrateV6
	case 7:
		return migrateV7
	}
	return nil
}

// ErrNewerSchema: the database was written by a newer binary (downgrade protection; skein-shim exits 3).
var ErrNewerSchema = errors.New("store: database schema is newer than this binary")

// ErrMigrationTampered: a recorded migration's hash differs from the embedded one.
var ErrMigrationTampered = errors.New("store: recorded migration does not match this binary (edited or tampered)")

// OpenSQLite opens (creating if needed) a database file with WAL, busy_timeout, foreign keys and 0600 permissions,
// and brings its schema up to date (a legacy v1 database, or an older recorded version, is migrated after a backup
// next to it).
func OpenSQLite(path string, now func() time.Time) (*SQLite, error) {
	if now == nil {
		now = time.Now
	}
	s := &SQLite{path: path, now: now, seed: seed.Load()}
	mem := path == ":memory:"
	// trusted_schema(0): triggers and CHECKs may only use innocuous functions (they use RAISE, subqueries and JSON).
	// recursive_triggers(1): a trigger's own writes fire the triggers on the table they write to, so the guards added
	// by Gate 2 (the set-A write guard, the append-only guards) cannot be bypassed one level down. The DSN pragma is
	// applied to every connection the pool opens, so no connection can be without it.
	pragmas := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=trusted_schema(0)&_pragma=recursive_triggers(1)"
	writePragmas := pragmas + "&_pragma=synchronous(FULL)"
	if mem {
		// A private in-memory database exists per connection, so one connection serves reads and writes.
		w, err := sql.Open("sqlite3", "file::memory:?"+writePragmas+"&_txlock=immediate")
		if err != nil {
			return nil, err
		}
		w.SetMaxOpenConns(1)
		w.SetConnMaxIdleTime(0)
		w.SetConnMaxLifetime(0)
		s.w, s.r = w, w
	} else {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		f.Close()
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
		w, err := sql.Open("sqlite3", "file:"+path+"?"+writePragmas+"&_pragma=journal_mode(WAL)&_txlock=immediate")
		if err != nil {
			return nil, err
		}
		w.SetMaxOpenConns(1) // the single writer
		w.SetMaxIdleConns(1)
		w.SetConnMaxLifetime(0)
		s.w = w
	}
	if err := s.migrate(); err != nil {
		s.w.Close()
		return nil, err
	}
	if err := s.assertApplyLockEmpty(); err != nil {
		s.w.Close()
		return nil, err
	}
	if mem {
		if err := s.assertPragmas(); err != nil {
			s.w.Close()
			return nil, err
		}
	}
	if !mem {
		r, err := sql.Open("sqlite3", "file:"+path+"?"+pragmas+"&_pragma=query_only(1)&_txlock=deferred")
		if err != nil {
			s.w.Close()
			return nil, err
		}
		r.SetMaxOpenConns(4)
		s.r = r
		if err := s.assertPragmas(); err != nil {
			s.Close()
			return nil, err
		}
		for _, suffix := range []string{"-wal", "-shm"} { // SQLite creates these with the umask; tighten them too
			if _, err := os.Stat(path + suffix); err == nil {
				_ = os.Chmod(path+suffix, 0o600)
			}
		}
	}
	return s, nil
}

// NewMemory returns an empty in-memory store (tests).
func NewMemory(now func() time.Time) *SQLite {
	s, err := OpenSQLite(":memory:", now)
	if err != nil {
		panic(err)
	}
	return s
}

// NewDemoMemory returns an in-memory store seeded with the demo household (no credentials).
func NewDemoMemory(now func() time.Time) *SQLite {
	s := NewMemory(now)
	if err := s.Update(func(db *DB) error { db.SeedDemo(); return nil }); err != nil {
		panic(err)
	}
	return s
}

// assertPragmas checks the connection settings on both handles (spec R2); a mismatch refuses to start.
func (s *SQLite) assertPragmas() error {
	want := map[string]string{"foreign_keys": "1", "busy_timeout": "5000", "trusted_schema": "0", "recursive_triggers": "1"}
	handles := map[string]*sql.DB{"write": s.w}
	if s.r != s.w {
		handles["read"] = s.r
		want["journal_mode"] = "wal"
	}
	for hn, h := range handles {
		for name, v := range want {
			var got string
			if err := h.QueryRow("PRAGMA " + name).Scan(&got); err != nil {
				return fmt.Errorf("store: PRAGMA %s on %s handle: %w", name, hn, err)
			}
			if strings.ToLower(got) != v {
				return fmt.Errorf("store: PRAGMA %s = %q on the %s handle, want %q", name, got, hn, v)
			}
		}
	}
	var sync string
	if err := s.w.QueryRow("PRAGMA synchronous").Scan(&sync); err != nil || sync != "2" {
		return fmt.Errorf("store: PRAGMA synchronous = %q on the write handle, want 2 (FULL): %v", sync, err)
	}
	if s.r != s.w {
		var qo string
		if err := s.r.QueryRow("PRAGMA query_only").Scan(&qo); err != nil || qo != "1" {
			return fmt.Errorf("store: read handle is not query_only: %q %v", qo, err)
		}
	}
	return nil
}

// Close checkpoints the WAL (TRUNCATE) and closes both handles.
func (s *SQLite) Close() error {
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if s.r != s.w {
		s.r.Close()
	}
	return s.w.Close()
}

// Exec runs raw SQL on the write handle (tests use it to prove the triggers hold).
func (s *SQLite) Exec(q string, args ...any) error { _, err := s.w.Exec(q, args...); return err }

// Pragma reads one pragma value from the write handle.
func (s *SQLite) Pragma(name string) (string, error) {
	var v string
	err := s.w.QueryRow("PRAGMA " + name).Scan(&v)
	return v, err
}

// View runs f in one read-only transaction (a consistent snapshot).
func (s *SQLite) View(f func(*DB) error) error { return s.run(false, f) }

// Update runs f in one write transaction.
func (s *SQLite) Update(f func(*DB) error) error { return s.run(true, f) }

// TxError is a transaction that did not commit (a SQL error, a schema trigger refusing a write, a failed COMMIT).
// A closure's own error is returned as is: the transaction committed.
type TxError struct{ Err error }

func (e *TxError) Error() string { return "store: " + e.Err.Error() }
func (e *TxError) Unwrap() error { return e.Err }

// IsTxError reports whether err is a transaction that rolled back.
func IsTxError(err error) bool {
	var te *TxError
	return errors.As(err, &te)
}

func (s *SQLite) run(write bool, f func(*DB) error) (err error) {
	conn := s.r
	if write {
		conn = s.w
	}
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		return &TxError{err}
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		_ = tx.Rollback()
		if p := recover(); p != nil {
			se, ok := p.(storeError)
			if !ok {
				panic(p)
			}
			err = &TxError{se.err}
		}
	}()
	db := newDB(tx, write, s.now, s.seed)
	ferr := f(db)
	if !write {
		_ = tx.Rollback()
		committed = true
		return ferr
	}
	db.flush()
	if cerr := tx.Commit(); cerr != nil {
		return &TxError{cerr}
	}
	committed = true
	return ferr
}

// ---------------------------------------------------------------- migrations

// migrate brings the schema up to date (docs/specs/relational-schema.md section 3): forward-only, ledger in
// schema_migrations with each migration's SHA-256, downgrade and tamper refusal, a pre-migration backup of any
// database that has data, row-count verification of the v1 backfill, integrity and foreign-key checks before
// COMMIT, and a WAL checkpoint after.
//
// A database whose ledger stops short of autoSchemaVersion (a version-2 file meeting a version-3 binary) is an
// upgrade, not corruption: the remaining migrations run inside one transaction after a VACUUM INTO backup next to
// it. Version 6 is the set A ledger marker and is never applied by opening the database: it is recorded by the set A
// import (ImportSetADone), so a Gate 1 database stays at version 5 until its set A is imported. A fresh database
// lands on SchemaVersion in one transaction, with migration 6 as a no-op marker.
func (s *SQLite) migrate() error {
	ctx := context.Background()
	conn, err := s.w.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	has := func(table string) (bool, error) {
		var n int
		err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
		return n > 0, err
	}
	hasLedger, err := has("schema_migrations")
	if err != nil {
		return err
	}
	applied := map[int]string{}
	if hasLedger {
		rows, err := conn.QueryContext(ctx, `SELECT version, sql_sha256 FROM schema_migrations ORDER BY version`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v int
			var h string
			if err := rows.Scan(&v, &h); err != nil {
				rows.Close()
				return err
			}
			applied[v] = h
		}
		rows.Close()
		for v, h := range applied {
			if v > maxSchemaVersion {
				return fmt.Errorf("%w (database %d, binary %d)", ErrNewerSchema, v, maxSchemaVersion)
			}
			want := ""
			if v == setBMarkerVersion {
				want = setBMarkerSHA()
				if h != want {
					// A version-8 record this binary does not recognise was written by some other binary.
					return fmt.Errorf("%w (database %d, binary %d)", ErrNewerSchema, v, setBMarkerVersion-1)
				}
			} else {
				want = migrations[v-1].sha()
			}
			if h != want {
				return fmt.Errorf("%w: version %d", ErrMigrationTampered, v)
			}
		}
		if _, ok := applied[setBMarkerVersion]; ok && len(applied) == len(migrations)+1 {
			return nil // the set B import has run: 1..7 plus the marker
		}
		if len(applied) == len(migrations) {
			return nil
		}
		// The ledger is append-only and contiguous: versions 1..len(applied) are recorded, the rest are upgrades.
		for v := 1; v <= len(applied); v++ {
			if _, ok := applied[v]; !ok {
				return fmt.Errorf("store: database ledger has %d of %d migrations (version %d missing); restore from backup", len(applied), len(migrations), v)
			}
		}
		if len(applied) >= autoSchemaVersion {
			if _, marked := applied[setAMarkerVersion]; !marked {
				// Only the set A ledger marker (6) and what follows it are missing: the import applies them, not opening
				// the database.
				return nil
			}
			// Past the import: the migrations after the marker apply on open.
			return s.upgrade(ctx, conn, len(applied)+1, len(migrations))
		}
		return s.upgrade(ctx, conn, len(applied)+1, autoSchemaVersion)
	}
	// No ledger: a fresh file, or a v1 database (detected by its legacy blob table).
	legacy, err := has("guilds")
	if err != nil {
		return err
	}
	if !legacy {
		if users, _ := has("users"); users {
			return errors.New("store: unrecognised database (tables but no schema_migrations ledger)")
		}
	}
	backupName := ""
	if legacy && s.path != ":memory:" {
		dir := filepath.Join(filepath.Dir(s.path), "backups")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("store: backup directory: %w", err)
		}
		backupName = filepath.Join(dir, fmt.Sprintf("pre-v%d-%d.db", SchemaVersion, s.now().Unix()))
		if _, err := backupConn(ctx, conn, backupName); err != nil {
			return fmt.Errorf("store: pre-migration backup: %w", err)
		}
	}
	restoreFK, err := foreignKeysOff(ctx, conn)
	if err != nil {
		return err
	}
	defer restoreFK()                 // runs after the deferred Rollback below: the pragma only takes effect outside a transaction
	tx, err := conn.BeginTx(ctx, nil) // IMMEDIATE (_txlock)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`PRAGMA defer_foreign_keys = ON`); err != nil {
		return err
	}
	var legacyData *v1Data
	if legacy {
		if legacyData, err = readV1(tx); err != nil {
			return fmt.Errorf("store: reading v1 data: %w", err)
		}
		for _, t := range v1Tables {
			if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
				return err
			}
		}
	}
	for _, q := range append(append([]string{}, schemaMigrationsDDL...), schemaV2...) {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("store: schema v2: %w (%s)", err, firstLine(q))
		}
	}
	// A fresh database lands on the newest schema in the same transaction: migration 3 runs on top of v2.
	for _, q := range migrateV3 {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("store: schema v3: %w (%s)", err, firstLine(q))
		}
	}
	// ... and migration 4 on top of that, with its row-count and digest check (the tables are empty here, or hold only
	// what the version-1 import has not yet written, so the check is cheap and still guards the statement list).
	if err := applyMigration(ctx, tx, migrations[3]); err != nil {
		return err
	}
	// ... and migration 5 (the authority switch and its guards; both sets start local).
	if err := applyMigration(ctx, tx, migrations[4]); err != nil {
		return err
	}
	// ... and migration 6 (the set A ledger marker; a no-op on a fresh database, recorded by the import on an
	// existing one).
	if err := applyMigration(ctx, tx, migrations[5]); err != nil {
		return err
	}
	// ... and migration 7 (the tailnet id of the devices mirror).
	if err := applyMigration(ctx, tx, migrations[6]); err != nil {
		return err
	}
	// meta keeps only the id counter; a legacy schema_version row was read above and is not kept.
	if _, err := tx.Exec(`DELETE FROM meta WHERE key <> 'seq'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO meta(key,value) VALUES('seq','1000') ON CONFLICT(key) DO NOTHING`); err != nil {
		return err
	}
	from := 0
	if legacyData != nil {
		from = 1
		if err := legacyData.importInto(tx, s.now, s.seed); err != nil {
			return fmt.Errorf("store: migrating v1 data: %w", err)
		}
	}
	for _, m := range migrations {
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(?,?,?,?,?)`,
			m.version, m.name, m.sha(), AppVersion, s.now().UnixMilli()); err != nil {
			return err
		}
	}
	if err := checkFKs(tx); err != nil {
		return err
	}
	if res, err := integrity(ctx, tx); err != nil || res != "ok" {
		return fmt.Errorf("store: integrity check during migration: %v %s", err, res)
	}
	if legacyData != nil {
		counts, err := rowCounts(tx)
		if err != nil {
			return err
		}
		detail := fmt.Sprintf("from v%d to v%d, backup %s, rows %v", from, SchemaVersion, filepath.Base(backupName), counts)
		if _, err := tx.Exec(`INSERT INTO audit_log(id, workspace_id, actor_id, action, target, detail, outcome, created_at) VALUES(?,?,?,?,?,?,?,?)`,
			fmt.Sprintf("au-migrated-%d", s.now().UnixNano()), "", "system", "store.migrated", fmt.Sprintf("v%d", SchemaVersion), detail, "allowed",
			s.now().UnixMilli()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// upgrade applies the migrations from the first unapplied version (from) up to version to, in one transaction, after
// a VACUUM INTO backup next to the database. An existing version-2 database is upgraded, not refused. The set A
// ledger marker (version 6) is never applied here: it is recorded by the import, which also applies what follows it;
// a database that already carries the marker is upgraded to the newest version.
func (s *SQLite) upgrade(ctx context.Context, conn *sql.Conn, from, to int) error {
	backupName := ""
	if s.path != ":memory:" {
		dir := filepath.Join(filepath.Dir(s.path), "backups")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("store: backup directory: %w", err)
		}
		backupName = filepath.Join(dir, fmt.Sprintf("pre-v%d-%d.db", to, s.now().Unix()))
		if _, err := backupConn(ctx, conn, backupName); err != nil {
			return fmt.Errorf("store: pre-migration backup: %w", err)
		}
	}
	restoreFK, err := foreignKeysOff(ctx, conn)
	if err != nil {
		return err
	}
	defer restoreFK()                 // runs after the deferred Rollback below: the pragma only takes effect outside a transaction
	tx, err := conn.BeginTx(ctx, nil) // IMMEDIATE (_txlock)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`PRAGMA defer_foreign_keys = ON`); err != nil {
		return err
	}
	for _, m := range migrations[from-1:] {
		if m.version > to {
			break
		}
		if err := applyMigration(ctx, tx, m); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(?,?,?,?,?)`,
			m.version, m.name, m.sha(), AppVersion, s.now().UnixMilli()); err != nil {
			return err
		}
	}
	if err := checkFKs(tx); err != nil {
		return err
	}
	if res, err := integrity(ctx, tx); err != nil || res != "ok" {
		return fmt.Errorf("store: integrity check during migration: %v %s", err, res)
	}
	if _, err := tx.Exec(`INSERT INTO audit_log(id, workspace_id, actor_id, action, target, detail, outcome, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		fmt.Sprintf("au-migrated-%d", s.now().UnixNano()), "", "system", "store.migrated", fmt.Sprintf("v%d", to),
		fmt.Sprintf("upgraded to v%d, backup %s", to, filepath.Base(backupName)), "allowed",
		s.now().UnixMilli()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// foreignKeysOff turns foreign key enforcement off on conn for the table rebuilds of migration 4 (SQLite cannot
// rebuild a parent table while enforcing: dropping it runs its ON DELETE actions on the children) and returns the
// function that turns it back on. The pragma is a no-op inside a transaction, so callers begin the transaction after
// this and let it end (commit or rollback) before the returned function runs. Nothing is left unchecked: every
// migration ends with PRAGMA foreign_key_check before COMMIT.
func foreignKeysOff(ctx context.Context, conn *sql.Conn) (func(), error) {
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return func() {}, err
	}
	return func() { _, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`) }, nil
}

// applyMigration runs one migration's statements inside tx. Migration 4 rebuilds tables, so it also snapshots every
// rebuilt table (row count and a SHA-256 over its rows) before and after and aborts the transaction on any
// difference.
func applyMigration(ctx context.Context, tx *sql.Tx, m migration) error {
	var before map[string]tableSnap
	var beforeCounts map[string]int
	if m.version == 3 {
		var err error
		if beforeCounts, err = countTables(tx, migrateV3Tables); err != nil {
			return fmt.Errorf("store: schema v3: count before the rebuild: %w", err)
		}
	}
	if m.version == 4 {
		var err error
		if before, err = snapshotTables(tx, migrateV4Tables); err != nil {
			return fmt.Errorf("store: schema v4: snapshot before the rebuild: %w", err)
		}
	}
	for _, q := range m.statements() {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("store: schema v%d: %w (%s)", m.version, err, firstLine(q))
		}
	}
	if m.version == 3 {
		afterCounts, err := countTables(tx, migrateV3Tables)
		if err != nil {
			return fmt.Errorf("store: schema v3: count after the rebuild: %w", err)
		}
		if err := compareCounts(beforeCounts, afterCounts); err != nil {
			return fmt.Errorf("store: schema v3: %w", err)
		}
	}
	if m.version == 4 {
		after, err := snapshotTables(tx, migrateV4Tables)
		if err != nil {
			return fmt.Errorf("store: schema v4: snapshot after the rebuild: %w", err)
		}
		if err := compareSnapshots(before, after); err != nil {
			return fmt.Errorf("store: schema v4: %w", err)
		}
	}
	return nil
}

// countTables is the row count of each named table.
func countTables(q queryer, tables []string) (map[string]int, error) {
	out := make(map[string]int, len(tables))
	for _, tb := range tables {
		var n int
		if err := q.QueryRowContext(context.Background(), `SELECT count(*) FROM `+tb).Scan(&n); err != nil {
			return nil, fmt.Errorf("%s: %w", tb, err)
		}
		out[tb] = n
	}
	return out, nil
}

// compareCounts is nil when every table of before has the same row count in after.
func compareCounts(before, after map[string]int) error {
	names := make([]string, 0, len(before))
	for tb := range before {
		names = append(names, tb)
	}
	sort.Strings(names)
	for _, tb := range names {
		if a, ok := after[tb]; !ok || a != before[tb] {
			return fmt.Errorf("table %s changed: %d rows before the rebuild, %d after", tb, before[tb], a)
		}
	}
	return nil
}

// tableSnap is a table's row count and a SHA-256 over its canonical rows.
type tableSnap struct {
	Rows   int
	Digest string
}

// snapshotTables reads every row of every named table and digests it. A row is its values rendered with their Go
// types, rows are sorted so the order they come back in does not matter, and each line is length-prefixed so two
// different tables of rows can never hash alike.
func snapshotTables(q queryer, tables []string) (map[string]tableSnap, error) {
	out := make(map[string]tableSnap, len(tables))
	for _, tb := range tables {
		rows, err := q.QueryContext(context.Background(), `SELECT * FROM `+tb)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tb, err)
		}
		cols, err := rows.Columns()
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("%s: %w", tb, err)
		}
		var lines []string
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				return nil, fmt.Errorf("%s: %w", tb, err)
			}
			parts := make([]string, len(vals))
			for i, v := range vals {
				parts[i] = fmt.Sprintf("%T=%v", v, v)
			}
			lines = append(lines, strings.Join(parts, "|"))
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tb, err)
		}
		sort.Strings(lines)
		h := sha256.New()
		for _, l := range lines {
			fmt.Fprintf(h, "%d:%s\n", len(l), l)
		}
		out[tb] = tableSnap{Rows: len(lines), Digest: hex.EncodeToString(h.Sum(nil))}
	}
	return out, nil
}

// compareSnapshots is nil when every table of before is present in after with the same row count and digest, and
// after holds no table before lacks.
func compareSnapshots(before, after map[string]tableSnap) error {
	names := make([]string, 0, len(before))
	for tb := range before {
		names = append(names, tb)
	}
	sort.Strings(names)
	for _, tb := range names {
		a, ok := after[tb]
		switch {
		case !ok:
			return fmt.Errorf("table %s is missing after the rebuild", tb)
		case a.Rows != before[tb].Rows:
			return fmt.Errorf("table %s changed: %d rows before the rebuild, %d after", tb, before[tb].Rows, a.Rows)
		case a.Digest != before[tb].Digest:
			return fmt.Errorf("table %s changed: row digest differs after the rebuild (%d rows)", tb, a.Rows)
		}
	}
	if len(after) != len(before) {
		return fmt.Errorf("the rebuild produced %d tables, expected %d", len(after), len(before))
	}
	return nil
}

func firstLine(q string) string {
	q = strings.TrimSpace(q)
	if i := strings.IndexByte(q, '\n'); i > 0 {
		q = q[:i]
	}
	return q
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func checkFKs(q queryer) error {
	rows, err := q.QueryContext(context.Background(), `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fk int
		_ = rows.Scan(&table, &rowid, &parent, &fk)
		return fmt.Errorf("store: foreign key violation in %s (row %v) referencing %s", table, rowid.Int64, parent)
	}
	return rows.Err()
}

func integrity(ctx context.Context, q queryer) (string, error) {
	var res string
	err := q.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res)
	return res, err
}

// IntegrityCheck runs PRAGMA integrity_check and foreign_key_check; nil means healthy.
func (s *SQLite) IntegrityCheck() error {
	ctx := context.Background()
	res, err := integrity(ctx, s.w)
	if err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("store: integrity_check: %s", res)
	}
	return checkFKs(s.w)
}

// RowCounts returns the row count of every v2 table.
func (s *SQLite) RowCounts() (map[string]int, error) { return rowCounts(s.w) }

func rowCounts(q queryer) (map[string]int, error) {
	out := map[string]int{}
	for _, t := range Tables {
		var n int
		if err := q.QueryRowContext(context.Background(), `SELECT count(*) FROM `+t).Scan(&n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, nil
}

// SchemaVersions lists the applied migrations.
func (s *SQLite) SchemaVersions() ([]int, error) {
	rows, err := s.w.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Backup writes a consistent copy of the database to path (VACUUM INTO, mode 0600). The file must not exist.
// Restoring is copying the backup into place while the server is stopped.
func (s *SQLite) Backup(path string) error {
	conn, err := s.w.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = backupConn(context.Background(), conn, path)
	return err
}

func backupConn(ctx context.Context, conn *sql.Conn, path string) (string, error) {
	if _, err := os.Stat(path); err == nil {
		return "", fmt.Errorf("%s already exists", path)
	}
	// VACUUM INTO accepts an empty file: create it 0600 first so the copy is never readable by others.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	f.Close()
	if _, err := conn.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		return "", err
	}
	return path, os.Chmod(path, 0o600)
}
