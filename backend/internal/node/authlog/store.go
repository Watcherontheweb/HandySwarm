// Package authlog is the single-node authority log on disk (plan 4.1, 4.4):
// append-only, tamper-evident, in its own SQLite file inside the node state
// directory. This file holds the entry store; checkpoint.go holds the
// checkpoints kept in the same database.
package authlog

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "skeinworks/shim/internal/sqlitedrv" // pure-Go SQLite: CGO_ENABLED=0 builds work

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/keystore"

	"skeinworks/shim/internal/node/fsperm"
)

const (
	dbName        = "authority.db"
	dbMode        = os.FileMode(0o600)
	schemaVersion = "1"
)

// Errors reported by this package. Compare with errors.Is.
var (
	// ErrUnsafeFile reports an authority.db that is a symlink, is not a regular
	// file, has a mode other than 0600 or belongs to another user.
	ErrUnsafeFile = errors.New("authlog: unsafe authority database file")
	// ErrNotFound reports an entry hash that is not in the log.
	ErrNotFound = errors.New("authlog: entry not found")
	// ErrTampered reports a stored row that does not match its own bytes or
	// whose position in the log is wrong. The error is a *TamperError.
	ErrTampered = errors.New("authlog: log has been tampered with")
)

// TamperError is the concrete error behind ErrTampered. Seq is the sequence
// number of the first bad row.
type TamperError struct {
	Seq    int64
	Reason string
}

func (e *TamperError) Error() string {
	return fmt.Sprintf("%v: sequence %d: %s", ErrTampered, e.Seq, e.Reason)
}

// Is makes errors.Is(err, ErrTampered) true.
func (e *TamperError) Is(target error) bool { return target == ErrTampered }

const schema = `
CREATE TABLE IF NOT EXISTS entries (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	hash        TEXT NOT NULL UNIQUE,
	kind        TEXT NOT NULL,
	signer_kind TEXT NOT NULL,
	signer_id   TEXT NOT NULL,
	signer_seq  INTEGER NOT NULL,
	bytes       BLOB NOT NULL,
	appended_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'authority log entries are append-only'); END;
CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
BEGIN SELECT RAISE(ABORT, 'authority log entries are append-only'); END;
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Log is the authority log. It is safe for concurrent use: every write is one
// transaction on a single connection.
type Log struct {
	db    *sql.DB
	clock func() int64
}

// Open opens or creates authority.db in the state directory dir, using the
// wall clock for the informational appended_at column. The directory must pass
// the keystore checks and the file must be a regular 0600 file owned by this
// user, or the open is refused.
func Open(dir string) (*Log, error) {
	return OpenWithClock(dir, func() int64 { return time.Now().UnixMilli() })
}

// OpenWithClock is Open with an injected clock (Unix milliseconds).
func OpenWithClock(dir string, clock func() int64) (*Log, error) {
	if clock == nil {
		return nil, errors.New("authlog: nil clock")
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(ks.Dir(), dbName)
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	// Characters with a meaning in a SQLite URI are escaped in the path.
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	dsn := "file:" + esc + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)" +
		"&_pragma=trusted_schema(0)&_pragma=synchronous(FULL)&_pragma=journal_mode(WAL)&_txlock=immediate"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: appends are serialised and the pragmas above always apply.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	l := &Log{db: db, clock: clock}
	if err := l.init(); err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

// prepareFile creates authority.db with mode 0600 when it is missing and
// refuses an existing file that is not safe.
func prepareFile(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, dbMode)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Chmod(path, dbMode)
	case err != nil:
		return err
	}
	if !info.Mode().IsRegular() || !fsperm.ModeIs(path, info, dbMode) {
		return ErrUnsafeFile
	}
	if ok, err := fsperm.OwnerIsCurrentUser(path); err != nil || !ok {
		return ErrUnsafeFile
	}
	return nil
}

func (l *Log) init() error {
	var mode string
	if err := l.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("authlog: journal mode is %q, want wal", mode)
	}
	if _, err := l.db.Exec(schema); err != nil {
		return fmt.Errorf("authlog: schema: %w", err)
	}
	if _, err := l.db.Exec("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", schemaVersion); err != nil {
		return err
	}
	l.tightenSidecars()
	return nil
}

// tightenSidecars sets the WAL and shared-memory files to 0600. SQLite creates
// them with the process umask, which can leave them group-readable.
func (l *Log) tightenSidecars() {
	var file string
	if err := l.db.QueryRow("PRAGMA database_list").Scan(new(int), new(string), &file); err != nil || file == "" {
		return
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Chmod(file+suffix, dbMode)
	}
}

// Close closes the database.
func (l *Log) Close() error { return l.db.Close() }

// Append stores e and returns its sequence number. The hash is recomputed from
// the entry; the stored bytes are the canonical JSON of the whole entry,
// signatures included. Appending an entry with a hash that is already stored
// changes nothing and returns the existing sequence number. Two different
// entries with the same signer and signer_seq are both stored (plan 3.5).
func (l *Log) Append(e entry.Entry) (int64, error) {
	hash, err := entry.Hash(e)
	if err != nil {
		return 0, err
	}
	raw, err := canon.Marshal(e)
	if err != nil {
		return 0, fmt.Errorf("authlog: encode entry: %w", err)
	}
	tx, err := l.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var seq int64
	switch err := tx.QueryRow("SELECT seq FROM entries WHERE hash = ?", hash).Scan(&seq); {
	case err == nil:
		return seq, nil
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO entries(hash, kind, signer_kind, signer_id, signer_seq, bytes, appended_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hash, e.Kind, e.Signer.Kind, e.Signer.ID, int64(e.SignerSeq), raw, l.clock())
	if err != nil {
		return 0, err
	}
	if seq, err = res.LastInsertId(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	l.tightenSidecars()
	return seq, nil
}

func decode(raw []byte) (entry.Entry, error) {
	var e entry.Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return entry.Entry{}, err
	}
	return e, nil
}

// Get returns the entry with the given hash, or ErrNotFound.
func (l *Log) Get(hash string) (entry.Entry, error) {
	var raw []byte
	err := l.db.QueryRow("SELECT bytes FROM entries WHERE hash = ?", hash).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return entry.Entry{}, ErrNotFound
	}
	if err != nil {
		return entry.Entry{}, err
	}
	return decode(raw)
}

// All returns every entry in sequence order.
func (l *Log) All() ([]entry.Entry, error) {
	rows, err := l.db.Query("SELECT bytes FROM entries ORDER BY seq")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entry.Entry
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		e, err := decode(raw)
		if err != nil {
			return nil, fmt.Errorf("authlog: stored entry: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// HeadErr returns the highest sequence number and its entry hash, or 0 and ""
// for an empty log.
func (l *Log) HeadErr() (int64, string, error) {
	var seq int64
	var hash string
	err := l.db.QueryRow("SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return seq, hash, nil
}

// Head returns the highest sequence number and its entry hash. A database error
// reads as an empty head; callers that must tell the two apart use HeadErr.
func (l *Log) Head() (seq int64, hash string) {
	seq, hash, err := l.HeadErr()
	if err != nil {
		return 0, ""
	}
	return seq, hash
}

// Verify recomputes every stored hash from its bytes and checks that the
// searchable columns agree with the bytes and that no sequence number is
// missing. The first bad row is reported as a *TamperError (ErrTampered)
// naming its sequence number.
func (l *Log) Verify() error {
	rows, err := l.db.Query("SELECT seq, hash, kind, signer_kind, signer_id, signer_seq, bytes FROM entries ORDER BY seq")
	if err != nil {
		return err
	}
	defer rows.Close()
	var prev int64
	for rows.Next() {
		var (
			seq        int64
			hash, kind string
			sk, sid    string
			sseq       int64
			raw        []byte
		)
		if err := rows.Scan(&seq, &hash, &kind, &sk, &sid, &sseq, &raw); err != nil {
			return err
		}
		if seq != prev+1 {
			return &TamperError{Seq: prev + 1, Reason: "row missing or out of order"}
		}
		prev = seq
		e, err := decode(raw)
		if err != nil {
			return &TamperError{Seq: seq, Reason: "stored bytes are not an entry"}
		}
		got, err := entry.Hash(e)
		if err != nil || got != hash {
			return &TamperError{Seq: seq, Reason: "hash does not match the stored bytes"}
		}
		if e.Kind != kind || e.Signer.Kind != sk || e.Signer.ID != sid || int64(e.SignerSeq) != sseq {
			return &TamperError{Seq: seq, Reason: "columns do not match the stored bytes"}
		}
	}
	return rows.Err()
}
