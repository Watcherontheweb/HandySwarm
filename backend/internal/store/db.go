package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/seed"
)

// Store is the storage seam. Every read runs in a read-only SQLite transaction (a consistent WAL snapshot) and every
// write in one BEGIN IMMEDIATE transaction on the single writer connection.
type Store interface {
	View(func(db *DB) error) error
	Update(func(db *DB) error) error
}

// DB is one transaction. It is NOT a copy of the database: rows are read from SQLite on demand, and the rows read or
// added in this transaction are tracked (an identity map, so the same row is always the same pointer) and written
// back if they changed. Pending changes are flushed to SQLite before every query, so a query inside a transaction
// always sees that transaction's own writes. Nothing survives the transaction.
//
// Accessors do not return errors: a SQL error aborts the transaction (it panics with an internal sentinel that
// View/Update recover and return), so handlers keep the simple "look up, check, mutate" shape.
type DB struct {
	tx    *sql.Tx
	write bool
	Now   func() time.Time
	Seed  seed.Data

	users     *kind[model.User]
	guilds    *kind[model.Guild]
	roles     *kind[model.Role]
	members   *kind[model.Member]
	channels  *kind[model.Channel]
	messages  *kind[model.Message]
	approvals *kind[model.Approval]
	jobs      *kind[model.Job]
	flushing  bool
}

type storeError struct{ err error }

func (e storeError) Error() string { return e.err.Error() }

// ErrReadOnly is returned when a View tries to write.
var ErrReadOnly = errors.New("store: write in a read-only transaction")

func (db *DB) must(err error) {
	if err != nil {
		panic(storeError{err})
	}
}

func (db *DB) mustWrite() {
	if !db.write {
		panic(storeError{ErrReadOnly})
	}
}

func newDB(tx *sql.Tx, write bool, now func() time.Time, sd seed.Data) *DB {
	db := &DB{tx: tx, write: write, Now: now, Seed: sd}
	db.users = newKind(func(u *model.User) string { return u.ID }, writeUser, func(db *DB, k string) { db.exec(`DELETE FROM users WHERE id=?`, k) })
	db.guilds = newKind(func(g *model.Guild) string { return g.ID }, writeGuild, func(db *DB, k string) { db.exec(`DELETE FROM workspaces WHERE id=?`, k) })
	db.roles = newKind(func(r *model.Role) string { return r.ID }, writeRole, func(db *DB, k string) {
		// the role's own permission bits go with it (RESTRICT since migration 4); RemoveRole has already refused a held role
		db.exec(`DELETE FROM role_permissions WHERE role_id=?`, k)
		db.exec(`DELETE FROM roles WHERE id=?`, k)
	})
	db.members = newKind(func(m *model.Member) string { return MKey(m.GuildID, m.UserID) }, writeMember, func(db *DB, k string) {
		g, u := splitKey(k)
		db.exec(`DELETE FROM members WHERE workspace_id=? AND user_id=?`, g, u)
	})
	db.channels = newKind(func(c *model.Channel) string { return c.ID }, writeChannel, func(db *DB, k string) { db.exec(`DELETE FROM channels WHERE id=?`, k) })
	db.messages = newKind(func(m *model.Message) string { return m.ID }, writeMessage, func(db *DB, k string) { db.exec(`DELETE FROM messages WHERE id=?`, k) })
	db.approvals = newKind(func(a *model.Approval) string { return a.ID }, writeApproval, func(db *DB, k string) { db.exec(`DELETE FROM approvals WHERE id=?`, k) })
	db.jobs = newKind(func(j *model.Job) string { return j.ID }, writeJob, func(db *DB, k string) { db.exec(`DELETE FROM jobs WHERE id=?`, k) })
	return db
}

// flush writes every tracked row that changed (in foreign-key-friendly order) and applies pending deletes.
func (db *DB) flush() {
	if !db.write || db.flushing {
		return
	}
	db.flushing = true
	defer func() { db.flushing = false }()
	db.users.flush(db)
	db.guilds.flush(db)
	db.roles.flush(db)
	db.members.flush(db)
	db.channels.flush(db)
	db.approvals.flush(db)
	db.jobs.flush(db)
	db.messages.flush(db)
}

func (db *DB) exec(q string, args ...any) sql.Result {
	db.mustWrite()
	r, err := db.tx.Exec(q, args...)
	if err != nil {
		db.must(fmt.Errorf("%w (%.60s)", err, q))
	}
	return r
}

// query flushes pending writes first, so the transaction reads its own changes.
func (db *DB) query(q string, args ...any) *sql.Rows {
	db.flush()
	rows, err := db.tx.Query(q, args...)
	db.must(err)
	return rows
}

func (db *DB) queryRow(q string, args ...any) *sql.Row {
	db.flush()
	return db.tx.QueryRow(q, args...)
}

func (db *DB) scalarInt(q string, args ...any) int64 {
	var n sql.NullInt64
	err := db.queryRow(q, args...).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	db.must(err)
	return n.Int64
}

func (db *DB) strings(q string, args ...any) []string {
	rows := db.query(q, args...)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		db.must(rows.Scan(&s))
		out = append(out, s)
	}
	db.must(rows.Err())
	return out
}

// ---------------------------------------------------------------- identity map with change tracking

type kind[T any] struct {
	key   func(*T) string
	put   func(*DB, *T)
	del   func(*DB, string)
	rows  map[string]*T
	fp    map[string]string // fingerprint as last read from or written to SQLite; absent = not yet in SQLite
	gone  map[string]bool
	dirty map[string]bool // explicitly added
}

func newKind[T any](key func(*T) string, put func(*DB, *T), del func(*DB, string)) *kind[T] {
	return &kind[T]{key: key, put: put, del: del, rows: map[string]*T{}, fp: map[string]string{}, gone: map[string]bool{}, dirty: map[string]bool{}}
}

func fingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// adopt registers a row just read from SQLite; if the transaction already holds that row it keeps its own copy
// (which may carry changes not yet flushed).
func (k *kind[T]) adopt(v *T) *T {
	key := k.key(v)
	if cur, ok := k.rows[key]; ok {
		return cur
	}
	k.rows[key] = v
	k.fp[key] = fingerprint(v)
	return v
}

func (k *kind[T]) add(db *DB, v *T) {
	db.mustWrite()
	key := k.key(v)
	k.rows[key] = v
	k.dirty[key] = true
	delete(k.gone, key)
}

func (k *kind[T]) remove(db *DB, key string) {
	db.mustWrite()
	delete(k.rows, key)
	delete(k.fp, key)
	delete(k.dirty, key)
	k.gone[key] = true
}

func (k *kind[T]) flush(db *DB) {
	for _, key := range sortedKeys(k.gone) {
		k.del(db, key)
	}
	clear(k.gone)
	for _, key := range sortedKeys(k.rows) {
		v := k.rows[key]
		fp := fingerprint(v)
		if old, ok := k.fp[key]; ok && old == fp && !k.dirty[key] {
			continue
		}
		k.put(db, v)
		k.fp[key] = fp
		delete(k.dirty, key)
	}
}

// ---------------------------------------------------------------- helpers

func MKey(g, u string) string { return g + ":" + u }

func splitKey(k string) (string, string) {
	for i := 0; i < len(k); i++ {
		if k[i] == ':' {
			return k[:i], k[i+1:]
		}
	}
	return k, ""
}

func ptr[T any](v T) *T { return &v }

func nullable(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func strPtr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	if string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func (db *DB) unjson(s string, v any) {
	db.must(json.Unmarshal([]byte(s), v))
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Contains is exported for the server package.
func Contains(xs []string, x string) bool { return contains(xs, x) }

// ID mints an id like the mock: prefix-base36, from a counter kept in the database.
func (db *DB) ID(prefix string) string { return prefix + "-" + strconv.FormatInt(db.nextSeq(), 36) }

func (db *DB) nextSeq() int64 {
	db.mustWrite()
	var n int64
	db.must(db.tx.QueryRow(`UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'seq' RETURNING CAST(value AS INTEGER)`).Scan(&n))
	return n
}

func (db *DB) ISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
func (db *DB) NowISO() string         { return db.ISO(db.Now()) }
func (db *DB) Ago(min int) string     { return db.ISO(db.Now().Add(-time.Duration(min) * time.Minute)) }

func itoa36(n int64) string { return strconv.FormatInt(n, 36) }

// isoLayout is the wire/JSON time layout the model keeps. Stored time columns are INTEGER Unix milliseconds
// (migration 3); these helpers convert between the model's ISO string and the stored milliseconds.
const isoLayout = "2006-01-02T15:04:05.000Z"

// isoToMillis parses a model ISO time string into Unix milliseconds for storage.
func isoToMillis(s string) int64 {
	t, err := time.Parse(isoLayout, s)
	if err != nil {
		// A malformed timestamp is a programming error, not a user one; surface it loudly.
		panic(storeError{fmt.Errorf("store: bad ISO timestamp %q: %w", s, err)})
	}
	return t.UnixMilli()
}

// millisToISO formats stored Unix milliseconds back into the model's ISO string.
func millisToISO(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(isoLayout)
}

// isoMillisPtr converts a nullable model ISO timestamp to a nullable stored value (nil stays nil).
func isoMillisPtr(p *string) any {
	if p == nil {
		return nil
	}
	return isoToMillis(*p)
}

// millisISOStrPtr converts a stored nullable millisecond value back to a nullable model ISO string.
func millisISOStrPtr(n sql.NullInt64) *string {
	if !n.Valid {
		return nil
	}
	s := millisToISO(n.Int64)
	return &s
}
