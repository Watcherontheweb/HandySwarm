// Package projection is the node-owned projection database of plan 4.4: a
// separate SQLite file written only by the fold applier and rebuildable from
// the log. Every row is derived; nothing secret is stored (no private key
// halves, no code hashes beyond the offers table's own columns).
package projection

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "skeinworks/shim/internal/sqlitedrv"

	"skeinworks/shim/internal/node/fsperm"
)

// dbName is the projection file inside the state directory.
const dbName = "projection.db"

// Refusals of this package. Compare with errors.Is.
var (
	// ErrInsecureMode refuses a projection.db whose file mode is not 0600.
	ErrInsecureMode = errors.New("projection: insecure file mode")
	// ErrRebuildMismatch refuses a rebuild whose projection hash differs
	// from the stored one; the error names the first differing table.
	ErrRebuildMismatch = errors.New("projection: rebuild mismatch")
	// ErrAuthorityRatchet refuses any authority mode transition other than
	// local->ledger for set A (one-way ratchet).
	ErrAuthorityRatchet = errors.New("projection: authority mode ratchet")
	// ErrUnknownAuthoritySet refuses a set other than "A".
	ErrUnknownAuthoritySet = errors.New("projection: unknown authority set")
	// ErrNoDatabase refuses a hash request for a database that was not opened.
	ErrNoDatabase = errors.New("projection: no database")
)

// tableOrder is the fixed order of the derived tables in the canonical dump.
// It is also the order in which Apply clears the tables, so it must list every
// derived table exactly once: a table missing here would keep stale rows and
// break a rebuild.
var tableOrder = []string{
	"agent_hosts",
	"agent_profiles",
	"annotations",
	"approval_history",
	"channel_agents",
	"channel_recipients",
	"channels",
	"content_key_generations",
	"content_key_wraps",
	"conversation_opens",
	"credentials",
	"device_settings",
	"devices",
	"faults",
	"grant_lineage",
	"grant_usage",
	"grants",
	"guardian_links",
	"member_roles",
	"members",
	"minor_modes",
	"nodes",
	"notices",
	"notice_recipients",
	"offers",
	"owner_cards",
	"policy_params",
	"principals",
	"quorum_changes",
	"quorum_sets",
	"ranks",
	"recoveries",
	"role_permissions",
	"roles",
	"rollback_orders",
	"session_revocations",
	"sheet_generations",
	"workspaces",
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principals (
	id TEXT PRIMARY KEY,
	account_type TEXT NOT NULL,
	rank TEXT NOT NULL,
	status TEXT NOT NULL,
	display_name_opaque TEXT NOT NULL,
	creator TEXT NOT NULL,
	created_pos INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
	id TEXT PRIMARY KEY,
	principal TEXT NOT NULL,
	alg INTEGER NOT NULL,
	pub TEXT NOT NULL,
	device TEXT NOT NULL,
	status TEXT NOT NULL,
	added_pos INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
	node_id TEXT NOT NULL,
	principal TEXT NOT NULL,
	tier TEXT NOT NULL,
	tag TEXT NOT NULL,
	status TEXT NOT NULL,
	tailnet_id TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (node_id, principal)
);
CREATE TABLE IF NOT EXISTS nodes (
	node_key TEXT PRIMARY KEY,
	tier TEXT NOT NULL,
	status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS offers (
	offer_id TEXT PRIMARY KEY,
	account TEXT NOT NULL,
	status TEXT NOT NULL,
	issued_seq INTEGER NOT NULL,
	expires_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sheet_generations (
	generation INTEGER PRIMARY KEY,
	sign_pub TEXT NOT NULL,
	age_recipient TEXT NOT NULL,
	status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS recoveries (
	hash TEXT PRIMARY KEY,
	generation INTEGER NOT NULL,
	device TEXT NOT NULL,
	pos INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS faults (
	hash TEXT NOT NULL,
	kind TEXT NOT NULL,
	detail TEXT NOT NULL,
	PRIMARY KEY (hash, kind)
);
CREATE TABLE IF NOT EXISTS notices (
	pos INTEGER NOT NULL,
	kind TEXT NOT NULL,
	detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS session_revocations (
	session_id TEXT PRIMARY KEY,
	principal TEXT NOT NULL,
	pos INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS quorum_sets (
	pos INTEGER NOT NULL,
	set_json TEXT NOT NULL,
	PRIMARY KEY (pos, set_json)
);
CREATE TABLE IF NOT EXISTS quorum_changes (
	change_hash TEXT PRIMARY KEY,
	old_set TEXT NOT NULL,
	new_set TEXT NOT NULL,
	acks TEXT NOT NULL,
	withdrawn INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ranks (
	principal TEXT PRIMARY KEY,
	rank TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS annotations (
	entry TEXT NOT NULL,
	kind TEXT NOT NULL,
	subject TEXT NOT NULL,
	reason TEXT NOT NULL,
	PRIMARY KEY (entry, kind, subject)
);
CREATE TABLE IF NOT EXISTS owner_cards (
	entry TEXT NOT NULL,
	kind TEXT NOT NULL,
	subject TEXT NOT NULL,
	PRIMARY KEY (entry, kind, subject)
);
CREATE TABLE IF NOT EXISTS notice_recipients (
	notice TEXT NOT NULL,
	recipient TEXT NOT NULL,
	PRIMARY KEY (notice, recipient)
);
CREATE TABLE IF NOT EXISTS grants (
	id TEXT PRIMARY KEY,
	acting_for TEXT NOT NULL,
	scope TEXT NOT NULL,
	parent TEXT NOT NULL,
	generation INTEGER NOT NULL,
	issued_in TEXT NOT NULL,
	revoked_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_lineage (
	id TEXT PRIMARY KEY,
	parent TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_usage (
	id TEXT PRIMARY KEY,
	uses TEXT NOT NULL,
	updated_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_history (
	entry TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	author TEXT NOT NULL,
	subject TEXT NOT NULL,
	status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workspaces (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS members (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roles (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS role_permissions (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS member_roles (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS channels (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS channel_recipients (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS channel_agents (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_profiles (
	id TEXT PRIMARY KEY,
	row_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_hosts (
	agent TEXT PRIMARY KEY,
	host TEXT NOT NULL,
	set_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_params (
	param_key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	set_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rollback_orders (
	id TEXT PRIMARY KEY,
	target TEXT NOT NULL,
	ordered_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_settings (
	id TEXT PRIMARY KEY,
	background_mode TEXT NOT NULL,
	quit_policy TEXT NOT NULL,
	set_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS content_key_generations (
	principal TEXT PRIMARY KEY,
	published INTEGER NOT NULL,
	pending INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS content_key_wraps (
	principal TEXT NOT NULL,
	credential TEXT NOT NULL,
	wrap TEXT NOT NULL,
	PRIMARY KEY (principal, credential)
);
CREATE TABLE IF NOT EXISTS guardian_links (
	minor TEXT NOT NULL,
	guardian TEXT NOT NULL,
	PRIMARY KEY (minor, guardian)
);
CREATE TABLE IF NOT EXISTS minor_modes (
	minor TEXT PRIMARY KEY,
	mode TEXT NOT NULL,
	window_ms INTEGER NOT NULL,
	set_in TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conversation_opens (
	conversation TEXT PRIMARY KEY,
	open TEXT NOT NULL,
	commitment TEXT NOT NULL
);
`

// DB is the node-owned projection database. The applier handle (wr) is the
// only writable connection; Reader() hands out the query_only handle used for
// every read.
type DB struct {
	wr *sql.DB
	rd *sql.DB
}

// Open opens (creating if needed) the projection database in dir. The file
// must be mode 0600: an existing projection.db with any other mode is
// refused. The applier handle is the only writable connection; the reader
// handle runs with PRAGMA query_only=1.
func Open(dir string) (*DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, dbName)
	if fi, err := os.Stat(path); err == nil {
		if !fsperm.ModeIs(path, fi, 0600) {
			return nil, fmt.Errorf("%w: %s is mode %04o", ErrInsecureMode, dbName, fi.Mode().Perm())
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	wr, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	if _, err := wr.Exec(schema); err != nil {
		wr.Close()
		return nil, err
	}
	// A projection written before the tailnet id existed has the older devices table; the file is derived, so the
	// column is added and the next Apply refills it.
	var have int
	if err := wr.QueryRow("SELECT count(*) FROM pragma_table_info('devices') WHERE name = 'tailnet_id'").Scan(&have); err != nil {
		wr.Close()
		return nil, err
	}
	if have == 0 {
		if _, err := wr.Exec("ALTER TABLE devices ADD COLUMN tailnet_id TEXT NOT NULL DEFAULT ''"); err != nil {
			wr.Close()
			return nil, err
		}
	}
	if err := migrateAnnotationsKey(wr); err != nil {
		wr.Close()
		return nil, err
	}
	if err := migrateOwnerCardsKey(wr); err != nil {
		wr.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		wr.Close()
		return nil, err
	}
	rd, err := sql.Open("sqlite3", "file:"+path+"?_txlock=deferred")
	if err != nil {
		wr.Close()
		return nil, err
	}
	if _, err := rd.Exec("PRAGMA query_only=1"); err != nil {
		wr.Close()
		rd.Close()
		return nil, err
	}
	return &DB{wr: wr, rd: rd}, nil
}

// Reader returns the query_only connection used for every read. Any write
// through it fails.
func (db *DB) Reader() *sql.DB { return db.rd }

// Close closes both connections.
func (db *DB) Close() error {
	err := db.rd.Close()
	err2 := db.wr.Close()
	if err != nil {
		return err
	}
	return err2
}

// SetAuthorityMode moves the authority mode of set "A". Only local->ledger is
// allowed: the ratchet is one-way and any other transition is refused.
func (db *DB) SetAuthorityMode(set string, mode string) error {
	if set != "A" {
		return fmt.Errorf("%w: %q", ErrUnknownAuthoritySet, set)
	}
	var cur string
	err := db.rd.QueryRow("SELECT value FROM meta WHERE key = 'authority_mode_set_a'").Scan(&cur)
	if err == sql.ErrNoRows {
		cur = "local"
	} else if err != nil {
		return err
	}
	if cur == mode {
		return nil
	}
	if cur != "local" || mode != "ledger" {
		return fmt.Errorf("%w: %s -> %s", ErrAuthorityRatchet, cur, mode)
	}
	_, err = db.wr.Exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('authority_mode_set_a', 'ledger')")
	return err
}

// meta returns the stored meta value.
func (db *DB) meta(key string) (string, error) {
	var v string
	err := db.rd.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// setMeta stores a meta value on the applier handle.
func (db *DB) setMeta(tx *sql.Tx, key, value string) error {
	_, err := tx.Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", key, value)
	return err
}

// sqlQueryer is the read surface shared by *sql.DB and *sql.Tx.
type sqlQueryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// dumpTable returns the canonical dump of one table: rows in rowid order,
// fields tab separated, rows newline separated. Values are rendered without
// depending on the driver's Go type for each column.
func dumpTable(q sqlQueryer, table string) (string, error) {
	rows, err := q.Query("SELECT * FROM " + table + " ORDER BY rowid")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range ptrs {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return "", err
		}
		for i, v := range vals {
			if i > 0 {
				b.WriteByte('\t')
			}
			switch tv := v.(type) {
			case nil:
				b.WriteString("\x00")
			case []byte:
				b.Write(tv)
			case string:
				b.WriteString(tv)
			default:
				fmt.Fprint(&b, tv)
			}
		}
		b.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return b.String(), nil
}

// dumpAll returns the canonical dump of every derived table in tableOrder and
// the SHA-256 hex hash of that dump. meta is not part of the hash: it carries
// the hash itself.
func dumpAll(q sqlQueryer) (map[string]string, string, error) {
	dumps := map[string]string{}
	var b strings.Builder
	for _, t := range tableOrder {
		d, err := dumpTable(q, t)
		if err != nil {
			return nil, "", err
		}
		dumps[t] = d
		b.WriteString("table:")
		b.WriteString(t)
		b.WriteByte('\n')
		b.WriteString(d)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return dumps, hex.EncodeToString(sum[:]), nil
}

// ProjectionHash returns the SHA-256 hex hash of the canonical dump of every
// derived table in tableOrder. It is the hash three nodes compare to show they
// hold the same projection, and the value a rebuild from genesis is checked
// against. It is a function of the database, not a method on it: the database
// type keeps the surface the Gate 2 tests allow.
func ProjectionHash(db *DB) (string, error) {
	if db == nil || db.rd == nil {
		return "", ErrNoDatabase
	}
	_, hash, err := dumpAll(db.rd)
	return hash, err
}

// sortedKeys returns the keys of m in ascending order, so inserts (and the
// rowid order of the dump) never depend on map iteration order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// migrateAnnotationsKey moves a projection written with the older annotations
// key (entry, kind) to (entry, kind, subject) in place (G3-FX5): one node.replace
// can void several removals, one annotation per subject. The table is copied,
// the old one dropped and the copy renamed, all in one transaction.
func migrateAnnotationsKey(wr *sql.DB) error {
	var keyed int
	if err := wr.QueryRow("SELECT count(*) FROM pragma_table_info('annotations') WHERE name = 'subject' AND pk > 0").Scan(&keyed); err != nil {
		return err
	}
	if keyed > 0 {
		return nil
	}
	tx, err := wr.Begin()
	if err != nil {
		return err
	}
	for _, q := range []string{
		"CREATE TABLE annotations_fx5 (entry TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY (entry, kind, subject))",
		"INSERT INTO annotations_fx5(entry, kind, subject, reason) SELECT entry, kind, subject, reason FROM annotations ORDER BY rowid",
		"DROP TABLE annotations",
		"ALTER TABLE annotations_fx5 RENAME TO annotations",
	} {
		if _, err := tx.Exec(q); err != nil {
			tx.Rollback()
			return fmt.Errorf("projection: annotations key migration: %w", err)
		}
	}
	return tx.Commit()
}

// migrateOwnerCardsKey moves a projection written with the older owner_cards
// key (entry, kind) to (entry, kind, subject) in place (G3-FX5b): one entry can
// raise several cards of one kind, one per subject. The same pattern as
// migrateAnnotationsKey: copy, drop and rename in one transaction; a table
// already keyed by subject is left alone.
func migrateOwnerCardsKey(wr *sql.DB) error {
	var keyed int
	if err := wr.QueryRow("SELECT count(*) FROM pragma_table_info('owner_cards') WHERE name = 'subject' AND pk > 0").Scan(&keyed); err != nil {
		return err
	}
	if keyed > 0 {
		return nil
	}
	tx, err := wr.Begin()
	if err != nil {
		return err
	}
	for _, q := range []string{
		"CREATE TABLE owner_cards_fx5b (entry TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY (entry, kind, subject))",
		"INSERT INTO owner_cards_fx5b(entry, kind, subject) SELECT entry, kind, subject FROM owner_cards ORDER BY rowid",
		"DROP TABLE owner_cards",
		"ALTER TABLE owner_cards_fx5b RENAME TO owner_cards",
	} {
		if _, err := tx.Exec(q); err != nil {
			tx.Rollback()
			return fmt.Errorf("projection: owner_cards key migration: %w", err)
		}
	}
	return tx.Commit()
}
