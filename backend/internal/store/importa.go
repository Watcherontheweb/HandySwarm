package store

// Set A import (plan 3.9, G2-38): the one-way move of the Gate 1 table set A (users, server_owner,
// webauthn_credentials, devices, invites) from the local GUI database to the node ledger.
//
//   - ExportSetA takes a VACUUM INTO backup of the database and digests the set A rows from that consistent copy.
//     The canonical form is each row as sorted canonical JSON (the same approach as internal/node/canon, copied here
//     as a small subset so no new dependency is added), rows sorted within each table, tables in a fixed order.
//   - ImportSetADone runs inside WithApplyLock in one transaction: it verifies the digest against a fresh export of
//     the current rows, sets authority_mode A to ledger (the ratchet), empties and drops the credential table (the
//     argon2id passphrase hashes), drops webauthn_credentials and invites, keeps users, server_owner and devices as
//     the mirror, and records schema_migrations version 6 ("set A ledger") with its recorded hash. A VACUUM after the
//     transaction reclaims the freed pages so no passphrase hash survives anywhere in the file.
//
// Accounts imported without a node credential stay unclaimed: they can only get a passkey through an owner-issued
// onboarding offer, never by their old passphrase.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
)

// setAImportTables are the Gate 1 tables of set A, in the fixed order the digest uses. (Named apart from the
// setATables of migrate_v5.go, which the authority-mode migration owns.)
var setAImportTables = []string{"users", "server_owner", "webauthn_credentials", "devices", "invites"}

// setADropTables are the tables the import removes from the GUI database: the passphrase credentials (emptied and
// dropped) and the webauthn credentials and invites that move to the node ledger.
var setADropTables = []string{"credentials", "webauthn_credentials", "invites"}

// setAKeepTables are the tables the import keeps as the read-only mirror.
var setAKeepTables = []string{"users", "server_owner", "devices"}

var (
	// ErrSetAAlreadyLedger: set A is already on the ledger; the import is a one-way ratchet and runs once.
	ErrSetAAlreadyLedger = errors.New("store: set A is already on the ledger")
	// ErrSetADigestMismatch: the snapshot digest does not match a fresh export of the current rows; nothing changed.
	ErrSetADigestMismatch = errors.New("store: set A snapshot digest does not match the current rows")
	// ErrSetAInvalidDigest: the digest is not 64 lowercase hex characters.
	ErrSetAInvalidDigest = errors.New("store: set A digest must be 64 lowercase hex characters")
)

// Snapshot is the canonical export of set A: every row of every set A table as sorted canonical JSON, the row
// counts, and the SHA-256 over all of it. The node's import entry pins DigestSHA256.
type Snapshot struct {
	CanonicalRows map[string][]string `json:"canonical_rows"`
	RowCounts     map[string]int      `json:"row_counts"`
	DigestSHA256  string              `json:"digest_sha256"`
}

// ExportSetA writes a VACUUM INTO backup of the database to dst and digests the set A rows from that consistent
// copy. dst must not exist. The returned Snapshot is what the node's import entry must pin.
func (s *SQLite) ExportSetA(dst string) (Snapshot, error) {
	conn, err := s.w.Conn(context.Background())
	if err != nil {
		return Snapshot{}, err
	}
	defer conn.Close()
	if _, err := backupConn(context.Background(), conn, dst); err != nil {
		return Snapshot{}, err
	}
	b, err := sql.Open("sqlite3", "file:"+dst+"?_pragma=query_only(1)&_txlock=deferred")
	if err != nil {
		return Snapshot{}, err
	}
	defer b.Close()
	snap, err := exportSetARows(b)
	if err != nil {
		return Snapshot{}, err
	}
	return snap, os.Chmod(dst, 0o600)
}

// ImportSetADone performs the import in one transaction under the apply lock. It refuses unless the digest matches a
// fresh export of the current rows and set A is still local. On success set A is on the ledger, the credential,
// webauthn_credentials and invites tables are gone, users, server_owner and devices remain as the mirror, and
// schema_migrations records version 6.
func (s *SQLite) ImportSetADone(snapshotDigest string) error {
	if !isLowerHex(snapshotDigest, 64) {
		return fmt.Errorf("%w: got %q", ErrSetAInvalidDigest, snapshotDigest)
	}
	err := s.WithApplyLock(func(db *DB) error {
		var mode string
		err := db.tx.QueryRow(`SELECT mode FROM authority_mode WHERE set_name = 'A'`).Scan(&mode)
		if errors.Is(err, sql.ErrNoRows) {
			mode = "local"
		} else if err != nil {
			return err
		}
		if mode != "local" {
			return fmt.Errorf("%w: authority mode of set A is %q", ErrSetAAlreadyLedger, mode)
		}
		fresh, err := exportSetARows(db.tx)
		if err != nil {
			return err
		}
		if fresh.DigestSHA256 != snapshotDigest {
			return fmt.Errorf("%w: snapshot %s, current rows %s", ErrSetADigestMismatch, snapshotDigest, fresh.DigestSHA256)
		}
		if _, err := db.tx.Exec(`UPDATE authority_mode SET mode = 'ledger' WHERE set_name = 'A' AND mode <> 'ledger'`); err != nil {
			return err
		}
		var rows int
		if err := db.tx.QueryRow(`SELECT count(*) FROM authority_mode WHERE set_name = 'A'`).Scan(&rows); err != nil {
			return err
		}
		if rows == 0 {
			if _, err := db.tx.Exec(`INSERT INTO authority_mode(set_name, mode) VALUES ('A', 'ledger')`); err != nil {
				return err
			}
		}
		for _, t := range setADropTables {
			if _, err := db.tx.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
				return fmt.Errorf("store: set A import: drop %s: %w", t, err)
			}
		}
		// The marker, and what comes after it: a database imported at version 5 is brought to the newest schema in the
		// same transaction (a fresh database already has them all, so the ledger already records them).
		for _, m := range migrations[setAMarkerVersion-1:] {
			var have int
			if err := db.tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&have); err != nil {
				return err
			}
			if have > 0 {
				continue
			}
			if m.version > setAMarkerVersion {
				if err := applyMigration(context.Background(), db.tx, m); err != nil {
					return err
				}
			}
			if _, err := db.tx.Exec(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(?,?,?,?,?)`,
				m.version, m.name, m.sha(), AppVersion, s.now().UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Reclaim the freed pages so no passphrase hash survives anywhere in the file.
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if _, err := s.w.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("store: set A import: vacuum: %w", err)
	}
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// exportSetARows digests the set A tables of q into a Snapshot.
func exportSetARows(q queryer) (Snapshot, error) {
	rows := make(map[string][]string, len(setAImportTables))
	counts := make(map[string]int, len(setAImportTables))
	h := sha256.New()
	for _, t := range setAImportTables {
		canonical, err := canonicalSetARows(q, t)
		if err != nil {
			return Snapshot{}, err
		}
		sort.Strings(canonical)
		rows[t] = canonical
		counts[t] = len(canonical)
		fmt.Fprintf(h, "table:%s\n", t)
		for _, r := range canonical {
			fmt.Fprintf(h, "%d:%s\n", len(r), r)
		}
	}
	return Snapshot{CanonicalRows: rows, RowCounts: counts, DigestSHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// canonicalSetARows returns every row of t as sorted canonical JSON.
func canonicalSetARows(q queryer, t string) ([]string, error) {
	rows, err := q.QueryContext(context.Background(), `SELECT * FROM `+t)
	if err != nil {
		return nil, fmt.Errorf("store: set A export: %s: %w", t, err)
	}
	cols, err := rows.Columns()
	if err != nil {
		rows.Close()
		return nil, err
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			rows.Close()
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			m[c] = canonicalSetValue(vals[i])
		}
		b, err := json.Marshal(m) // encoding/json sorts map keys, so this is the canonical form
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, string(b))
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// canonicalSetValue renders one driver value as a JSON-safe value: bytes become their string, every other type is
// passed through (encoding/json handles the rest deterministically).
func canonicalSetValue(v any) any {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return v
}

// isLowerHex reports whether s is exactly n lowercase hex characters.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SetAKeepList is the fixed list of tables the set A import keeps as the mirror (exported for the host command's
// guidance and tests).
func SetAKeepList() []string { return append([]string{}, setAKeepTables...) }

// SetADropList is the fixed list of tables the set A import removes (exported for the host command's guidance and
// tests).
func SetADropList() []string { return append([]string{}, setADropTables...) }
