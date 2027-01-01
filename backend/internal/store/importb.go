package store

// Set B import (G3-53, plan 1F item 6): the one-way move of the Gate 1/2 chat and workspace tables from the GUI
// database to the node, and the GUI half that follows it.
//
//   - ExportSetB takes a VACUUM INTO backup of the database and digests the set B rows from that consistent copy, in
//     the same canonical form as the set A export. The node's import.set_b entry pins DigestSHA256.
//   - ImportSetBDone runs inside WithApplyLock in one transaction: it verifies the digest against a fresh export of
//     the current rows, records the fold position the node confirmed the import at, sets authority_mode B to ledger
//     (the ratchet; the meta-row trigger refuses any transition out), runs migration 7 (the set B tables and the
//     users mirror are dropped, the tables that stay are rebuilt without foreign keys into them, and messages become
//     a read-only local archive) and records schema_migrations version 7. A VACUUM after the transaction reclaims
//     the freed pages.
//
// Nothing here migrates a message into a conversation log and no conversation log is created: pre-Gate-3 messages
// stay in the GUI database as a read-only archive and new messages exist only in encrypted conversation logs.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
)

// setBImportPosKey is the meta key holding the fold position the node confirmed the set B import at.
const setBImportPosKey = "setb_import_pos"

// ExportSetB writes a VACUUM INTO backup of the database to dst and digests the set B rows from that consistent
// copy. dst must not exist. The returned Snapshot is what the node's import.set_b entry must pin.
func (s *SQLite) ExportSetB(dst string) (Snapshot, error) {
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
	snap, err := exportSetBRows(b)
	if err != nil {
		return Snapshot{}, err
	}
	return snap, os.Chmod(dst, 0o600)
}

// ImportSetBDone performs the set B import in one transaction under the apply lock. It refuses unless the digest
// matches a fresh export of the current rows and set B is still local. On success set B is on the ledger, the fold
// position is recorded, migration 7 has run (the set B tables and the mirror are gone, the tables that stay are
// rebuilt without foreign keys into them, messages are a read-only archive) and schema_migrations records version 7.
func (s *SQLite) ImportSetBDone(snapshotDigest string, pos uint64) error {
	if !isLowerHex(snapshotDigest, 64) {
		return fmt.Errorf("%w: got %q", ErrSetBInvalidDigest, snapshotDigest)
	}
	// The table drops and rebuilds of migration 7 must not run ON DELETE actions into tables that stay, so foreign key
	// enforcement is off for this one transaction (the pragma is a no-op inside a transaction, and the writer is a
	// single connection). ApplyMigrationV7 ends with PRAGMA foreign_key_check, so nothing is left unchecked.
	if _, err := s.w.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("store: set B import: %w", err)
	}
	defer func() { _, _ = s.w.Exec(`PRAGMA foreign_keys = ON`) }()
	err := s.WithApplyLock(func(db *DB) error {
		mode, err := db.AuthorityMode(AuthoritySetB)
		if err != nil {
			return err
		}
		if mode != AuthorityLocal {
			return fmt.Errorf("%w: authority mode of set B is %q", ErrSetBAlreadyLedger, mode)
		}
		fresh, err := exportSetBRows(db.tx)
		if err != nil {
			return err
		}
		if fresh.DigestSHA256 != snapshotDigest {
			return fmt.Errorf("%w: snapshot %s, current rows %s", ErrSetBDigestMismatch, snapshotDigest, fresh.DigestSHA256)
		}
		if _, err := db.tx.Exec(`UPDATE authority_mode SET mode = 'ledger' WHERE set_name = 'B' AND mode <> 'ledger'`); err != nil {
			return err
		}
		var rows int
		if err := db.tx.QueryRow(`SELECT count(*) FROM authority_mode WHERE set_name = 'B'`).Scan(&rows); err != nil {
			return err
		}
		if rows == 0 {
			if _, err := db.tx.Exec(`INSERT INTO authority_mode(set_name, mode) VALUES ('B', 'ledger')`); err != nil {
				return err
			}
		}
		if _, err := db.tx.Exec(`INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			setBImportPosKey, strconv.FormatUint(pos, 10)); err != nil {
			return err
		}
		if err := ApplyMigrationV7(context.Background(), db.tx); err != nil {
			return err
		}
		var have int
		if err := db.tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = ?`, MigrateV7Version).Scan(&have); err != nil {
			return err
		}
		if have == 0 {
			if _, err := db.tx.Exec(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(?,?,?,?,?)`,
				MigrateV7Version, setBMarkerName, setBMarkerSHA(), AppVersion, s.now().UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if _, err := s.w.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("store: set B import: vacuum: %w", err)
	}
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// SetBImportPos is the fold position the node confirmed the set B import at; 0 when the import has not run.
func (s *SQLite) SetBImportPos() (uint64, error) {
	var pos uint64
	err := s.View(func(db *DB) error {
		var e error
		pos, e = db.setBImportPos()
		return e
	})
	return pos, err
}

func (db *DB) setBImportPos() (uint64, error) {
	var v string
	err := db.tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, setBImportPosKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(v, 10, 64)
}

// SetBImported reports whether set B is on the ledger and migration 7 has run.
func (s *SQLite) SetBImported() (bool, error) {
	var ok bool
	err := s.View(func(db *DB) error {
		mode, err := db.AuthorityMode(AuthoritySetB)
		if err != nil {
			return err
		}
		var n int
		if err := db.tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = ?`, MigrateV7Version).Scan(&n); err != nil {
			return err
		}
		ok = mode == AuthorityLedger && n > 0
		return nil
	})
	return ok, err
}

// exportSetBRows digests the set B tables of q into a Snapshot.
func exportSetBRows(q queryer) (Snapshot, error) {
	rows := make(map[string][]string, len(setBImportTables))
	counts := make(map[string]int, len(setBImportTables))
	h := sha256.New()
	for _, t := range setBImportTables {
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
