package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Authority sets and modes (migration 5). Set A (users, server_owner, webauthn_credentials, devices, invites) is
// written by the GUI while its mode is local, and only by the ledger's apply path once it is ledger. Set B is chat
// and workspace data and is not guarded in Gate 2. A set only ever moves local -> ledger.
const (
	AuthoritySetA   = "A"
	AuthoritySetB   = "B"
	AuthorityLocal  = "local"
	AuthorityLedger = "ledger"
)

// ErrAuthorityGuard: a write the authority triggers refused (a set A write outside the apply lock while A is
// ledger, a mode change outside the lock, or a mode leaving ledger).
var ErrAuthorityGuard = errors.New("store: refused by the authority guard")

// ErrApplyLockStale: apply_lock was not empty at open. The lock row is inserted and deleted in one transaction, so a
// crash cannot leave it behind; a row there means the file was edited. Open refuses and clears nothing.
var ErrApplyLockStale = errors.New("store: apply_lock is not empty at open")

// WithApplyLock runs f in one write transaction that holds the apply lock: the lock row is inserted first, f runs
// (its writes to set A tables pass the guard), pending changes are flushed, and the row is deleted before COMMIT.
// If f returns an error or panics the whole transaction rolls back (unlike Update, which commits what an erroring
// closure already wrote), the lock row included, and f's own error is returned unchanged. It shares the single
// writer connection with Update, so f must not call Update or WithApplyLock itself.
func (s *SQLite) WithApplyLock(f func(db *DB) error) (err error) {
	tx, err := s.w.BeginTx(context.Background(), nil)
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
	if _, err := tx.Exec("INSERT INTO apply_lock(id) VALUES (1)"); err != nil {
		return &TxError{err}
	}
	db := newDB(tx, true, s.now, s.seed)
	if ferr := f(db); ferr != nil {
		return ferr
	}
	db.flush()
	if _, err := tx.Exec("DELETE FROM apply_lock"); err != nil {
		return &TxError{err}
	}
	if err := tx.Commit(); err != nil {
		return &TxError{err}
	}
	committed = true
	return nil
}

func checkAuthoritySet(set string) error {
	if set != AuthoritySetA && set != AuthoritySetB {
		return fmt.Errorf("store: unknown authority set %q", set)
	}
	return nil
}

// AuthorityMode reports a set's mode inside this transaction.
func (db *DB) AuthorityMode(set string) (string, error) {
	if err := checkAuthoritySet(set); err != nil {
		return "", err
	}
	var mode string
	if err := db.tx.QueryRow("SELECT mode FROM authority_mode WHERE set_name = ?", set).Scan(&mode); err != nil {
		return "", fmt.Errorf("store: authority mode of set %s: %w", set, err)
	}
	return mode, nil
}

// SetAuthorityMode moves a set to mode through the same triggers as any other write: the A row changes only inside
// WithApplyLock, and no set leaves ledger. A refusal is returned wrapped in ErrAuthorityGuard.
func (db *DB) SetAuthorityMode(set, mode string) error {
	if err := checkAuthoritySet(set); err != nil {
		return err
	}
	if mode != AuthorityLocal && mode != AuthorityLedger {
		return fmt.Errorf("store: unknown authority mode %q", mode)
	}
	if _, err := db.tx.Exec("UPDATE authority_mode SET mode = ? WHERE set_name = ?", mode, set); err != nil {
		if strings.Contains(err.Error(), "authority") {
			return fmt.Errorf("%w: %v", ErrAuthorityGuard, err)
		}
		return fmt.Errorf("store: set authority mode: %w", err)
	}
	return nil
}

// AuthorityMode reports a set's current mode.
func (s *SQLite) AuthorityMode(set string) (mode string, err error) {
	err = s.View(func(db *DB) error { var e error; mode, e = db.AuthorityMode(set); return e })
	return mode, err
}

// SetAuthorityMode is SetAuthorityMode in its own transaction, with no apply lock: it moves set B, and is refused
// for set A (use db.SetAuthorityMode inside WithApplyLock for that).
func (s *SQLite) SetAuthorityMode(set, mode string) error {
	return s.Update(func(db *DB) error { return db.SetAuthorityMode(set, mode) })
}

// assertApplyLockEmpty is the open-time check: a non-empty apply_lock is refused and left as found.
func (s *SQLite) assertApplyLockEmpty() error {
	var n int
	if err := s.w.QueryRow("SELECT count(*) FROM apply_lock").Scan(&n); err != nil {
		return fmt.Errorf("store: reading apply_lock: %w", err)
	}
	if n != 0 {
		return fmt.Errorf("%w (%d rows)", ErrApplyLockStale, n)
	}
	return nil
}
