package store

import (
	"database/sql"
	"errors"
	"time"
)

// Host secret purposes.
const (
	PurposeBootstrap = "bootstrap"
	PurposeRecovery  = "recovery"
)

// HostSecret is a single-use code printed on the host terminal (only its SHA-256 is stored).
type HostSecret struct {
	ID             string
	Purpose        string
	SecretHash     string
	TargetUserID   string
	CreatedAt      time.Time
	NotBefore      time.Time
	ExpiresAt      time.Time
	ConsumedAt     *time.Time
	Outcome        string
	FailedAttempts int
}

const hostSecretCols = `SELECT id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at, consumed_at, outcome, failed_attempts FROM host_secrets`

func (db *DB) scanHostSecret(row *sql.Row) *HostSecret {
	h := &HostSecret{}
	var target, outcome sql.NullString
	var c, nb, e int64
	var consumed sql.NullInt64
	err := row.Scan(&h.ID, &h.Purpose, &h.SecretHash, &target, &c, &nb, &e, &consumed, &outcome, &h.FailedAttempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	db.must(err)
	h.TargetUserID, h.Outcome = target.String, outcome.String
	h.CreatedAt, h.NotBefore, h.ExpiresAt = time.UnixMilli(c), time.UnixMilli(nb), time.UnixMilli(e)
	if consumed.Valid {
		t := time.UnixMilli(consumed.Int64)
		h.ConsumedAt = &t
	}
	return h
}

// IssueHostSecret supersedes every live secret of the purpose and stores a new one.
func (db *DB) IssueHostSecret(purpose, secretHash, target string, notBefore, expires time.Time) *HostSecret {
	db.flush()
	now := db.Now()
	// An expired, never-used code is burned; a still-valid one is superseded by the new code.
	db.exec(`UPDATE host_secrets SET consumed_at=?, outcome='burned' WHERE purpose=? AND consumed_at IS NULL AND expires_at <= ?`, now.UnixMilli(), purpose, now.UnixMilli())
	db.closeLive(purpose, "superseded", now)
	// created_at is the issue time in milliseconds. The caller reads its clock a moment before this write, so the
	// not-before time it passes can be a few milliseconds earlier than db.Now(); with millisecond storage that would
	// break CHECK (not_before >= created_at). created_at is therefore never stored after not_before.
	created := now
	if notBefore.Before(created) {
		created = notBefore
	}
	h := &HostSecret{ID: db.ID("hs"), Purpose: purpose, SecretHash: secretHash, TargetUserID: target, CreatedAt: created, NotBefore: notBefore, ExpiresAt: expires}
	db.exec(`INSERT INTO host_secrets(id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at) VALUES(?,?,?,?,?,?,?)`,
		h.ID, purpose, secretHash, nullIfEmpty(target), created.UnixMilli(), notBefore.UnixMilli(), expires.UnixMilli())
	return h
}

func (db *DB) closeLive(purpose, outcome string, now time.Time) int {
	n, _ := db.exec(`UPDATE host_secrets SET consumed_at=?, outcome=? WHERE purpose=? AND consumed_at IS NULL`, now.UnixMilli(), outcome, purpose).RowsAffected()
	return int(n)
}

// LiveHostSecret returns the unconsumed, unexpired secret of the purpose (there is at most one), or nil.
func (db *DB) LiveHostSecret(purpose string) *HostSecret {
	return db.scanHostSecret(db.queryRow(hostSecretCols+` WHERE purpose=? AND consumed_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1`, purpose, db.Now().UnixMilli()))
}

// ConsumeHostSecret marks a secret used.
func (db *DB) ConsumeHostSecret(id string) {
	db.exec(`UPDATE host_secrets SET consumed_at=?, outcome='used' WHERE id=? AND consumed_at IS NULL`, db.Now().UnixMilli(), id)
}

// RecordHostSecretFailure counts a wrong code against the live secret of the purpose. Wrong codes never destroy a
// live code: failed_attempts is an audited counter only, and the code stays usable until it is used, expires or is
// superseded on the host. With no live secret there is nothing to count against and nothing happens.
func (db *DB) RecordHostSecretFailure(purpose string) {
	if h := db.LiveHostSecret(purpose); h != nil {
		db.exec(`UPDATE host_secrets SET failed_attempts = failed_attempts + 1 WHERE id=?`, h.ID)
	}
}

// CancelHostSecrets cancels every live secret of the purpose; returns how many.
func (db *DB) CancelHostSecrets(purpose string) int {
	return db.closeLive(purpose, "canceled", db.Now())
}

// RevokePasskeysOf marks every live passkey of a user revoked; returns how many.
func (db *DB) RevokePasskeysOf(userID string) int {
	n, _ := db.exec(`UPDATE webauthn_credentials SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL`, db.Now().UnixMilli(), userID).RowsAffected()
	return int(n)
}

// PendingRecovery is the live break-glass recovery, or nil.
func (db *DB) PendingRecovery() *HostSecret { return db.LiveHostSecret(PurposeRecovery) }
