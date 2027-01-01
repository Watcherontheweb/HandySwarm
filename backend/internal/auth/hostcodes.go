package auth

import (
	"errors"
	"fmt"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// Host codes (docs/specs/relational-schema.md section 5): single-use 256-bit secrets minted only by host commands
// (`skein-shim bootstrap-owner`, `skein-shim recover-owner`), shown once, stored as SHA-256. These functions are the
// shared logic for the CLI and the tests; they never print or log the code.

const (
	BootstrapTTL      = 15 * time.Minute // a setup code's life
	RecoveryWindow    = 15 * time.Minute // default life of a recovery code
	MaxRecoveryWindow = 24 * time.Hour   // production bound on the recovery window
)

// HostActor is the audit actor for host commands (not an account).
const HostActor = "host"

func hostAudit(db *store.DB, gid, action, target, detail string) {
	db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: gid, ActorID: HostActor, Action: action, Target: target, Detail: detail, Outcome: "allowed", CreatedAt: db.NowISO()})
}

// IssueBootstrapCode mints the first-run owner setup code. It refuses once a server owner or any person exists.
func IssueBootstrapCode(st store.Store, now func() time.Time, ttl time.Duration) (code string, expires time.Time, err error) {
	if ttl < time.Minute || ttl > time.Hour {
		return "", time.Time{}, errors.New("the setup code's lifetime must be between 1m and 1h")
	}
	code = Token()
	err = st.Update(func(db *store.DB) error {
		if db.ServerOwner() != "" || db.HumanCount() > 0 {
			return errors.New("this server already has an owner; use the HandySwarm recovery command if the owner is locked out")
		}
		t := now()
		expires = t.Add(ttl)
		db.IssueHostSecret(store.PurposeBootstrap, HashToken(code), "", t, expires) // supersedes any earlier code
		hostAudit(db, "", "bootstrap.secret_issued", "setup code", "Single-use setup code issued on the host, expires "+db.ISO(expires))
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

// StartRecovery begins a break-glass owner recovery in one transaction: every session is revoked, the event is
// audited in every workspace (adults see a banner), and the code works at once until the window ends. There is no
// waiting period and no cancel window: a pending recovery simply works until it is used or its window ends.
func StartRecovery(st store.Store, now func() time.Time, window time.Duration) (code string, opens, expires time.Time, revoked int, err error) {
	if window < time.Minute || window > MaxRecoveryWindow {
		return "", time.Time{}, time.Time{}, 0, errors.New("bad recovery window")
	}
	code = Token()
	err = st.Update(func(db *store.DB) error {
		u := db.User(db.ServerOwner())
		if u == nil {
			return errors.New("this server has no owner yet; use the HandySwarm owner setup command")
		}
		if u.AccountType != model.Human || u.IsMinor {
			return errors.New("the recorded server owner is not an adult person; refusing")
		}
		t := now()
		opens, expires = t, t.Add(window) // the code works at once: not before the moment it was issued
		revoked = db.RevokeAllSessions()
		db.IssueHostSecret(store.PurposeRecovery, HashToken(code), u.ID, opens, expires) // supersedes any earlier one
		detail := fmt.Sprintf("Break-glass owner recovery started on the host: %d sessions signed out; the code works now until %s", revoked, db.ISO(expires))
		hostAudit(db, "", "recovery.secret_issued", u.DisplayName, detail)
		for _, gid := range db.GuildIDs() {
			hostAudit(db, gid, "recovery.secret_issued", u.DisplayName, detail)
		}
		return nil
	})
	if err != nil {
		return "", time.Time{}, time.Time{}, 0, err
	}
	return code, opens, expires, revoked, nil
}
