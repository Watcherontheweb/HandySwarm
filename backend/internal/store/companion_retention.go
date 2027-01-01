package store

import (
	"encoding/json"
	"time"
)

// Companion retention (spec: default 30 days raw detail, digests kept 1 year).
// Retention ARCHIVES rows (archived=1) and never deletes them.

const (
	CompanionDefaultRetainDays = 30
	CompanionDigestDays        = 365
)

// EnsureCompanionRetention adds the archive flag and the per-Kid retention settings table.
func (db *DB) EnsureCompanionRetention() {
	db.EnsureCompanionTables()
	if db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_activity') WHERE name='archived'`) == 0 {
		db.exec(`ALTER TABLE companion_activity ADD COLUMN archived INTEGER NOT NULL DEFAULT 0`)
	}
	if db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_activity') WHERE name='archived_at'`) == 0 {
		db.exec(`ALTER TABLE companion_activity ADD COLUMN archived_at TEXT`)
	}
	db.exec(`CREATE TABLE IF NOT EXISTS companion_retention(
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		retain_days INTEGER NOT NULL DEFAULT 30,
		cleared_through_seq_at TEXT,
		updated_at TEXT NOT NULL,
		updated_by TEXT NOT NULL,
		PRIMARY KEY(workspace_id, kid_id))`)
	if db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_retention'`) > 0 {
		if db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_retention') WHERE name='child_notice'`) == 0 {
			db.exec(`ALTER TABLE companion_retention ADD COLUMN child_notice INTEGER`)
		}
		if db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_retention') WHERE name='clear_before_utc'`) == 0 {
			db.exec(`ALTER TABLE companion_retention ADD COLUMN clear_before_utc TEXT`)
		}
	}
}

type CompanionRetention struct {
	RetainDays int
	UpdatedAt  string
	ClearedAt  string
	// ChildNotice is the parent's choice for the monitoring notice on the child's computer (nil = default on).
	ChildNotice *bool
	// ClearBeforeUTC is when the parent last cleared activity reports from view (sent to the child's computer).
	ClearBeforeUTC string
}

func (db *DB) CompanionRetentionFor(gid, kid string) CompanionRetention {
	out := CompanionRetention{RetainDays: CompanionDefaultRetainDays}
	if !db.companionTablesExist() || db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_retention'`) == 0 {
		return out
	}
	db.EnsureCompanionRetention()
	rows := db.query(`SELECT retain_days, updated_at, COALESCE(cleared_through_seq_at,''), child_notice, COALESCE(clear_before_utc,'') FROM companion_retention WHERE workspace_id=? AND kid_id=?`, gid, kid)
	defer rows.Close()
	if rows.Next() {
		var notice *int
		_ = rows.Scan(&out.RetainDays, &out.UpdatedAt, &out.ClearedAt, &notice, &out.ClearBeforeUTC)
		if notice != nil {
			v := *notice != 0
			out.ChildNotice = &v
		}
	}
	if out.RetainDays <= 0 {
		out.RetainDays = CompanionDefaultRetainDays
	}
	return out
}

func (db *DB) SetCompanionRetainDays(gid, kid string, days int, by, now string) {
	db.EnsureCompanionRetention()
	db.exec(`INSERT INTO companion_retention(workspace_id, kid_id, retain_days, updated_at, updated_by) VALUES(?,?,?,?,?)
		ON CONFLICT(workspace_id, kid_id) DO UPDATE SET retain_days=excluded.retain_days, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, gid, kid, days, now, by)
}

func (db *DB) MarkCompanionCleared(gid, kid, by, now string) {
	db.EnsureCompanionRetention()
	db.exec(`INSERT INTO companion_retention(workspace_id, kid_id, retain_days, cleared_through_seq_at, updated_at, updated_by) VALUES(?,?,?,?,?,?)
		ON CONFLICT(workspace_id, kid_id) DO UPDATE SET cleared_through_seq_at=excluded.cleared_through_seq_at, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, gid, kid, CompanionDefaultRetainDays, now, now, by)
}

func companionRecordTime(rec, received string) time.Time {
	var r struct {
		StartUTC string `json:"start_utc"`
	}
	_ = json.Unmarshal([]byte(rec), &r)
	for _, ts := range []string{r.StartUTC, received} {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ArchiveCompanionActivityOlderThan marks (never deletes) unarchived rows older than the cutoff.
func (db *DB) ArchiveCompanionActivityOlderThan(kid string, cutoff, now time.Time) int {
	db.EnsureCompanionRetention()
	type row struct {
		cid string
		seq int64
	}
	var todo []row
	rows := db.query(`SELECT companion_id, seq, record_json, received_at FROM companion_activity WHERE kid_id=? AND archived=0`, kid)
	for rows.Next() {
		var cid, rec, rcv string
		var seq int64
		if rows.Scan(&cid, &seq, &rec, &rcv) == nil {
			if t := companionRecordTime(rec, rcv); !t.IsZero() && t.Before(cutoff) {
				todo = append(todo, row{cid, seq})
			}
		}
	}
	rows.Close()
	for _, r := range todo {
		db.exec(`UPDATE companion_activity SET archived=1, archived_at=? WHERE companion_id=? AND seq=?`, now.UTC().Format(time.RFC3339), r.cid, r.seq)
	}
	return len(todo)
}

// ArchiveAllCompanionActivity marks every currently visible row for the Kid as archived (clear from view).
func (db *DB) ArchiveAllCompanionActivity(kid, now string) int {
	db.EnsureCompanionRetention()
	n := int(db.scalarInt(`SELECT count(*) FROM companion_activity WHERE kid_id=? AND archived=0`, kid))
	db.exec(`UPDATE companion_activity SET archived=1, archived_at=? WHERE kid_id=? AND archived=0`, now, kid)
	return n
}

// CompanionActivityCounts returns visible and archived row counts.
func (db *DB) CompanionActivityCounts(kid string) (visible, archived int) {
	if !db.companionTablesExist() {
		return 0, 0
	}
	if db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_activity') WHERE name='archived'`) == 0 {
		return int(db.scalarInt(`SELECT count(*) FROM companion_activity WHERE kid_id=?`, kid)), 0
	}
	visible = int(db.scalarInt(`SELECT count(*) FROM companion_activity WHERE kid_id=? AND archived=0`, kid))
	archived = int(db.scalarInt(`SELECT count(*) FROM companion_activity WHERE kid_id=? AND archived=1`, kid))
	return
}

func (db *DB) companionActivityRows(kid string, digest bool, now time.Time) []json.RawMessage {
	if !db.companionTablesExist() {
		return nil
	}
	hasArch := db.scalarInt(`SELECT count(*) FROM pragma_table_info('companion_activity') WHERE name='archived'`) > 0
	q := `SELECT record_json, received_at, 0 FROM companion_activity WHERE kid_id=? ORDER BY received_at, seq`
	if hasArch {
		q = `SELECT record_json, received_at, archived FROM companion_activity WHERE kid_id=? ORDER BY received_at, seq`
	}
	rows := db.query(q, kid)
	defer rows.Close()
	var out []json.RawMessage
	cut := now.AddDate(0, 0, -CompanionDigestDays)
	for rows.Next() {
		var rec, rcv string
		var arch int
		if rows.Scan(&rec, &rcv, &arch) != nil {
			continue
		}
		if arch == 1 {
			if !digest {
				continue
			}
			if t := companionRecordTime(rec, rcv); t.IsZero() || t.Before(cut) {
				continue
			}
		}
		out = append(out, json.RawMessage(rec))
	}
	return out
}

// CompanionActivityVisibleForKid returns raw activity still in the parent report (not archived).
func (db *DB) CompanionActivityVisibleForKid(kid string) []json.RawMessage {
	return db.companionActivityRows(kid, false, time.Now())
}

// CompanionActivityForDigest returns raw activity for digests: visible rows plus archived rows
// whose time is within the 1-year digest window.
func (db *DB) CompanionActivityForDigest(kid string) []json.RawMessage {
	return db.companionActivityRows(kid, true, time.Now())
}

// SetCompanionChildNotice saves whether the monitoring notice is shown on the child's computer.
func (db *DB) SetCompanionChildNotice(gid, kid string, on bool, by, now string) {
	db.EnsureCompanionRetention()
	v := 0
	if on {
		v = 1
	}
	db.exec(`INSERT INTO companion_retention(workspace_id, kid_id, retain_days, child_notice, updated_at, updated_by) VALUES(?,?,?,?,?,?)
		ON CONFLICT(workspace_id, kid_id) DO UPDATE SET child_notice=excluded.child_notice, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, gid, kid, CompanionDefaultRetainDays, v, now, by)
}

// SetCompanionClearBefore records when the parent cleared activity reports from view.
func (db *DB) SetCompanionClearBefore(gid, kid, clearBefore, by, now string) {
	db.EnsureCompanionRetention()
	db.exec(`INSERT INTO companion_retention(workspace_id, kid_id, retain_days, clear_before_utc, updated_at, updated_by) VALUES(?,?,?,?,?,?)
		ON CONFLICT(workspace_id, kid_id) DO UPDATE SET clear_before_utc=excluded.clear_before_utc`, gid, kid, CompanionDefaultRetainDays, clearBefore, now, by)
}

// ArchiveCompanionActivityThrough marks (never deletes) unarchived rows that started at or before cutoff.
// Used for records that reach the hub after the parent cleared reports from view.
func (db *DB) ArchiveCompanionActivityThrough(kid string, cutoff, now time.Time) int {
	db.EnsureCompanionRetention()
	type row struct {
		cid string
		seq int64
	}
	var todo []row
	rows := db.query(`SELECT companion_id, seq, record_json, received_at FROM companion_activity WHERE kid_id=? AND archived=0`, kid)
	for rows.Next() {
		var cid, rec, rcv string
		var seq int64
		if rows.Scan(&cid, &seq, &rec, &rcv) == nil {
			if t := companionRecordTime(rec, rcv); !t.IsZero() && !t.After(cutoff) {
				todo = append(todo, row{cid, seq})
			}
		}
	}
	rows.Close()
	for _, r := range todo {
		db.exec(`UPDATE companion_activity SET archived=1, archived_at=? WHERE companion_id=? AND seq=?`, now.UTC().Format(time.RFC3339), r.cid, r.seq)
	}
	return len(todo)
}
