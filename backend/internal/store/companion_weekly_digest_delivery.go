package store

// Weekly digest delivery records. One scheduled delivery per (workspace, kid, Sunday week-end date), so a
// restart never posts the same automatic weekly digest twice. Manual "Post weekly digest now" deliveries
// are kept as history too.

var companionWeeklyDigestDeliveryDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_weekly_digest_deliveries(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		week_end TEXT NOT NULL,
		trigger TEXT NOT NULL,
		delivered_at TEXT NOT NULL,
		channel_ids TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT '')`,
	`CREATE UNIQUE INDEX IF NOT EXISTS ux_companion_weekly_digest_scheduled ON companion_weekly_digest_deliveries(workspace_id, kid_id, week_end) WHERE trigger='scheduled'`,
	`CREATE INDEX IF NOT EXISTS ix_companion_weekly_digest_kid ON companion_weekly_digest_deliveries(workspace_id, kid_id, id)`,
}

// CompanionWeeklyDigestDelivery is one posted weekly digest.
type CompanionWeeklyDigestDelivery struct {
	ID, WorkspaceID, KidID, WeekEnd, Trigger, DeliveredAt, ChannelIDs, Summary string
}

func (db *DB) ensureWeeklyDigestDeliveryTable() {
	db.EnsureCompanionTables()
	for _, q := range companionWeeklyDigestDeliveryDDL {
		db.exec(q)
	}
}

func (db *DB) weeklyDigestDeliveryTableExists() bool {
	return db.companionTablesExist() && db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_weekly_digest_deliveries'`) > 0
}

// CompanionScheduledWeeklyDigestDelivered reports whether the automatic weekly digest for this kid and
// Sunday week-end date was posted.
func (db *DB) CompanionScheduledWeeklyDigestDelivered(gid, kid, weekEnd string) bool {
	if !db.weeklyDigestDeliveryTableExists() {
		return false
	}
	return db.scalarInt(`SELECT count(*) FROM companion_weekly_digest_deliveries WHERE workspace_id=? AND kid_id=? AND week_end=? AND trigger='scheduled'`, gid, kid, weekEnd) > 0
}

// AddCompanionWeeklyDigestDelivery records a weekly delivery. It returns false when a scheduled delivery
// for the same kid and week already exists (the unique index refuses the duplicate).
func (db *DB) AddCompanionWeeklyDigestDelivery(d CompanionWeeklyDigestDelivery) bool {
	db.ensureWeeklyDigestDeliveryTable()
	if d.Trigger == "scheduled" && db.CompanionScheduledWeeklyDigestDelivered(d.WorkspaceID, d.KidID, d.WeekEnd) {
		return false
	}
	db.exec(`INSERT INTO companion_weekly_digest_deliveries(workspace_id, kid_id, week_end, trigger, delivered_at, channel_ids, summary) VALUES(?,?,?,?,?,?,?)`,
		d.WorkspaceID, d.KidID, d.WeekEnd, d.Trigger, d.DeliveredAt, d.ChannelIDs, d.Summary)
	return true
}

// CompanionWeeklyDigestDeliveriesForKid lists a kid's weekly deliveries, newest first.
func (db *DB) CompanionWeeklyDigestDeliveriesForKid(gid, kid string, limit int) []CompanionWeeklyDigestDelivery {
	if !db.weeklyDigestDeliveryTableExists() {
		return nil
	}
	rows := db.query(`SELECT workspace_id, kid_id, week_end, trigger, delivered_at, channel_ids, summary FROM companion_weekly_digest_deliveries WHERE workspace_id=? AND kid_id=? ORDER BY id DESC LIMIT ?`, gid, kid, limit)
	defer rows.Close()
	var out []CompanionWeeklyDigestDelivery
	for rows.Next() {
		var d CompanionWeeklyDigestDelivery
		db.must(rows.Scan(&d.WorkspaceID, &d.KidID, &d.WeekEnd, &d.Trigger, &d.DeliveredAt, &d.ChannelIDs, &d.Summary))
		out = append(out, d)
	}
	return out
}
