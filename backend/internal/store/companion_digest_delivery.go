package store

// Daily digest delivery records. One scheduled delivery per (workspace, kid, local date), so a restart
// never posts the same automatic digest twice. Manual "Post digest now" deliveries are kept as history too.

var companionDigestDeliveryDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_digest_deliveries(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		digest_date TEXT NOT NULL,
		trigger TEXT NOT NULL,
		delivered_at TEXT NOT NULL,
		channel_ids TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT '')`,
	`CREATE UNIQUE INDEX IF NOT EXISTS ux_companion_digest_scheduled ON companion_digest_deliveries(workspace_id, kid_id, digest_date) WHERE trigger='scheduled'`,
	`CREATE INDEX IF NOT EXISTS ix_companion_digest_kid ON companion_digest_deliveries(workspace_id, kid_id, id)`,
}

// CompanionDigestDelivery is one posted daily digest.
type CompanionDigestDelivery struct {
	ID, WorkspaceID, KidID, DigestDate, Trigger, DeliveredAt, ChannelIDs, Summary string
}

func (db *DB) ensureDigestDeliveryTable() {
	db.EnsureCompanionTables()
	for _, q := range companionDigestDeliveryDDL {
		db.exec(q)
	}
}

func (db *DB) digestDeliveryTableExists() bool {
	return db.companionTablesExist() && db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_digest_deliveries'`) > 0
}

// CompanionScheduledDigestDelivered reports whether the automatic digest for this kid and local date was posted.
func (db *DB) CompanionScheduledDigestDelivered(gid, kid, date string) bool {
	if !db.digestDeliveryTableExists() {
		return false
	}
	return db.scalarInt(`SELECT count(*) FROM companion_digest_deliveries WHERE workspace_id=? AND kid_id=? AND digest_date=? AND trigger='scheduled'`, gid, kid, date) > 0
}

// AddCompanionDigestDelivery records a delivery. It returns false when a scheduled delivery for the same
// kid and date already exists (the unique index refuses the duplicate).
func (db *DB) AddCompanionDigestDelivery(d CompanionDigestDelivery) bool {
	db.ensureDigestDeliveryTable()
	if d.Trigger == "scheduled" && db.CompanionScheduledDigestDelivered(d.WorkspaceID, d.KidID, d.DigestDate) {
		return false
	}
	db.exec(`INSERT INTO companion_digest_deliveries(workspace_id, kid_id, digest_date, trigger, delivered_at, channel_ids, summary) VALUES(?,?,?,?,?,?,?)`,
		d.WorkspaceID, d.KidID, d.DigestDate, d.Trigger, d.DeliveredAt, d.ChannelIDs, d.Summary)
	return true
}

// CompanionDigestDeliveriesForKid lists a kid's deliveries, newest first.
func (db *DB) CompanionDigestDeliveriesForKid(gid, kid string, limit int) []CompanionDigestDelivery {
	if !db.digestDeliveryTableExists() {
		return nil
	}
	rows := db.query(`SELECT workspace_id, kid_id, digest_date, trigger, delivered_at, channel_ids, summary FROM companion_digest_deliveries WHERE workspace_id=? AND kid_id=? ORDER BY id DESC LIMIT ?`, gid, kid, limit)
	defer rows.Close()
	var out []CompanionDigestDelivery
	for rows.Next() {
		var d CompanionDigestDelivery
		db.must(rows.Scan(&d.WorkspaceID, &d.KidID, &d.DigestDate, &d.Trigger, &d.DeliveredAt, &d.ChannelIDs, &d.Summary))
		out = append(out, d)
	}
	return out
}

// CompanionPlanKids lists every (workspace, kid) pair that has a saved companion plan.
func (db *DB) CompanionPlanKids() [][2]string {
	if !db.companionTablesExist() {
		return nil
	}
	rows := db.query(`SELECT DISTINCT workspace_id, kid_id FROM companion_plans ORDER BY workspace_id, kid_id`)
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var a, b string
		db.must(rows.Scan(&a, &b))
		out = append(out, [2]string{a, b})
	}
	return out
}

// CompanionHeartbeatCompanions lists companion ids that sent a heartbeat for a Kid.
func (db *DB) CompanionHeartbeatCompanions(kid string) []string {
	if !db.companionTablesExist() {
		return nil
	}
	return scanStr(db.query(`SELECT companion_id FROM companion_heartbeats WHERE kid_id=?`, kid))
}
