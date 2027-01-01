package store

import (
	"database/sql"
	"encoding/json"
)

// Kids' Parental Control Companion tables (Phase 2).
//
// Additive tables created on first use (like the chat overlay tables), so existing installs pick them up without a
// schema migration and the hashed migration ledger is untouched.

var companionDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_hub_key(
		id INTEGER PRIMARY KEY CHECK (id = 1),
		private_key TEXT NOT NULL,
		public_key TEXT NOT NULL,
		created_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS companion_pair_offers(
		code_hash TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		created_by TEXT NOT NULL,
		created_at TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS companion_devices(
		id TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		guardian_id TEXT NOT NULL,
		public_key TEXT NOT NULL,
		os TEXT NOT NULL DEFAULT '',
		hostname TEXT NOT NULL DEFAULT '',
		counter INTEGER NOT NULL DEFAULT 0,
		paired_at TEXT NOT NULL,
		last_seen TEXT,
		revoked INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_devices_kid ON companion_devices(workspace_id, kid_id)`,
	`CREATE TABLE IF NOT EXISTS companion_plans(
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		policy_version INTEGER NOT NULL,
		tier TEXT NOT NULL,
		plan_json TEXT NOT NULL,
		author_id TEXT NOT NULL,
		approved_by TEXT NOT NULL,
		created_at TEXT NOT NULL,
		PRIMARY KEY(workspace_id, kid_id, policy_version))`,
	`CREATE TABLE IF NOT EXISTS companion_ledger(
		companion_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		seq INTEGER NOT NULL,
		entry_json TEXT NOT NULL,
		received_at TEXT NOT NULL,
		PRIMARY KEY(companion_id, seq))`,
	`CREATE TABLE IF NOT EXISTS companion_activity(
		companion_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		seq INTEGER NOT NULL,
		record_json TEXT NOT NULL,
		received_at TEXT NOT NULL,
		PRIMARY KEY(companion_id, seq))`,
	`CREATE TABLE IF NOT EXISTS companion_events(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		companion_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		event_json TEXT NOT NULL,
		received_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS companion_heartbeats(
		companion_id TEXT PRIMARY KEY,
		kid_id TEXT NOT NULL,
		heartbeat_json TEXT NOT NULL,
		received_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS companion_time_requests(
		id TEXT PRIMARY KEY,
		companion_id TEXT NOT NULL,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		request_id TEXT NOT NULL,
		approval_id TEXT NOT NULL,
		message_id TEXT NOT NULL DEFAULT '',
		channel_id TEXT NOT NULL DEFAULT '',
		minutes INTEGER NOT NULL,
		reason TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		decision_seq INTEGER NOT NULL DEFAULT 0,
		grant_json TEXT)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_time_requests_approval ON companion_time_requests(approval_id)`,
	`CREATE TABLE IF NOT EXISTS companion_decision_seq(
		id INTEGER PRIMARY KEY CHECK (id = 1),
		seq INTEGER NOT NULL)`,
}

// EnsureCompanionTables creates the companion tables (write transactions only).
func (db *DB) EnsureCompanionTables() {
	for _, q := range companionDDL {
		db.exec(q)
	}
}

func (db *DB) companionTablesExist() bool {
	return db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_devices'`) > 0
}

func scanStr(rows *sql.Rows) []string {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// CompanionHubKey returns the stored hub signing keypair (base64), or ok=false.
func (db *DB) CompanionHubKey() (priv, pub string, ok bool) {
	if !db.companionTablesExist() {
		return "", "", false
	}
	rows := db.query(`SELECT private_key, public_key FROM companion_hub_key WHERE id=1`)
	defer rows.Close()
	if rows.Next() {
		db.must(rows.Scan(&priv, &pub))
		return priv, pub, true
	}
	return "", "", false
}

func (db *DB) SetCompanionHubKey(priv, pub, now string) {
	db.EnsureCompanionTables()
	db.exec(`INSERT OR IGNORE INTO companion_hub_key(id, private_key, public_key, created_at) VALUES(1,?,?,?)`, priv, pub, now)
}

type CompanionOffer struct {
	CodeHash, WorkspaceID, KidID, CreatedBy, CreatedAt, UsedAt string
	ExpiresAt                                                  int64
}

func (db *DB) AddCompanionOffer(o CompanionOffer) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_pair_offers(code_hash, workspace_id, kid_id, created_by, created_at, expires_at) VALUES(?,?,?,?,?,?)`,
		o.CodeHash, o.WorkspaceID, o.KidID, o.CreatedBy, o.CreatedAt, o.ExpiresAt)
}

func (db *DB) CompanionOfferByHash(h string) *CompanionOffer {
	if !db.companionTablesExist() {
		return nil
	}
	rows := db.query(`SELECT code_hash, workspace_id, kid_id, created_by, created_at, expires_at, COALESCE(used_at,'') FROM companion_pair_offers WHERE code_hash=?`, h)
	defer rows.Close()
	if rows.Next() {
		var o CompanionOffer
		db.must(rows.Scan(&o.CodeHash, &o.WorkspaceID, &o.KidID, &o.CreatedBy, &o.CreatedAt, &o.ExpiresAt, &o.UsedAt))
		return &o
	}
	return nil
}

func (db *DB) UseCompanionOffer(h, now string) {
	db.exec(`UPDATE companion_pair_offers SET used_at=? WHERE code_hash=?`, now, h)
}

type CompanionDevice struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspace_id"`
	KidID       string `json:"kid_id"`
	GuardianID  string `json:"guardian_id"`
	PublicKey   string `json:"-"`
	OS          string `json:"os"`
	Hostname    string `json:"hostname"`
	Counter     int64  `json:"-"`
	PairedAt    string `json:"paired_at"`
	LastSeen    string `json:"last_seen,omitempty"`
	Revoked     bool   `json:"revoked"`
}

const companionDeviceCols = `SELECT id, workspace_id, kid_id, guardian_id, public_key, os, hostname, counter, paired_at, COALESCE(last_seen,''), revoked FROM companion_devices`

func (db *DB) scanCompanionDevices(rows *sql.Rows) []*CompanionDevice {
	defer rows.Close()
	var out []*CompanionDevice
	for rows.Next() {
		var d CompanionDevice
		var rev int
		db.must(rows.Scan(&d.ID, &d.WorkspaceID, &d.KidID, &d.GuardianID, &d.PublicKey, &d.OS, &d.Hostname, &d.Counter, &d.PairedAt, &d.LastSeen, &rev))
		d.Revoked = rev == 1
		out = append(out, &d)
	}
	return out
}

func (db *DB) CompanionDevice(id string) *CompanionDevice {
	if !db.companionTablesExist() {
		return nil
	}
	ds := db.scanCompanionDevices(db.query(companionDeviceCols+` WHERE id=?`, id))
	if len(ds) == 0 {
		return nil
	}
	return ds[0]
}

func (db *DB) CompanionDevicesForKid(gid, kid string) []*CompanionDevice {
	if !db.companionTablesExist() {
		return nil
	}
	return db.scanCompanionDevices(db.query(companionDeviceCols+` WHERE workspace_id=? AND kid_id=? ORDER BY paired_at`, gid, kid))
}

func (db *DB) AddCompanionDevice(d *CompanionDevice) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_devices(id, workspace_id, kid_id, guardian_id, public_key, os, hostname, counter, paired_at) VALUES(?,?,?,?,?,?,?,0,?)`,
		d.ID, d.WorkspaceID, d.KidID, d.GuardianID, d.PublicKey, d.OS, d.Hostname, d.PairedAt)
}

func (db *DB) SetCompanionCounter(id string, ctr int64, now string) {
	db.exec(`UPDATE companion_devices SET counter=?, last_seen=? WHERE id=?`, ctr, now, id)
}

type CompanionPlan struct {
	WorkspaceID, KidID, Tier, PlanJSON, AuthorID, ApprovedBy, CreatedAt string
	PolicyVersion                                                       int64
}

func (db *DB) LatestCompanionPlan(gid, kid string) *CompanionPlan {
	if !db.companionTablesExist() {
		return nil
	}
	rows := db.query(`SELECT workspace_id, kid_id, policy_version, tier, plan_json, author_id, approved_by, created_at FROM companion_plans WHERE workspace_id=? AND kid_id=? ORDER BY policy_version DESC LIMIT 1`, gid, kid)
	defer rows.Close()
	if rows.Next() {
		var p CompanionPlan
		db.must(rows.Scan(&p.WorkspaceID, &p.KidID, &p.PolicyVersion, &p.Tier, &p.PlanJSON, &p.AuthorID, &p.ApprovedBy, &p.CreatedAt))
		return &p
	}
	return nil
}

func (db *DB) AddCompanionPlan(p *CompanionPlan) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_plans(workspace_id, kid_id, policy_version, tier, plan_json, author_id, approved_by, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		p.WorkspaceID, p.KidID, p.PolicyVersion, p.Tier, p.PlanJSON, p.AuthorID, p.ApprovedBy, p.CreatedAt)
}

// AddCompanionLedger stores one ledger entry; returns false if it was already stored (dedup by seq).
func (db *DB) AddCompanionLedger(cid, kid string, seq int64, entry string, now string) bool {
	db.EnsureCompanionTables()
	if db.scalarInt(`SELECT count(*) FROM companion_ledger WHERE companion_id=? AND seq=?`, cid, seq) > 0 {
		return false
	}
	db.exec(`INSERT INTO companion_ledger(companion_id, kid_id, seq, entry_json, received_at) VALUES(?,?,?,?,?)`, cid, kid, seq, entry, now)
	return true
}

func (db *DB) CompanionLedgerMaxSeq(cid string) int64 {
	if !db.companionTablesExist() {
		return 0
	}
	return db.scalarInt(`SELECT COALESCE(MAX(seq),0) FROM companion_ledger WHERE companion_id=?`, cid)
}

func (db *DB) CompanionLedgerEntries(cid string) []json.RawMessage {
	if !db.companionTablesExist() {
		return nil
	}
	var out []json.RawMessage
	for _, s := range scanStr(db.query(`SELECT entry_json FROM companion_ledger WHERE companion_id=? ORDER BY seq`, cid)) {
		out = append(out, json.RawMessage(s))
	}
	return out
}

func (db *DB) CompanionLedgerCountKid(kid string) int64 {
	if !db.companionTablesExist() {
		return 0
	}
	return db.scalarInt(`SELECT count(*) FROM companion_ledger WHERE kid_id=?`, kid)
}

func (db *DB) AddCompanionActivity(cid, kid string, seq int64, rec, now string) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_activity(companion_id, kid_id, seq, record_json, received_at) VALUES(?,?,?,?,?) ON CONFLICT(companion_id, seq) DO UPDATE SET record_json=excluded.record_json`, cid, kid, seq, rec, now)
}

func (db *DB) CompanionActivityForKid(kid string) []json.RawMessage {
	if !db.companionTablesExist() {
		return nil
	}
	var out []json.RawMessage
	for _, s := range scanStr(db.query(`SELECT record_json FROM companion_activity WHERE kid_id=? ORDER BY received_at, seq`, kid)) {
		out = append(out, json.RawMessage(s))
	}
	return out
}

func (db *DB) AddCompanionEvent(cid, kid, ev, now string) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_events(companion_id, kid_id, event_json, received_at) VALUES(?,?,?,?)`, cid, kid, ev, now)
}

func (db *DB) SetCompanionHeartbeat(cid, kid, hb, now string) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_heartbeats(companion_id, kid_id, heartbeat_json, received_at) VALUES(?,?,?,?) ON CONFLICT(companion_id) DO UPDATE SET heartbeat_json=excluded.heartbeat_json, received_at=excluded.received_at`, cid, kid, hb, now)
}

func (db *DB) CompanionHeartbeat(cid string) (string, string) {
	if !db.companionTablesExist() {
		return "", ""
	}
	rows := db.query(`SELECT heartbeat_json, received_at FROM companion_heartbeats WHERE companion_id=?`, cid)
	defer rows.Close()
	if rows.Next() {
		var a, b string
		db.must(rows.Scan(&a, &b))
		return a, b
	}
	return "", ""
}

type CompanionTimeRequest struct {
	ID, CompanionID, WorkspaceID, KidID, RequestID, ApprovalID, MessageID, ChannelID, Reason, CreatedAt string
	Minutes                                                                                             int
	DecisionSeq                                                                                         int64
	GrantJSON                                                                                           string
}

const companionTRCols = `SELECT id, companion_id, workspace_id, kid_id, request_id, approval_id, message_id, channel_id, minutes, reason, created_at, decision_seq, COALESCE(grant_json,'') FROM companion_time_requests`

func (db *DB) scanCompanionTRs(rows *sql.Rows) []*CompanionTimeRequest {
	defer rows.Close()
	var out []*CompanionTimeRequest
	for rows.Next() {
		var t CompanionTimeRequest
		db.must(rows.Scan(&t.ID, &t.CompanionID, &t.WorkspaceID, &t.KidID, &t.RequestID, &t.ApprovalID, &t.MessageID, &t.ChannelID, &t.Minutes, &t.Reason, &t.CreatedAt, &t.DecisionSeq, &t.GrantJSON))
		out = append(out, &t)
	}
	return out
}

func (db *DB) AddCompanionTimeRequest(t *CompanionTimeRequest) {
	db.EnsureCompanionTables()
	db.exec(`INSERT INTO companion_time_requests(id, companion_id, workspace_id, kid_id, request_id, approval_id, message_id, channel_id, minutes, reason, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.CompanionID, t.WorkspaceID, t.KidID, t.RequestID, t.ApprovalID, t.MessageID, t.ChannelID, t.Minutes, t.Reason, t.CreatedAt)
}

func (db *DB) CompanionTimeRequestsFor(cid string) []*CompanionTimeRequest {
	if !db.companionTablesExist() {
		return nil
	}
	return db.scanCompanionTRs(db.query(companionTRCols+` WHERE companion_id=? ORDER BY created_at`, cid))
}

func (db *DB) CompanionTimeRequestsForKid(kid string) []*CompanionTimeRequest {
	if !db.companionTablesExist() {
		return nil
	}
	return db.scanCompanionTRs(db.query(companionTRCols+` WHERE kid_id=? ORDER BY created_at`, kid))
}

func (db *DB) SetCompanionDecision(id string, seq int64, grant string) {
	db.exec(`UPDATE companion_time_requests SET decision_seq=?, grant_json=? WHERE id=?`, seq, nullIfEmpty(grant), id)
}

func (db *DB) NextCompanionDecisionSeq() int64 {
	db.EnsureCompanionTables()
	db.exec(`INSERT OR IGNORE INTO companion_decision_seq(id, seq) VALUES(1, 0)`)
	db.exec(`UPDATE companion_decision_seq SET seq = seq + 1 WHERE id=1`)
	return db.scalarInt(`SELECT seq FROM companion_decision_seq WHERE id=1`)
}

// CompanionTablesExist reports whether the companion tables have been created.
func (db *DB) CompanionTablesExist() bool { return db.companionTablesExist() }

// CompanionTimeRequestByApproval returns the child's time request linked to an approval card, or nil.
func (db *DB) CompanionTimeRequestByApproval(approvalID string) *CompanionTimeRequest {
	if !db.companionTablesExist() {
		return nil
	}
	out := db.scanCompanionTRs(db.query(companionTRCols+` WHERE approval_id = ? LIMIT 1`, approvalID))
	if len(out) == 0 {
		return nil
	}
	return out[0]
}

// ---- parent bonus grants and ledger reads (parent Kids panel) ----

var companionBonusDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_bonus_grants(
		id TEXT PRIMARY KEY,
		companion_id TEXT NOT NULL,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		minutes INTEGER NOT NULL,
		reason TEXT NOT NULL DEFAULT '',
		granted_by TEXT NOT NULL,
		created_at TEXT NOT NULL,
		decision_seq INTEGER NOT NULL,
		grant_json TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_bonus_kid ON companion_bonus_grants(kid_id)`,
}

// CompanionBonusGrant is one parent-issued bonus (delivered to the companion as a signed grant).
type CompanionBonusGrant struct {
	ID, CompanionID, WorkspaceID, KidID, Reason, GrantedBy, CreatedAt, GrantJSON string
	Minutes                                                                      int
	DecisionSeq                                                                  int64
}

func (db *DB) AddCompanionBonusGrant(b *CompanionBonusGrant) {
	db.EnsureCompanionTables()
	for _, q := range companionBonusDDL {
		db.exec(q)
	}
	db.exec(`INSERT INTO companion_bonus_grants(id, companion_id, workspace_id, kid_id, minutes, reason, granted_by, created_at, decision_seq, grant_json) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		b.ID, b.CompanionID, b.WorkspaceID, b.KidID, b.Minutes, b.Reason, b.GrantedBy, b.CreatedAt, b.DecisionSeq, b.GrantJSON)
}

func (db *DB) scanBonus(rows *sql.Rows) []*CompanionBonusGrant {
	defer rows.Close()
	var out []*CompanionBonusGrant
	for rows.Next() {
		var b CompanionBonusGrant
		db.must(rows.Scan(&b.ID, &b.CompanionID, &b.WorkspaceID, &b.KidID, &b.Minutes, &b.Reason, &b.GrantedBy, &b.CreatedAt, &b.DecisionSeq, &b.GrantJSON))
		out = append(out, &b)
	}
	return out
}

const companionBonusCols = `SELECT id, companion_id, workspace_id, kid_id, minutes, reason, granted_by, created_at, decision_seq, grant_json FROM companion_bonus_grants`

func (db *DB) bonusTableExists() bool {
	return db.companionTablesExist() && db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_bonus_grants'`) > 0
}

// CompanionBonusGrantsFor lists a companion's parent bonus grants in decision order.
func (db *DB) CompanionBonusGrantsFor(cid string) []*CompanionBonusGrant {
	if !db.bonusTableExists() {
		return nil
	}
	return db.scanBonus(db.query(companionBonusCols+` WHERE companion_id=? ORDER BY decision_seq`, cid))
}

// CompanionBonusGrantsForKid lists a Kid's parent bonus grants, newest first.
func (db *DB) CompanionBonusGrantsForKid(kid string) []*CompanionBonusGrant {
	if !db.bonusTableExists() {
		return nil
	}
	return db.scanBonus(db.query(companionBonusCols+` WHERE kid_id=? ORDER BY decision_seq DESC`, kid))
}

// CompanionLedgerEntriesForKid returns every synced ledger entry for a Kid (all its companions), by companion then seq.
func (db *DB) CompanionLedgerEntriesForKid(kid string) []json.RawMessage {
	if !db.companionTablesExist() {
		return nil
	}
	var out []json.RawMessage
	for _, s := range scanStr(db.query(`SELECT entry_json FROM companion_ledger WHERE kid_id=? ORDER BY companion_id, seq`, kid)) {
		out = append(out, json.RawMessage(s))
	}
	return out
}

// CompanionLedgerLatestCompanion returns the companion id that most recently uploaded ledger entries for a Kid.
func (db *DB) CompanionLedgerLatestCompanion(kid string) string {
	if !db.companionTablesExist() {
		return ""
	}
	r := scanStr(db.query(`SELECT companion_id FROM companion_ledger WHERE kid_id=? ORDER BY received_at DESC, seq DESC LIMIT 1`, kid))
	if len(r) == 0 {
		return ""
	}
	return r[0]
}

// ---------------------------------------------------------------- linked computer removal and offline parent codes

var companionOfflineDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_offline_codes(
		companion_id TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		version INTEGER NOT NULL,
		algo TEXT NOT NULL,
		iterations INTEGER NOT NULL,
		salt TEXT NOT NULL,
		code_hash TEXT NOT NULL,
		disabled INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL,
		updated_at TEXT NOT NULL)`,
}

// CompanionOfflineCode is the salted hash of a parent offline override code (never the code itself).
type CompanionOfflineCode struct {
	CompanionID, WorkspaceID, KidID, Algo, Salt, CodeHash, CreatedBy, UpdatedAt string
	Version                                                                     int64
	Iterations                                                                  int
	Disabled                                                                    bool
}

func (db *DB) ensureCompanionOfflineTable() {
	db.EnsureCompanionTables()
	for _, q := range companionOfflineDDL {
		db.exec(q)
	}
}

func (db *DB) companionOfflineTableExists() bool {
	rows := db.query(`SELECT name FROM sqlite_master WHERE type='table' AND name='companion_offline_codes'`)
	defer rows.Close()
	return rows.Next()
}

// RevokeCompanionDevice marks a linked computer as removed; its signed requests are refused afterwards.
func (db *DB) RevokeCompanionDevice(id string) {
	db.exec(`UPDATE companion_devices SET revoked=1 WHERE id=?`, id)
}

func (db *DB) CompanionOfflineCode(cid string) *CompanionOfflineCode {
	if !db.companionOfflineTableExists() {
		return nil
	}
	rows := db.query(`SELECT companion_id, workspace_id, kid_id, version, algo, iterations, salt, code_hash, disabled, created_by, updated_at FROM companion_offline_codes WHERE companion_id=?`, cid)
	defer rows.Close()
	if !rows.Next() {
		return nil
	}
	var c CompanionOfflineCode
	var dis int
	db.must(rows.Scan(&c.CompanionID, &c.WorkspaceID, &c.KidID, &c.Version, &c.Algo, &c.Iterations, &c.Salt, &c.CodeHash, &dis, &c.CreatedBy, &c.UpdatedAt))
	c.Disabled = dis == 1
	return &c
}

func (db *DB) SetCompanionOfflineCode(c *CompanionOfflineCode) {
	db.ensureCompanionOfflineTable()
	dis := 0
	if c.Disabled {
		dis = 1
	}
	db.exec(`INSERT INTO companion_offline_codes(companion_id, workspace_id, kid_id, version, algo, iterations, salt, code_hash, disabled, created_by, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(companion_id) DO UPDATE SET version=excluded.version, algo=excluded.algo, iterations=excluded.iterations, salt=excluded.salt, code_hash=excluded.code_hash, disabled=excluded.disabled, created_by=excluded.created_by, updated_at=excluded.updated_at`,
		c.CompanionID, c.WorkspaceID, c.KidID, c.Version, c.Algo, c.Iterations, c.Salt, c.CodeHash, dis, c.CreatedBy, c.UpdatedAt)
}
