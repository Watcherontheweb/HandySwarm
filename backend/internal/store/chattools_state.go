package store

// Stored state for chat bot tools: the journal of calls that change
// something, the tool audit log, and the safety counters (child daily and
// pending approvals, hourly tainted blocks). Additive tables created on
// first use, like the companion tables, so older data folders open
// unchanged and the hashed migration ledger is untouched.

var chatToolsDDL = []string{
	`CREATE TABLE IF NOT EXISTS chat_tool_journal(
		turn_id TEXT NOT NULL,
		call_id TEXT NOT NULL,
		tool TEXT NOT NULL,
		arg_digest TEXT NOT NULL,
		status TEXT NOT NULL,
		started_at INTEGER NOT NULL,
		finished_at INTEGER,
		PRIMARY KEY (turn_id, call_id))`,
	`CREATE TABLE IF NOT EXISTS chat_tool_audit(
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		at INTEGER NOT NULL,
		kind TEXT NOT NULL,
		turn_id TEXT NOT NULL,
		bot_id TEXT NOT NULL,
		call_id TEXT NOT NULL DEFAULT '',
		tool TEXT NOT NULL DEFAULT '',
		arg_digest TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL DEFAULT '',
		outcome TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		grant_kind TEXT NOT NULL DEFAULT '',
		bytes INTEGER NOT NULL DEFAULT 0,
		exit_code INTEGER NOT NULL DEFAULT 0,
		duration_ms INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS chat_tool_minor_daily(
		minor_id TEXT NOT NULL,
		day TEXT NOT NULL,
		count INTEGER NOT NULL,
		PRIMARY KEY (minor_id, day))`,
	`CREATE TABLE IF NOT EXISTS chat_tool_minor_pending(
		proposal_id TEXT PRIMARY KEY,
		minor_id TEXT NOT NULL,
		since INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS chat_tool_tainted_blocks(
		bot_id TEXT NOT NULL,
		at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS chat_tool_paused(
		bot_id TEXT PRIMARY KEY,
		paused INTEGER NOT NULL,
		at INTEGER NOT NULL)`,
}

// EnsureChatToolsTables creates the chat tool tables (write transactions only).
func (db *DB) EnsureChatToolsTables() {
	for _, q := range chatToolsDDL {
		db.exec(q)
	}
}

// ChatToolJournalRow is one journal record.
type ChatToolJournalRow struct {
	TurnID, CallID, Tool, Digest, Status string
}

func (db *DB) ChatToolJournalStart(turnID, callID, tool, digest string, at int64) {
	db.exec(`INSERT OR REPLACE INTO chat_tool_journal(turn_id, call_id, tool, arg_digest, status, started_at) VALUES(?,?,?,?, 'started', ?)`, turnID, callID, tool, digest, at)
}

func (db *DB) ChatToolJournalFinish(turnID, callID, status string, at int64) {
	db.exec(`UPDATE chat_tool_journal SET status = ?, finished_at = ? WHERE turn_id = ? AND call_id = ?`, status, at, turnID, callID)
}

func (db *DB) ChatToolJournalUnfinished() []ChatToolJournalRow {
	rows := db.query(`SELECT turn_id, call_id, tool, arg_digest, status FROM chat_tool_journal WHERE status = 'started' ORDER BY started_at`)
	defer rows.Close()
	var out []ChatToolJournalRow
	for rows.Next() {
		var r ChatToolJournalRow
		if rows.Scan(&r.TurnID, &r.CallID, &r.Tool, &r.Digest, &r.Status) == nil {
			out = append(out, r)
		}
	}
	return out
}

// ChatToolAuditRow mirrors the loop's audit entry without contents.
type ChatToolAuditRow struct {
	Kind, TurnID, BotID, CallID, Tool, ArgDigest, Actor, Outcome, Reason, GrantKind string
	Bytes, ExitCode                                                               int
	DurationMs                                                                    int64
}

func (db *DB) ChatToolAuditAdd(r ChatToolAuditRow, at int64) {
	db.exec(`INSERT INTO chat_tool_audit(at, kind, turn_id, bot_id, call_id, tool, arg_digest, actor, outcome, reason, grant_kind, bytes, exit_code, duration_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		at, r.Kind, r.TurnID, r.BotID, r.CallID, r.Tool, r.ArgDigest, r.Actor, r.Outcome, r.Reason, r.GrantKind, r.Bytes, r.ExitCode, r.DurationMs)
}

func (db *DB) ChatToolAuditCount(kind string) int {
	return int(db.scalarInt(`SELECT count(*) FROM chat_tool_audit WHERE kind = ?`, kind))
}

func (db *DB) ChatToolMinorDaily(minor, day string) int {
	return int(db.scalarInt(`SELECT COALESCE(MAX(count), 0) FROM chat_tool_minor_daily WHERE minor_id = ? AND day = ?`, minor, day))
}

func (db *DB) ChatToolMinorDailyAdd(minor, day string) {
	db.exec(`INSERT INTO chat_tool_minor_daily(minor_id, day, count) VALUES(?,?,1) ON CONFLICT(minor_id, day) DO UPDATE SET count = count + 1`, minor, day)
}

func (db *DB) ChatToolMinorPendingAdd(proposalID, minor string, at int64) {
	db.exec(`INSERT OR IGNORE INTO chat_tool_minor_pending(proposal_id, minor_id, since) VALUES(?,?,?)`, proposalID, minor, at)
}

func (db *DB) ChatToolMinorPendingRemove(proposalID string) {
	db.exec(`DELETE FROM chat_tool_minor_pending WHERE proposal_id = ?`, proposalID)
}

func (db *DB) ChatToolMinorPendingCount(minor string) int {
	return int(db.scalarInt(`SELECT count(*) FROM chat_tool_minor_pending WHERE minor_id = ?`, minor))
}

// ChatToolMinorPendingClear drops pending rows left by a restart: their
// turns were interrupted, so they are no longer waiting.
func (db *DB) ChatToolMinorPendingClear() {
	db.exec(`DELETE FROM chat_tool_minor_pending`)
}

func (db *DB) ChatToolTaintedBlockAdd(bot string, at int64) {
	db.exec(`INSERT INTO chat_tool_tainted_blocks(bot_id, at) VALUES(?,?)`, bot, at)
}

func (db *DB) ChatToolTaintedBlocksSince(bot string, since int64) int {
	return int(db.scalarInt(`SELECT count(*) FROM chat_tool_tainted_blocks WHERE bot_id = ? AND at >= ?`, bot, since))
}

// ChatToolPaused reports whether a bot was paused by the tainted-block limit.
func (db *DB) ChatToolPaused(bot string) bool {
	return db.scalarInt(`SELECT COALESCE(MAX(paused), 0) FROM chat_tool_paused WHERE bot_id = ?`, bot) != 0
}

// ChatToolSetPaused stores or clears a bot's pause.
func (db *DB) ChatToolSetPaused(bot string, paused bool, at int64) {
	v := 0
	if paused {
		v = 1
	}
	db.exec(`INSERT OR REPLACE INTO chat_tool_paused(bot_id, paused, at) VALUES(?,?,?)`, bot, v, at)
}

// ChatToolAuditAll returns the chat tool audit rows in order.
func (db *DB) ChatToolAuditAll() []ChatToolAuditRow {
	rows := db.query(`SELECT kind, tool, outcome, reason FROM chat_tool_audit ORDER BY seq`)
	defer rows.Close()
	var out []ChatToolAuditRow
	for rows.Next() {
		var r ChatToolAuditRow
		if rows.Scan(&r.Kind, &r.Tool, &r.Outcome, &r.Reason) == nil {
			out = append(out, r)
		}
	}
	return out
}
