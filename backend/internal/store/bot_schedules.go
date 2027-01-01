package store

import "database/sql"

// BotSchedule is one persisted scheduled task for a bot.
// Additive table created on first use, leaving the migration ledger untouched.
type BotSchedule struct {
	ID               string `json:"id"`
	BotID            string `json:"bot_id"`
	CreatedBy        string `json:"created_by"`
	Title            string `json:"title"`
	Kind             string `json:"kind"` // once | daily | weekly | interval
	RunAt            string `json:"run_at,omitempty"`
	TimeOfDay        string `json:"time_of_day,omitempty"` // HH:MM
	Weekday          int    `json:"weekday"` // 0=Sun..6=Sat
	IntervalMinutes  int    `json:"interval_minutes,omitempty"`
	Timezone         string `json:"timezone"`
	Enabled          bool   `json:"enabled"`
	CancelledAt      string `json:"cancelled_at,omitempty"`
	NextRunAt        string `json:"next_run_at,omitempty"`
	LastRunAt        string `json:"last_run_at,omitempty"`
	LastRunStatus    string `json:"last_run_status,omitempty"` // ok | awaiting_approval | blocked | paused | missed | error | running
	LastRunSummary   string `json:"last_run_summary,omitempty"`
	LastRunChannelID string `json:"last_run_channel_id,omitempty"`
	LastRunJobID     string `json:"last_run_job_id,omitempty"`
	RunningRunID     string `json:"-"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

var botSchedulesDDL = []string{
	`CREATE TABLE IF NOT EXISTS bot_schedules(
		id TEXT PRIMARY KEY,
		bot_id TEXT NOT NULL,
		created_by TEXT NOT NULL,
		title TEXT NOT NULL,
		kind TEXT NOT NULL,
		run_at TEXT NOT NULL DEFAULT '',
		time_of_day TEXT NOT NULL DEFAULT '',
		weekday INTEGER NOT NULL DEFAULT 0,
		interval_minutes INTEGER NOT NULL DEFAULT 0,
		timezone TEXT NOT NULL DEFAULT 'UTC',
		enabled INTEGER NOT NULL DEFAULT 1,
		cancelled_at TEXT NOT NULL DEFAULT '',
		next_run_at TEXT NOT NULL DEFAULT '',
		last_run_at TEXT NOT NULL DEFAULT '',
		last_run_status TEXT NOT NULL DEFAULT '',
		last_run_summary TEXT NOT NULL DEFAULT '',
		last_run_channel_id TEXT NOT NULL DEFAULT '',
		last_run_job_id TEXT NOT NULL DEFAULT '',
		running_run_id TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_bot_schedules_bot ON bot_schedules(bot_id, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_bot_schedules_due ON bot_schedules(enabled, next_run_at)`,
}

func (db *DB) EnsureBotScheduleTables() {
	for _, q := range botSchedulesDDL {
		db.exec(q)
	}
	rows := db.query("PRAGMA table_info(bot_schedules)")
	hasJobCol := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err == nil && name == "last_run_job_id" {
			hasJobCol = true
		}
	}
	rows.Close()
	if !hasJobCol {
		db.exec("ALTER TABLE bot_schedules ADD COLUMN last_run_job_id TEXT NOT NULL DEFAULT ''")
	}
}

// SyncBotScheduleJob updates any scheduled task linked to jobID when the job
// reaches a new lifecycle state (finished, awaiting_approval, failed, blocked).
func (db *DB) SyncBotScheduleJob(jobID, status, summary, atISO string, terminal bool) {
	if jobID == "" {
		return
	}
	db.EnsureBotScheduleTables()
	if terminal {
		db.exec("UPDATE bot_schedules SET last_run_at = ?, last_run_status = ?, last_run_summary = ?, running_run_id = '', updated_at = ? WHERE last_run_job_id = ?",
			atISO, status, summary, atISO, jobID)
	} else {
		db.exec("UPDATE bot_schedules SET last_run_at = ?, last_run_status = ?, last_run_summary = ?, updated_at = ? WHERE last_run_job_id = ?",
			atISO, status, summary, atISO, jobID)
	}
}

func scanBotSchedule(row interface {
	Scan(dest ...any) error
}) (BotSchedule, error) {
	var s BotSchedule
	var en int
	err := row.Scan(
		&s.ID, &s.BotID, &s.CreatedBy, &s.Title, &s.Kind,
		&s.RunAt, &s.TimeOfDay, &s.Weekday, &s.IntervalMinutes, &s.Timezone,
		&en, &s.CancelledAt, &s.NextRunAt,
		&s.LastRunAt, &s.LastRunStatus, &s.LastRunSummary, &s.LastRunChannelID, &s.LastRunJobID,
		&s.RunningRunID, &s.CreatedAt, &s.UpdatedAt,
	)
	s.Enabled = en != 0
	return s, err
}

const botScheduleCols = "id, bot_id, created_by, title, kind, run_at, time_of_day, weekday, interval_minutes, timezone, enabled, cancelled_at, next_run_at, last_run_at, last_run_status, last_run_summary, last_run_channel_id, last_run_job_id, running_run_id, created_at, updated_at"

func (db *DB) ListBotSchedules(botID string) []BotSchedule {
	rows := db.query("SELECT "+botScheduleCols+" FROM bot_schedules WHERE bot_id = ? ORDER BY created_at DESC", botID)
	defer rows.Close()
	out := []BotSchedule{}
	for rows.Next() {
		if s, err := scanBotSchedule(rows); err == nil {
			out = append(out, s)
		}
	}
	return out
}

func (db *DB) ListAllEnabledBotSchedules() []BotSchedule {
	rows := db.query("SELECT " + botScheduleCols + " FROM bot_schedules WHERE enabled = 1 AND cancelled_at = ''")
	defer rows.Close()
	var out []BotSchedule
	for rows.Next() {
		if s, err := scanBotSchedule(rows); err == nil {
			out = append(out, s)
		}
	}
	return out
}

func (db *DB) GetBotSchedule(id string) (BotSchedule, bool) {
	rows := db.query("SELECT "+botScheduleCols+" FROM bot_schedules WHERE id = ?", id)
	defer rows.Close()
	if !rows.Next() {
		return BotSchedule{}, false
	}
	s, err := scanBotSchedule(rows)
	if err == sql.ErrNoRows || err != nil {
		return BotSchedule{}, false
	}
	return s, true
}

func (db *DB) PutBotSchedule(s BotSchedule) {
	db.EnsureBotScheduleTables()
	en := 0
	if s.Enabled {
		en = 1
	}
	db.exec("INSERT OR REPLACE INTO bot_schedules("+botScheduleCols+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		s.ID, s.BotID, s.CreatedBy, s.Title, s.Kind,
		s.RunAt, s.TimeOfDay, s.Weekday, s.IntervalMinutes, s.Timezone,
		en, s.CancelledAt, s.NextRunAt,
		s.LastRunAt, s.LastRunStatus, s.LastRunSummary, s.LastRunChannelID, s.LastRunJobID,
		s.RunningRunID, s.CreatedAt, s.UpdatedAt,
	)
}
