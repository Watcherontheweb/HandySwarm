package store

// Parent-confirmed chores (delivered to the companion as a signed chore-credit decision).

var companionChoreDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_chore_credits(
		id TEXT PRIMARY KEY,
		companion_id TEXT NOT NULL,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		chore_id TEXT NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		reward_min INTEGER NOT NULL,
		confirmed_by TEXT NOT NULL,
		confirmed_at TEXT NOT NULL,
		before_cutoff INTEGER NOT NULL DEFAULT 0,
		decision_seq INTEGER NOT NULL,
		chore_json TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_chore_kid ON companion_chore_credits(kid_id)`,
}

// CompanionChoreCredit is one parent confirmation that a chore was completed.
type CompanionChoreCredit struct {
	ID, CompanionID, WorkspaceID, KidID, ChoreID, Label, ConfirmedBy, ConfirmedAt, ChoreJSON string
	RewardMin                                                                               int
	BeforeCutoff                                                                            bool
	DecisionSeq                                                                             int64
}

func (db *DB) ensureChoreTable() {
	db.EnsureCompanionTables()
	for _, q := range companionChoreDDL {
		db.exec(q)
	}
}

func (db *DB) AddCompanionChoreCredit(c *CompanionChoreCredit) {
	db.ensureChoreTable()
	bc := 0
	if c.BeforeCutoff {
		bc = 1
	}
	db.exec(`INSERT INTO companion_chore_credits(id, companion_id, workspace_id, kid_id, chore_id, label, reward_min, confirmed_by, confirmed_at, before_cutoff, decision_seq, chore_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.CompanionID, c.WorkspaceID, c.KidID, c.ChoreID, c.Label, c.RewardMin, c.ConfirmedBy, c.ConfirmedAt, bc, c.DecisionSeq, c.ChoreJSON)
}

func (db *DB) scanChores(rows interface {
	Next() bool
	Scan(...any) error
	Close() error
}) []*CompanionChoreCredit {
	defer rows.Close()
	var out []*CompanionChoreCredit
	for rows.Next() {
		var c CompanionChoreCredit
		var bc int
		db.must(rows.Scan(&c.ID, &c.CompanionID, &c.WorkspaceID, &c.KidID, &c.ChoreID, &c.Label, &c.RewardMin, &c.ConfirmedBy, &c.ConfirmedAt, &bc, &c.DecisionSeq, &c.ChoreJSON))
		c.BeforeCutoff = bc == 1
		out = append(out, &c)
	}
	return out
}

const companionChoreCols = `SELECT id, companion_id, workspace_id, kid_id, chore_id, label, reward_min, confirmed_by, confirmed_at, before_cutoff, decision_seq, chore_json FROM companion_chore_credits`

func (db *DB) choreTableExists() bool {
	return db.companionTablesExist() && db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_chore_credits'`) > 0
}

// CompanionChoreCreditsFor lists a companion's chore confirmations in decision order.
func (db *DB) CompanionChoreCreditsFor(cid string) []*CompanionChoreCredit {
	if !db.choreTableExists() {
		return nil
	}
	return db.scanChores(db.query(companionChoreCols+` WHERE companion_id=? ORDER BY decision_seq`, cid))
}

// CompanionChoreCreditsForKid lists a Kid's chore confirmations, newest first.
func (db *DB) CompanionChoreCreditsForKid(kid string) []*CompanionChoreCredit {
	if !db.choreTableExists() {
		return nil
	}
	return db.scanChores(db.query(companionChoreCols+` WHERE kid_id=? ORDER BY decision_seq DESC`, kid))
}
