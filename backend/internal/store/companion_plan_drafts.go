package store

// Conversational custom-plan drafts. A draft is only a proposal: it never changes the child's active plan until a
// parent approves its approval card. Plan-design chats remember which child a parent's private HandySwarm chat is
// currently designing a plan for.

var companionPlanDraftDDL = []string{
	`CREATE TABLE IF NOT EXISTS companion_plan_drafts(
		id TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		parent_id TEXT NOT NULL,
		status TEXT NOT NULL,
		source TEXT NOT NULL,
		request_text TEXT NOT NULL DEFAULT '',
		plan_json TEXT NOT NULL,
		summary TEXT NOT NULL DEFAULT '',
		approval_id TEXT NOT NULL DEFAULT '',
		message_id TEXT NOT NULL DEFAULT '',
		channel_id TEXT NOT NULL DEFAULT '',
		base_version INTEGER NOT NULL DEFAULT 0,
		published_version INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		decided_at TEXT,
		decided_by TEXT)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_plan_drafts_kid ON companion_plan_drafts(workspace_id, kid_id, created_at)`,
	`CREATE INDEX IF NOT EXISTS ix_companion_plan_drafts_approval ON companion_plan_drafts(approval_id)`,
	`CREATE TABLE IF NOT EXISTS companion_plan_design_chats(
		channel_id TEXT NOT NULL,
		parent_id TEXT NOT NULL,
		workspace_id TEXT NOT NULL,
		kid_id TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY(channel_id, parent_id))`,
}

// CompanionPlanDraft is one proposed plan waiting for (or decided by) a parent.
type CompanionPlanDraft struct {
	ID, WorkspaceID, KidID, ParentID, Status, Source, RequestText, PlanJSON, Summary string
	ApprovalID, MessageID, ChannelID, CreatedAt, DecidedAt, DecidedBy              string
	BaseVersion, PublishedVersion                                                  int64
}

func (db *DB) ensurePlanDraftTables() {
	db.EnsureCompanionTables()
	for _, q := range companionPlanDraftDDL {
		db.exec(q)
	}
}

func (db *DB) planDraftTablesExist() bool {
	return db.companionTablesExist() && db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='companion_plan_drafts'`) > 0
}

const planDraftCols = `id, workspace_id, kid_id, parent_id, status, source, request_text, plan_json, summary, approval_id, message_id, channel_id, base_version, published_version, created_at, COALESCE(decided_at,''), COALESCE(decided_by,'')`

func scanPlanDraft(rows interface{ Scan(...any) error }) *CompanionPlanDraft {
	var d CompanionPlanDraft
	if err := rows.Scan(&d.ID, &d.WorkspaceID, &d.KidID, &d.ParentID, &d.Status, &d.Source, &d.RequestText, &d.PlanJSON, &d.Summary,
		&d.ApprovalID, &d.MessageID, &d.ChannelID, &d.BaseVersion, &d.PublishedVersion, &d.CreatedAt, &d.DecidedAt, &d.DecidedBy); err != nil {
		return nil
	}
	return &d
}

// AddCompanionPlanDraft stores a new pending draft.
func (db *DB) AddCompanionPlanDraft(d *CompanionPlanDraft) {
	db.ensurePlanDraftTables()
	db.exec(`INSERT INTO companion_plan_drafts(id, workspace_id, kid_id, parent_id, status, source, request_text, plan_json, summary, approval_id, message_id, channel_id, base_version, published_version, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.WorkspaceID, d.KidID, d.ParentID, d.Status, d.Source, d.RequestText, d.PlanJSON, d.Summary, d.ApprovalID, d.MessageID, d.ChannelID, d.BaseVersion, d.PublishedVersion, d.CreatedAt)
}

// CompanionPlanDraft returns a draft by id, or nil.
func (db *DB) CompanionPlanDraft(id string) *CompanionPlanDraft {
	if id == "" || !db.planDraftTablesExist() {
		return nil
	}
	rows := db.query(`SELECT `+planDraftCols+` FROM companion_plan_drafts WHERE id=?`, id)
	defer rows.Close()
	if rows.Next() {
		return scanPlanDraft(rows)
	}
	return nil
}

// CompanionPlanDraftByApproval returns the draft behind an approval card, or nil.
func (db *DB) CompanionPlanDraftByApproval(approvalID string) *CompanionPlanDraft {
	if approvalID == "" || !db.planDraftTablesExist() {
		return nil
	}
	rows := db.query(`SELECT `+planDraftCols+` FROM companion_plan_drafts WHERE approval_id=? LIMIT 1`, approvalID)
	defer rows.Close()
	if rows.Next() {
		return scanPlanDraft(rows)
	}
	return nil
}

// CompanionPlanDraftsForKid lists a child's drafts, newest first.
func (db *DB) CompanionPlanDraftsForKid(gid, kid string) []*CompanionPlanDraft {
	out := []*CompanionPlanDraft{}
	if !db.planDraftTablesExist() {
		return out
	}
	rows := db.query(`SELECT `+planDraftCols+` FROM companion_plan_drafts WHERE workspace_id=? AND kid_id=? ORDER BY created_at DESC, rowid DESC`, gid, kid)
	defer rows.Close()
	for rows.Next() {
		if d := scanPlanDraft(rows); d != nil {
			out = append(out, d)
		}
	}
	return out
}

// DecideCompanionPlanDraft moves a pending draft to approved or rejected. It reports whether the row changed, so a
// draft that was already decided can never be decided again.
func (db *DB) DecideCompanionPlanDraft(id, status, by, at string, published int64) bool {
	if !db.planDraftTablesExist() {
		return false
	}
	res := db.exec(`UPDATE companion_plan_drafts SET status=?, decided_by=?, decided_at=?, published_version=? WHERE id=? AND status='pending'`, status, by, at, published, id)
	n, err := res.RowsAffected()
	return err == nil && n == 1
}

// SetCompanionPlanDesignChat remembers which child a parent's private chat is designing a plan for.
func (db *DB) SetCompanionPlanDesignChat(channelID, parent, gid, kid, at string) {
	db.ensurePlanDraftTables()
	db.exec(`INSERT INTO companion_plan_design_chats(channel_id, parent_id, workspace_id, kid_id, updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(channel_id, parent_id) DO UPDATE SET workspace_id=excluded.workspace_id, kid_id=excluded.kid_id, updated_at=excluded.updated_at`,
		channelID, parent, gid, kid, at)
}

// CompanionPlanDesignChat returns the workspace and child a chat is designing for, or ok=false.
func (db *DB) CompanionPlanDesignChat(channelID, parent string) (gid, kid string, ok bool) {
	if !db.planDraftTablesExist() {
		return "", "", false
	}
	rows := db.query(`SELECT workspace_id, kid_id FROM companion_plan_design_chats WHERE channel_id=? AND parent_id=?`, channelID, parent)
	defer rows.Close()
	if rows.Next() {
		if rows.Scan(&gid, &kid) == nil {
			return gid, kid, true
		}
	}
	return "", "", false
}

// CompanionPlanDesignChatActive reports whether a chat is a plan-design chat for anyone.
func (db *DB) CompanionPlanDesignChatActive(channelID string) bool {
	if !db.planDraftTablesExist() {
		return false
	}
	return db.scalarInt(`SELECT count(*) FROM companion_plan_design_chats WHERE channel_id=?`, channelID) > 0
}
