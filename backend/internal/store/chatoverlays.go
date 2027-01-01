
package store

import (
	"database/sql"
	"strings"
)

// Chat overlay tables (HandySwarm chat wave).
//
// Chat messages live in the node's append-only conversation log (and bot replies in the GUI messages table), so
// edits, deletes, reactions, attachment links, per-person preferences and account profiles are stored as overlay
// records in the GUI database, keyed by message id or user id, and applied when messages are listed. The tables are
// additive and created on first use (like workspace_swarm), so existing installs pick them up without a schema
// migration and the hashed migration ledger is untouched.

var chatOverlayDDL = []string{
	`CREATE TABLE IF NOT EXISTS message_overlays(
		message_id TEXT NOT NULL,
		channel_id TEXT NOT NULL,
		content TEXT,
		edited_at TEXT,
		edited_by TEXT,
		deleted_at TEXT,
		deleted_by TEXT,
		pinned INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY(channel_id, message_id))`,
	`CREATE INDEX IF NOT EXISTS ix_message_overlays_channel ON message_overlays(channel_id)`,
	`CREATE TABLE IF NOT EXISTS message_revisions(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		message_id TEXT NOT NULL,
		content TEXT NOT NULL,
		replaced_at TEXT NOT NULL,
		replaced_by TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS reactions(
		message_id TEXT NOT NULL,
		channel_id TEXT NOT NULL,
		user_id TEXT NOT NULL,
		emoji TEXT NOT NULL,
		created_at TEXT NOT NULL,
		PRIMARY KEY(channel_id, message_id, user_id, emoji))`,
	`CREATE INDEX IF NOT EXISTS ix_reactions_channel ON reactions(channel_id)`,
	`CREATE TABLE IF NOT EXISTS attachments(
		id TEXT PRIMARY KEY,
		channel_id TEXT NOT NULL,
		message_id TEXT,
		uploader_id TEXT NOT NULL,
		filename TEXT NOT NULL,
		content_type TEXT NOT NULL,
		size INTEGER NOT NULL,
		width INTEGER NOT NULL DEFAULT 0,
		height INTEGER NOT NULL DEFAULT 0,
		sha256 TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS ix_attachments_channel ON attachments(channel_id)`,
	`CREATE INDEX IF NOT EXISTS ix_attachments_message ON attachments(message_id)`,
	`CREATE TABLE IF NOT EXISTS user_prefs(
		user_id TEXT NOT NULL,
		key TEXT NOT NULL,
		value TEXT NOT NULL,
		PRIMARY KEY(user_id, key))`,
	`CREATE TABLE IF NOT EXISTS reaction_signals(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		channel_id TEXT NOT NULL,
		bot_id TEXT NOT NULL,
		message_id TEXT NOT NULL,
		user_id TEXT NOT NULL,
		emoji TEXT NOT NULL,
		created_at TEXT NOT NULL,
		delivered INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS ix_reaction_signals_bot ON reaction_signals(channel_id, bot_id, delivered)`,
	`CREATE TABLE IF NOT EXISTS room_tombstones(
		channel_id TEXT PRIMARY KEY,
		deleted_at TEXT NOT NULL,
		deleted_by TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS message_authors(
		message_id TEXT NOT NULL,
		channel_id TEXT NOT NULL,
		author_id TEXT NOT NULL,
		PRIMARY KEY(channel_id, message_id))`,
}

// EnsureChatOverlays creates the overlay tables (write transactions only).
func (db *DB) EnsureChatOverlays() {
	for _, q := range chatOverlayDDL {
		db.exec(q)
	}
	db.scopeOverlayKeys()
	db.exec(`CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(message_id UNINDEXED, channel_id UNINDEXED, content, tokenize='unicode61')`)
}

// chatOverlaysExist reports whether the overlay tables have been created yet (read transactions cannot create them).
func (db *DB) chatOverlaysExist() bool {
	return db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='message_overlays'`) > 0
}

// MessageOverlay is the edit/delete/pin state of one message.
type MessageOverlay struct {
	MessageID string
	ChannelID string
	Content   *string
	EditedAt  string
	EditedBy  string
	DeletedAt string
	DeletedBy string
	Pinned    bool
}

func (db *DB) MessageOverlays(channelID string) map[string]MessageOverlay {
	out := map[string]MessageOverlay{}
	if !db.chatOverlaysExist() {
		return out
	}
	rows := db.query(`SELECT message_id, channel_id, content, coalesce(edited_at,''), coalesce(edited_by,''), coalesce(deleted_at,''), coalesce(deleted_by,''), pinned FROM message_overlays WHERE channel_id=?`, channelID)
	defer rows.Close()
	for rows.Next() {
		var o MessageOverlay
		var content sql.NullString
		var pinned int
		db.must(rows.Scan(&o.MessageID, &o.ChannelID, &content, &o.EditedAt, &o.EditedBy, &o.DeletedAt, &o.DeletedBy, &pinned))
		if content.Valid {
			c := content.String
			o.Content = &c
		}
		o.Pinned = pinned == 1
		out[o.MessageID] = o
	}
	db.must(rows.Err())
	return out
}

func (db *DB) MessageOverlay(messageID string) (MessageOverlay, bool) {
	return db.MessageOverlayIn("", messageID)
}

func (db *DB) MessageOverlayIn(channelID, messageID string) (MessageOverlay, bool) {
	if !db.chatOverlaysExist() {
		return MessageOverlay{}, false
	}
	q := `SELECT message_id, channel_id, content, coalesce(edited_at,''), coalesce(edited_by,''), coalesce(deleted_at,''), coalesce(deleted_by,''), pinned FROM message_overlays WHERE message_id=?`
	args := []any{messageID}
	if channelID != "" {
		q = `SELECT message_id, channel_id, content, coalesce(edited_at,''), coalesce(edited_by,''), coalesce(deleted_at,''), coalesce(deleted_by,''), pinned FROM message_overlays WHERE channel_id=? AND message_id=?`
		args = []any{channelID, messageID}
	}
	rows := db.query(q, args...)
	defer rows.Close()
	if !rows.Next() {
		return MessageOverlay{}, false
	}
	var o MessageOverlay
	var content sql.NullString
	var pinned int
	db.must(rows.Scan(&o.MessageID, &o.ChannelID, &content, &o.EditedAt, &o.EditedBy, &o.DeletedAt, &o.DeletedBy, &pinned))
	if content.Valid {
		c := content.String
		o.Content = &c
	}
	o.Pinned = pinned == 1
	return o, true
}

// EditMessage stores new content for a message and keeps the previous content as a revision.
func (db *DB) EditMessage(channelID, messageID, previous, content, by string) string {
	db.EnsureChatOverlays()
	now := db.NowISO()
	db.exec(`INSERT INTO message_revisions(message_id, content, replaced_at, replaced_by) VALUES(?,?,?,?)`, messageID, previous, now, by)
	db.exec(`INSERT INTO message_overlays(message_id, channel_id, content, edited_at, edited_by) VALUES(?,?,?,?,?)
		ON CONFLICT(channel_id, message_id) DO UPDATE SET content=excluded.content, edited_at=excluded.edited_at, edited_by=excluded.edited_by`,
		messageID, channelID, content, now, by)
	return now
}

func (db *DB) MessageRevisions(messageID string) []map[string]string {
	out := []map[string]string{}
	if !db.chatOverlaysExist() {
		return out
	}
	rows := db.query(`SELECT content, replaced_at, replaced_by FROM message_revisions WHERE message_id=? ORDER BY id`, messageID)
	defer rows.Close()
	for rows.Next() {
		var c, at, by string
		db.must(rows.Scan(&c, &at, &by))
		out = append(out, map[string]string{"content": c, "replaced_at": at, "replaced_by": by})
	}
	return out
}

func (db *DB) DeleteMessageOverlay(channelID, messageID, by string) string {
	db.EnsureChatOverlays()
	now := db.NowISO()
	db.exec(`INSERT INTO message_overlays(message_id, channel_id, deleted_at, deleted_by) VALUES(?,?,?,?)
		ON CONFLICT(channel_id, message_id) DO UPDATE SET deleted_at=excluded.deleted_at, deleted_by=excluded.deleted_by`,
		messageID, channelID, now, by)
	db.exec(`DELETE FROM reactions WHERE channel_id=? AND message_id=?`, channelID, messageID)
	db.exec(`DELETE FROM messages_fts WHERE message_id=?`, messageID)
	return now
}

func (db *DB) SetPinned(channelID, messageID string, pinned bool) {
	db.EnsureChatOverlays()
	p := 0
	if pinned {
		p = 1
	}
	db.exec(`INSERT INTO message_overlays(message_id, channel_id, pinned) VALUES(?,?,?)
		ON CONFLICT(channel_id, message_id) DO UPDATE SET pinned=excluded.pinned`, messageID, channelID, p)
}

// Reaction is one stored reaction.
type Reaction struct {
	MessageID string
	ChannelID string
	UserID    string
	Emoji     string
	CreatedAt string
}

func (db *DB) ReactionsOf(channelID string) []Reaction {
	if !db.chatOverlaysExist() {
		return nil
	}
	rows := db.query(`SELECT message_id, channel_id, user_id, emoji, created_at FROM reactions WHERE channel_id=? ORDER BY created_at, rowid`, channelID)
	defer rows.Close()
	var out []Reaction
	for rows.Next() {
		var r Reaction
		db.must(rows.Scan(&r.MessageID, &r.ChannelID, &r.UserID, &r.Emoji, &r.CreatedAt))
		out = append(out, r)
	}
	return out
}

func (db *DB) ReactionsOn(messageID string) []Reaction {
	if !db.chatOverlaysExist() {
		return nil
	}
	rows := db.query(`SELECT message_id, channel_id, user_id, emoji, created_at FROM reactions WHERE message_id=? ORDER BY created_at, rowid`, messageID)
	defer rows.Close()
	var out []Reaction
	for rows.Next() {
		var r Reaction
		db.must(rows.Scan(&r.MessageID, &r.ChannelID, &r.UserID, &r.Emoji, &r.CreatedAt))
		out = append(out, r)
	}
	return out
}

// AddReaction stores a reaction; it returns false when it was already there.
func (db *DB) AddReaction(channelID, messageID, userID, emoji string) bool {
	db.EnsureChatOverlays()
	res := db.exec(`INSERT OR IGNORE INTO reactions(message_id, channel_id, user_id, emoji, created_at) VALUES(?,?,?,?,?)`, messageID, channelID, userID, emoji, db.NowISO())
	n, _ := res.RowsAffected()
	return n > 0
}

func (db *DB) RemoveReaction(messageID, userID, emoji string) bool {
	db.EnsureChatOverlays()
	res := db.exec(`DELETE FROM reactions WHERE message_id=? AND user_id=? AND emoji=?`, messageID, userID, emoji)
	n, _ := res.RowsAffected()
	return n > 0
}

func (db *DB) DistinctReactions(messageID string) int {
	if !db.chatOverlaysExist() {
		return 0
	}
	return int(db.scalarInt(`SELECT count(DISTINCT emoji) FROM reactions WHERE message_id=?`, messageID))
}

func (db *DB) HasReactionEmoji(messageID, emoji string) bool {
	if !db.chatOverlaysExist() {
		return false
	}
	return db.scalarInt(`SELECT count(*) FROM reactions WHERE message_id=? AND emoji=?`, messageID, emoji) > 0
}

// ReactionSignal is one low-token signal queued for a bot.
type ReactionSignal struct {
	ID        int64
	ChannelID string
	BotID     string
	MessageID string
	UserID    string
	Emoji     string
	CreatedAt string
}

func (db *DB) QueueReactionSignal(channelID, botID, messageID, userID, emoji string) {
	db.EnsureChatOverlays()
	db.exec(`INSERT INTO reaction_signals(channel_id, bot_id, message_id, user_id, emoji, created_at) VALUES(?,?,?,?,?,?)`,
		channelID, botID, messageID, userID, emoji, db.NowISO())
}

// TakeReactionSignals returns and marks delivered the undelivered signals for a bot in a room.
func (db *DB) TakeReactionSignals(channelID, botID string) []ReactionSignal {
	if !db.chatOverlaysExist() || !db.write {
		// read transactions cannot mark delivery; callers use a write transaction
		return db.PeekReactionSignals(channelID, botID)
	}
	out := db.PeekReactionSignals(channelID, botID)
	if len(out) > 0 {
		db.exec(`UPDATE reaction_signals SET delivered=1 WHERE channel_id=? AND bot_id=? AND delivered=0`, channelID, botID)
	}
	return out
}

// MarkReactionSignalsDelivered marks the given signals delivered (after the bot was actually handed them).
func (db *DB) MarkReactionSignalsDelivered(ids []int64) {
	if len(ids) == 0 || !db.write {
		return
	}
	db.EnsureChatOverlays()
	for _, id := range ids {
		db.exec(`UPDATE reaction_signals SET delivered=1 WHERE id=?`, id)
	}
}

func (db *DB) PeekReactionSignals(channelID, botID string) []ReactionSignal {
	if !db.chatOverlaysExist() {
		return nil
	}
	rows := db.query(`SELECT id, channel_id, bot_id, message_id, user_id, emoji, created_at FROM reaction_signals WHERE channel_id=? AND bot_id=? AND delivered=0 ORDER BY id`, channelID, botID)
	defer rows.Close()
	var out []ReactionSignal
	for rows.Next() {
		var s ReactionSignal
		db.must(rows.Scan(&s.ID, &s.ChannelID, &s.BotID, &s.MessageID, &s.UserID, &s.Emoji, &s.CreatedAt))
		out = append(out, s)
	}
	return out
}

// Attachment is one uploaded file.
type Attachment struct {
	ID          string `json:"id"`
	ChannelID   string `json:"channel_id"`
	MessageID   string `json:"message_id,omitempty"`
	UploaderID  string `json:"-"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	Width       int    `json:"width,omitempty"`
	Height      int    `json:"height,omitempty"`
	SHA256      string `json:"-"`
	CreatedAt   string `json:"created_at"`
	URL         string `json:"url"`
}

func (a Attachment) withURL() Attachment {
	a.URL = "/api/attachments/" + a.ID
	return a
}

const attachmentCols = `SELECT id, channel_id, coalesce(message_id,''), uploader_id, filename, content_type, size, width, height, sha256, created_at FROM attachments`

func scanAttachments(db *DB, rows *sql.Rows) []Attachment {
	defer rows.Close()
	var out []Attachment
	for rows.Next() {
		var a Attachment
		db.must(rows.Scan(&a.ID, &a.ChannelID, &a.MessageID, &a.UploaderID, &a.Filename, &a.ContentType, &a.Size, &a.Width, &a.Height, &a.SHA256, &a.CreatedAt))
		out = append(out, a.withURL())
	}
	return out
}

func (db *DB) AddAttachment(a Attachment) {
	db.EnsureChatOverlays()
	db.exec(`INSERT INTO attachments(id, channel_id, message_id, uploader_id, filename, content_type, size, width, height, sha256, created_at) VALUES(?,?,NULL,?,?,?,?,?,?,?,?)`,
		a.ID, a.ChannelID, a.UploaderID, a.Filename, a.ContentType, a.Size, a.Width, a.Height, a.SHA256, a.CreatedAt)
}

func (db *DB) Attachment(id string) (Attachment, bool) {
	if !db.chatOverlaysExist() {
		return Attachment{}, false
	}
	as := scanAttachments(db, db.query(attachmentCols+` WHERE id=?`, id))
	if len(as) != 1 {
		return Attachment{}, false
	}
	return as[0], true
}

// BindAttachment links an unsent attachment uploaded by uploader in channel to message. False when it is not theirs.
func (db *DB) BindAttachment(id, channelID, uploader, messageID string) bool {
	db.EnsureChatOverlays()
	res := db.exec(`UPDATE attachments SET message_id=? WHERE id=? AND channel_id=? AND uploader_id=? AND message_id IS NULL`, messageID, id, channelID, uploader)
	n, _ := res.RowsAffected()
	return n > 0
}

func (db *DB) AttachmentsOf(channelID string) map[string][]Attachment {
	out := map[string][]Attachment{}
	if !db.chatOverlaysExist() {
		return out
	}
	for _, a := range scanAttachments(db, db.query(attachmentCols+` WHERE channel_id=? AND message_id IS NOT NULL ORDER BY created_at, id`, channelID)) {
		out[a.MessageID] = append(out[a.MessageID], a)
	}
	return out
}

// StaleAttachments lists unsent uploads older than the given ISO time (the caller removes the files).
func (db *DB) StaleAttachments(before string) []Attachment {
	if !db.chatOverlaysExist() {
		return nil
	}
	return scanAttachments(db, db.query(attachmentCols+` WHERE message_id IS NULL AND created_at < ?`, before))
}

func (db *DB) RemoveAttachmentRow(id string) {
	db.EnsureChatOverlays()
	db.exec(`DELETE FROM attachments WHERE id=?`, id)
}

func (db *DB) UserPref(userID, key string) (string, bool) {
	if !db.chatOverlaysExist() {
		return "", false
	}
	rows := db.query(`SELECT value FROM user_prefs WHERE user_id=? AND key=?`, userID, key)
	defer rows.Close()
	if rows.Next() {
		var v string
		db.must(rows.Scan(&v))
		return v, true
	}
	return "", false
}

func (db *DB) SetUserPref(userID, key, value string) {
	db.EnsureChatOverlays()
	db.exec(`INSERT INTO user_prefs(user_id, key, value) VALUES(?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET value=excluded.value`, userID, key, value)
}

// IndexMessage puts the current content of a message into the search index.
func (db *DB) IndexMessage(channelID, messageID, content string) {
	db.EnsureChatOverlays()
	db.exec(`DELETE FROM messages_fts WHERE message_id=?`, messageID)
	db.exec(`INSERT INTO messages_fts(message_id, channel_id, content) VALUES(?,?,?)`, messageID, channelID, content)
}

// SearchIndex returns message ids in the given channels whose indexed content matches the FTS query.
func (db *DB) SearchIndex(ftsQuery string, channelIDs []string) map[string]bool {
	out := map[string]bool{}
	if !db.chatOverlaysExist() || len(channelIDs) == 0 {
		return out
	}
	args := []any{ftsQuery}
	for _, c := range channelIDs {
		args = append(args, c)
	}
	rows := db.query(`SELECT message_id FROM messages_fts WHERE messages_fts MATCH ? AND channel_id IN (`+placeholders(len(channelIDs))+`)`, args...)
	defer rows.Close()
	for rows.Next() {
		var id string
		db.must(rows.Scan(&id))
		out[id] = true
	}
	return out
}

func (db *DB) TombstoneRoom(channelID, by string) {
	db.EnsureChatOverlays()
	db.exec(`INSERT OR REPLACE INTO room_tombstones(channel_id, deleted_at, deleted_by) VALUES(?,?,?)`, channelID, db.NowISO(), by)
}

func (db *DB) RoomTombstones() map[string]bool {
	out := map[string]bool{}
	if !db.chatOverlaysExist() {
		return out
	}
	for _, id := range db.strings(`SELECT channel_id FROM room_tombstones`) {
		out[id] = true
	}
	return out
}

func (db *DB) RemoveChannel(id string) { db.channels.remove(db, id) }

// RecordMessageAuthor remembers who posted a conversation-log message, so ownership checks for edit and delete do
// not depend on what the node reports back.
func (db *DB) RecordMessageAuthor(channelID, messageID, author string) {
	db.EnsureChatOverlays()
	db.exec(`INSERT INTO message_authors(message_id, channel_id, author_id) VALUES(?,?,?)
		ON CONFLICT(channel_id, message_id) DO UPDATE SET author_id=excluded.author_id`, messageID, channelID, author)
}

func (db *DB) MessageAuthor(messageID string) string {
	return db.MessageAuthorIn("", messageID)
}

func (db *DB) MessageAuthorIn(channelID, messageID string) string {
	if !db.chatOverlaysExist() {
		return ""
	}
	var s []string
	if channelID == "" {
		s = db.strings(`SELECT author_id FROM message_authors WHERE message_id=?`, messageID)
	} else {
		s = db.strings(`SELECT author_id FROM message_authors WHERE channel_id=? AND message_id=?`, channelID, messageID)
	}
	if len(s) == 1 {
		return s[0]
	}
	return ""
}

var _ = strings.TrimSpace


// AppPasskey is a passkey registered from inside HandySwarm.
type AppPasskey struct {
	ID         string
	UserID     string
	RPID       string
	PublicKey  []byte
	Label      string
	Transports string
	CreatedAt  string
	Revoked    bool
}

func (db *DB) ensurePasskeyTable() {
	db.exec(`CREATE TABLE IF NOT EXISTS app_passkeys(
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		rp_id TEXT NOT NULL,
		public_key BLOB NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		transports TEXT NOT NULL DEFAULT '[]',
		created_at TEXT NOT NULL,
		revoked_at TEXT)`)
}

func (db *DB) AddAppPasskey(p AppPasskey) {
	db.EnsureChatOverlays()
	db.ensurePasskeyTable()
	db.exec(`INSERT INTO app_passkeys(id, user_id, rp_id, public_key, label, transports, created_at) VALUES(?,?,?,?,?,?,?)`, p.ID, p.UserID, p.RPID, p.PublicKey, p.Label, p.Transports, db.NowISO())
}

func (db *DB) AppPasskeys(userID string) []AppPasskey {
	if db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='app_passkeys'`) == 0 {
		return nil
	}
	rows := db.query(`SELECT id, user_id, rp_id, public_key, label, transports, created_at FROM app_passkeys WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at`, userID)
	defer rows.Close()
	var out []AppPasskey
	for rows.Next() {
		var p AppPasskey
		db.must(rows.Scan(&p.ID, &p.UserID, &p.RPID, &p.PublicKey, &p.Label, &p.Transports, &p.CreatedAt))
		out = append(out, p)
	}
	return out
}

// HasAnyPasskey reports whether at least one non-revoked passkey is registered in this store.
func (db *DB) HasAnyPasskey() bool {
	if db.scalarInt(`SELECT count(*) FROM webauthn_credentials WHERE revoked_at IS NULL`) > 0 {
		return true
	}
	if db.scalarInt(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='app_passkeys'`) == 0 {
		return false
	}
	return db.scalarInt(`SELECT count(*) FROM app_passkeys WHERE revoked_at IS NULL`) > 0
}

func (db *DB) RevokeAppPasskey(userID, id string) bool {
	db.EnsureChatOverlays()
	db.ensurePasskeyTable()
	res := db.exec(`UPDATE app_passkeys SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL`, db.NowISO(), id, userID)
	n, _ := res.RowsAffected()
	return n > 0
}

// scopeOverlayKeys rebuilds overlay tables whose primary key was only message_id.
// Node conversation ids such as m-1 repeat in every room, so a key without the
// channel made one room's author or deletion apply to another room.
func (db *DB) scopeOverlayKeys() {
	if !db.chatOverlaysExist() {
		return
	}
	if db.overlayPKIsMessageOnly("message_overlays") {
		db.exec(`CREATE TABLE message_overlays_scoped(
			message_id TEXT NOT NULL,
			channel_id TEXT NOT NULL,
			content TEXT,
			edited_at TEXT,
			edited_by TEXT,
			deleted_at TEXT,
			deleted_by TEXT,
			pinned INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(channel_id, message_id))`)
		db.exec(`INSERT OR IGNORE INTO message_overlays_scoped(message_id, channel_id, content, edited_at, edited_by, deleted_at, deleted_by, pinned)
			SELECT message_id, channel_id, content, edited_at, edited_by, deleted_at, deleted_by, pinned FROM message_overlays`)
		db.exec(`DROP TABLE message_overlays`)
		db.exec(`ALTER TABLE message_overlays_scoped RENAME TO message_overlays`)
		db.exec(`CREATE INDEX IF NOT EXISTS ix_message_overlays_channel ON message_overlays(channel_id)`)
	}
	if db.overlayPKIsMessageOnly("message_authors") {
		db.exec(`CREATE TABLE message_authors_scoped(
			message_id TEXT NOT NULL,
			channel_id TEXT NOT NULL,
			author_id TEXT NOT NULL,
			PRIMARY KEY(channel_id, message_id))`)
		db.exec(`INSERT OR IGNORE INTO message_authors_scoped(message_id, channel_id, author_id)
			SELECT message_id, channel_id, author_id FROM message_authors`)
		db.exec(`DROP TABLE message_authors`)
		db.exec(`ALTER TABLE message_authors_scoped RENAME TO message_authors`)
	}
}

func (db *DB) overlayPKIsMessageOnly(table string) bool {
	rows := db.query(`SELECT name, pk FROM pragma_table_info(?)`, table)
	defer rows.Close()
	pk := map[string]int{}
	for rows.Next() {
		var name string
		var n int
		db.must(rows.Scan(&name, &n))
		if n > 0 {
			pk[name] = n
		}
	}
	return len(pk) == 1 && pk["message_id"] == 1
}
