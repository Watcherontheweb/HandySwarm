package store

// The read-only local archive of pre-Gate-3 messages (G3-53, ruled item 1).
//
// Migration 7 rebuilt the messages table without foreign keys and captured the display names it needs as plain
// columns, so it stays readable after the set B tables and the users mirror are gone. The archive tolerates dangling
// references: a row whose author, channel, workspace or parent reference no longer resolves is kept unchanged and
// the reader reports the missing reference as missing. There is no write function: migration 7 put BEFORE INSERT,
// UPDATE and DELETE triggers on the table, so no code path can write to it, and new messages exist only in
// encrypted conversation logs.

import (
	"errors"
	"fmt"
	"strings"
)

// ArchivePage is the default page size of the archive reader.
const ArchivePage = 50

// ArchiveMessage is one archived message. AuthorName, ChannelName and WorkspaceName are the display names captured
// at migration time; they are empty when the reference was already dangling then, and the reader reports it as
// missing rather than dropping the row.
type ArchiveMessage struct {
	ID            string
	ChannelID     string
	Seq           int64
	AuthorID      string
	AuthorName    string
	ChannelName   string
	WorkspaceID   string
	WorkspaceName string
	Content       string
	CreatedAt     int64
	Kind          string
	Streaming     bool
}

// AuthorMissing reports whether the author reference no longer resolves.
func (m ArchiveMessage) AuthorMissing() bool { return m.AuthorID != "" && m.AuthorName == "" }

// ChannelMissing reports whether the channel reference no longer resolves.
func (m ArchiveMessage) ChannelMissing() bool { return m.ChannelID != "" && m.ChannelName == "" }

// WorkspaceMissing reports whether the workspace reference no longer resolves.
func (m ArchiveMessage) WorkspaceMissing() bool { return m.WorkspaceID != "" && m.WorkspaceName == "" }

// ErrArchiveMissing: the archive table is not in this database (it was never migrated, or the database predates it).
var ErrArchiveMissing = errors.New("store: the message archive is not in this database")

const archiveCols = `id, channel_id, seq, author_id, author_name, channel_name, workspace_id, workspace_name, content, created_at, kind, streaming`

// Archive reads the read-only message archive. It has no write method: the table refuses every write.
type Archive struct{ s *SQLite }

// NewArchive returns the archive reader of s.
func NewArchive(s *SQLite) *Archive { return &Archive{s: s} }

func (db *DB) archiveColumns() (map[string]bool, error) {
	rows, err := db.tx.Query(`SELECT name FROM pragma_table_info('messages')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out[s] = true
	}
	return out, rows.Err()
}

// List returns one page of a channel's archived messages, oldest first, or of every channel when channelID is "".
// A row whose reference dangles is returned unchanged with its missing reference reported by the ArchiveMessage
// helpers; nothing is dropped, rewritten or refused.
func (db *DB) List(channelID string, before int64, limit int) ([]ArchiveMessage, error) {
	cols, err := db.archiveColumns()
	if err != nil {
		return nil, err
	}
	if !cols["author_name"] {
		return nil, ErrArchiveMissing
	}
	if limit <= 0 {
		limit = ArchivePage
	}
	q := `SELECT ` + archiveCols + ` FROM messages`
	var args []any
	var where []string
	if channelID != "" {
		where = append(where, `channel_id = ?`)
		args = append(args, channelID)
	}
	if before > 0 {
		where = append(where, `seq < ?`)
		args = append(args, before)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.tx.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: reading the message archive: %w", err)
	}
	defer rows.Close()
	var out []ArchiveMessage
	for rows.Next() {
		var m ArchiveMessage
		var streaming int
		if err := rows.Scan(&m.ID, &m.ChannelID, &m.Seq, &m.AuthorID, &m.AuthorName, &m.ChannelName,
			&m.WorkspaceID, &m.WorkspaceName, &m.Content, &m.CreatedAt, &m.Kind, &streaming); err != nil {
			return nil, err
		}
		m.Streaming = streaming == 1
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// Count is the number of archived messages, or of one channel.
func (db *DB) Count(channelID string) (int, error) {
	cols, err := db.archiveColumns()
	if err != nil {
		return 0, err
	}
	if !cols["author_name"] {
		return 0, ErrArchiveMissing
	}
	q := `SELECT count(*) FROM messages`
	var args []any
	if channelID != "" {
		q += ` WHERE channel_id = ?`
		args = append(args, channelID)
	}
	var n int
	if err := db.tx.QueryRow(q, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: counting the message archive: %w", err)
	}
	return n, nil
}

// List returns one page of the archive in its own read transaction.
func (a *Archive) List(channelID string, before int64, limit int) ([]ArchiveMessage, error) {
	var out []ArchiveMessage
	err := a.s.View(func(db *DB) error {
		var e error
		out, e = db.List(channelID, before, limit)
		return e
	})
	return out, err
}

// Count is Count in its own read transaction.
func (a *Archive) Count(channelID string) (int, error) {
	var n int
	err := a.s.View(func(db *DB) error {
		var e error
		n, e = db.Count(channelID)
		return e
	})
	return n, err
}
