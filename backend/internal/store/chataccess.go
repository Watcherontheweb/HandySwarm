package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Chat access for people who are not administrators (chat-only users). Kept in the existing meta key/value table,
// so no schema change is needed. A person with no saved list may use every room of the workspaces they belong to
// and every bot they can see, as before; once an administrator saves a list, only the ticked rooms or bots remain.

const (
	chatRoomsPrefix = "chat_access_rooms:"
	chatBotsPrefix  = "chat_access_bots:"
)

func (db *DB) metaList(key string) ([]string, bool) {
	var v string
	err := db.queryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	db.must(err)
	var out []string
	if json.Unmarshal([]byte(v), &out) != nil {
		return []string{}, true
	}
	if out == nil {
		out = []string{}
	}
	return out, true
}

func (db *DB) setMetaList(key string, list []string) {
	if list == nil {
		db.exec(`DELETE FROM meta WHERE key = ?`, key)
		return
	}
	b, err := json.Marshal(list)
	db.must(err)
	db.exec(`INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, string(b))
}

// ChatRoomList returns the saved room list for userID; ok is false when no list was saved.
func (db *DB) ChatRoomList(userID string) (list []string, ok bool) {
	return db.metaList(chatRoomsPrefix + userID)
}

// SetChatRoomList saves the room list; nil removes the list (back to every room of their workspaces).
func (db *DB) SetChatRoomList(userID string, list []string) { db.setMetaList(chatRoomsPrefix+userID, list) }

// ChatBotList returns the saved bot list for userID; ok is false when no list was saved.
func (db *DB) ChatBotList(userID string) (list []string, ok bool) {
	return db.metaList(chatBotsPrefix + userID)
}

// SetChatBotList saves the bot list; nil removes the list (back to every bot they can see).
func (db *DB) SetChatBotList(userID string, list []string) { db.setMetaList(chatBotsPrefix+userID, list) }
