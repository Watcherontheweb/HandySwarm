package store

import (
	"database/sql"
	"errors"
	"time"

	"skeinworks/shim/internal/model"
)

// Session is a signed-in browser. Only the token's SHA-256 is stored.
//
// AuthMethod, DeviceID, SharedDevice, LastSeenAt, IdleExpiresAt, SessionPubKey and ClientPeerID were added by
// migration 3 (gate 1F); a session written before that keeps the defaults ("password", shared device) and zero
// times. No server behaviour reads them yet.
type Session struct {
	IDHash        string
	UserID        string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	AuthMethod    string
	DeviceID      string
	SharedDevice  bool
	LastSeenAt    time.Time
	IdleExpiresAt time.Time
	SessionPubKey string
	ClientPeerID  string
}

// Credential is a human's argon2id password hash (PHC string). Agents never have one.
type Credential struct {
	UserID    string
	Hash      string
	UpdatedAt time.Time
}

// Invite is a single-use, time-limited enrollment token. Only the token's SHA-256 is stored.
type Invite struct {
	ID         string // public id, safe to show and audit
	TokenHash  string
	GuildID    string
	CreatedBy  string
	Minor      bool
	GuardianID string // required when Minor
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	ConsumedBy string
}

var avatarColors = []string{"#6d5dfc", "#e91e63", "#3498db", "#1abc9c", "#e67e22", "#9b59b6", "#2ecc71", "#f1c40f"}

// ---------------------------------------------------------------- sessions

const sessionCols = `id_hash, user_id, created_at, expires_at, auth_method, device_id, shared_device, last_seen_at, idle_expires_at, session_pubkey, client_peer_id`

func (db *DB) Session(idHash string) *Session {
	se := &Session{}
	var c, e int64
	var shared int
	var device, method, pubkey, peer sql.NullString
	var last, idle sql.NullInt64
	err := db.queryRow(`SELECT `+sessionCols+` FROM sessions WHERE id_hash=?`, idHash).
		Scan(&se.IDHash, &se.UserID, &c, &e, &method, &device, &shared, &last, &idle, &pubkey, &peer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	db.must(err)
	se.CreatedAt, se.ExpiresAt = time.UnixMilli(c), time.UnixMilli(e)
	se.AuthMethod, se.DeviceID, se.SharedDevice = method.String, device.String, shared == 1
	se.SessionPubKey, se.ClientPeerID = pubkey.String, peer.String
	if last.Valid {
		se.LastSeenAt = time.UnixMilli(last.Int64)
	}
	if idle.Valid {
		se.IdleExpiresAt = time.UnixMilli(idle.Int64)
	}
	return se
}

func (db *DB) PutSession(se *Session) {
	db.flush()
	method := se.AuthMethod
	if method == "" {
		method = "password"
	}
	db.exec(`INSERT INTO sessions(id_hash, user_id, created_at, expires_at, auth_method, device_id, shared_device, last_seen_at, idle_expires_at, session_pubkey, client_peer_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		se.IDHash, se.UserID, se.CreatedAt.UnixMilli(), se.ExpiresAt.UnixMilli(), method, nullIfEmpty(se.DeviceID), b2i(se.SharedDevice),
		msOrNull(se.LastSeenAt), msOrNull(se.IdleExpiresAt), nullIfEmpty(se.SessionPubKey), nullIfEmpty(se.ClientPeerID))
}

// msOrNull stores a time as Unix milliseconds, or NULL when it is the zero time (migration 3 columns are nullable).
func msOrNull(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

// DeleteSession removes one session; reports whether it existed.
func (db *DB) DeleteSession(idHash string) bool {
	n, _ := db.exec(`DELETE FROM sessions WHERE id_hash=?`, idHash).RowsAffected()
	return n > 0
}

// SessionsOf lists a user's session hashes.
func (db *DB) SessionsOf(userID string) []string {
	return db.strings(`SELECT id_hash FROM sessions WHERE user_id=? ORDER BY id_hash`, userID)
}

// RevokeAllSessions signs every browser out; returns how many sessions there were.
func (db *DB) RevokeAllSessions() int {
	n, _ := db.exec(`DELETE FROM sessions`).RowsAffected()
	return int(n)
}

// PruneSessions drops expired sessions; returns how many.
func (db *DB) PruneSessions(now time.Time) int {
	n, _ := db.exec(`DELETE FROM sessions WHERE expires_at <= ?`, now.UnixMilli()).RowsAffected()
	return int(n)
}

// ---------------------------------------------------------------- credentials

func (db *DB) Credential(userID string) *Credential {
	c := &Credential{}
	var u int64
	err := db.queryRow(`SELECT user_id, hash, updated_at FROM credentials WHERE user_id=?`, userID).Scan(&c.UserID, &c.Hash, &u)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	db.must(err)
	c.UpdatedAt = time.UnixMilli(u)
	return c
}

// PutCredential sets (or replaces) a person's password hash.
func (db *DB) PutCredential(c *Credential) {
	db.flush() // the account row must exist for the humans-only trigger
	db.exec(`INSERT INTO credentials(user_id, hash, updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET hash=excluded.hash, updated_at=excluded.updated_at`,
		c.UserID, c.Hash, c.UpdatedAt.UnixMilli())
}

// ---------------------------------------------------------------- invites

func (db *DB) scanInvite(row *sql.Row) *Invite {
	in := &Invite{}
	var minor int
	var c, e int64
	var consumed sql.NullInt64
	var guardian, by sql.NullString
	err := row.Scan(&in.ID, &in.TokenHash, &in.GuildID, &in.CreatedBy, &minor, &guardian, &c, &e, &consumed, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	db.must(err)
	in.Minor, in.GuardianID, in.ConsumedBy, in.CreatedAt, in.ExpiresAt = minor == 1, guardian.String, by.String, time.UnixMilli(c), time.UnixMilli(e)
	if consumed.Valid {
		t := time.UnixMilli(consumed.Int64)
		in.ConsumedAt = &t
	}
	return in
}

const inviteCols = `SELECT id, token_hash, workspace_id, created_by, minor, guardian_id, created_at, expires_at, consumed_at, consumed_by FROM invites`

func (db *DB) InviteByHash(tokenHash string) *Invite {
	return db.scanInvite(db.queryRow(inviteCols+` WHERE token_hash=?`, tokenHash))
}

func (db *DB) AddInvite(in *Invite) {
	db.flush()
	db.exec(`INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, guardian_id, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		in.ID, in.TokenHash, in.GuildID, in.CreatedBy, b2i(in.Minor), nullIfEmpty(in.GuardianID), in.CreatedAt.UnixMilli(), in.ExpiresAt.UnixMilli())
}

// ---------------------------------------------------------------- server owner

// ServerOwner returns the server owner's user id ("" before bootstrap).
func (db *DB) ServerOwner() string {
	var id string
	err := db.queryRow(`SELECT user_id FROM server_owner WHERE singleton=1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	db.must(err)
	return id
}

// SetServerOwner records the server owner (an adult person; the schema refuses anyone else).
func (db *DB) SetServerOwner(userID string) {
	db.flush()
	db.exec(`INSERT INTO server_owner(singleton, user_id) VALUES(1, ?) ON CONFLICT(singleton) DO UPDATE SET user_id=excluded.user_id`, userID)
}

// ---------------------------------------------------------------- account creation

func (db *DB) newHuman(username, display, hash string, minor bool, guardian string) *model.User {
	n := db.nextSeq()
	u := &model.User{ID: "u-" + itoa36(n), Username: username, DisplayName: display, AccountType: model.Human, Status: "offline", IsMinor: minor}
	u.AvatarColor = avatarColors[int(n)%len(avatarColors)]
	if minor {
		u.GuardianID = ptr(guardian)
	}
	db.AddUser(u)
	db.PutCredential(&Credential{UserID: u.ID, Hash: hash, UpdatedAt: db.Now()})
	return u
}

// Bootstrap creates the first owner account, records them as the server owner and creates their first workspace
// (Family template). The caller must have checked HumanCount() == 0 and consumed a bootstrap secret in the same
// transaction.
// An empty workspace name creates the owner account alone, with no workspace (the owner adds one later).
func (db *DB) Bootstrap(username, display, hash, workspace string) (*model.User, *model.Guild) {
	u := db.newHuman(username, display, hash, false, "")
	u.Status = "online"
	if workspace == "" {
		db.SetServerOwner(u.ID)
		return u, nil
	}
	g := &model.Guild{ID: db.ID("g"), Name: workspace, IconColor: "#e67e22", OwnerID: u.ID}
	db.AddGuild(g)
	db.AddMember(&model.Member{GuildID: g.ID, UserID: u.ID, Roles: []string{}, JoinedAt: db.NowISO()})
	db.ApplyTemplate(g.ID, db.Seed.TemplateByID("family"))
	db.AppendLayout(model.LayoutItem{Kind: "guild", ID: g.ID})
	db.SetServerOwner(u.ID)
	return u, g
}

// Enroll redeems an invite: creates the human with the invite's minor/guardian settings, adds them to the
// workspace with the template's adult/minor role, and consumes the invite. The caller validated the invite.
func (db *DB) Enroll(inv *Invite, username, display, hash string) (*model.User, *model.Member) {
	u := db.newHuman(username, display, hash, inv.Minor, inv.GuardianID)
	m := &model.Member{GuildID: inv.GuildID, UserID: u.ID, Roles: []string{}, JoinedAt: db.NowISO()}
	if g := db.Guild(inv.GuildID); g != nil && g.Template != nil {
		if t := db.Seed.TemplateByID(*g.Template); t != nil {
			key := t.Assign.Adult
			if inv.Minor {
				key = t.Assign.Minor
			}
			if rid := inv.GuildID + "-r-" + key; db.Role(rid) != nil {
				m.Roles = []string{rid}
			}
		}
	}
	db.AddMember(m)
	db.flush()
	if inv.Minor {
		db.SetChatRoomList(u.ID, []string{})
		db.SetChatBotList(u.ID, []string{})
	}
	now := db.Now()
	db.exec(`UPDATE invites SET consumed_at=?, consumed_by=? WHERE id=? AND consumed_at IS NULL`, now.UnixMilli(), u.ID, inv.ID)
	inv.ConsumedAt, inv.ConsumedBy = &now, u.ID
	return u, m
}
