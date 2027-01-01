package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/seed"
)

// Schema v1 (the M6 spike's first store) kept each entity as a JSON blob in a "data" column next to a few typed key
// columns, and the server held the whole data set in memory. Migration 2 reads every v1 row into the Go model,
// drops the v1 tables and writes the rows into the typed v2 tables in the same transaction, then verifies the row
// counts. A copy of the v1 file is taken first (<db>.pre-v2.<unix>.bak).

var v1Tables = []string{"users", "guilds", "channels", "roles", "members", "messages", "approvals", "jobs", "layout", "audit_log",
	"credentials", "sessions", "invites"}

type v1Data struct {
	users     []*model.User
	guilds    []*model.Guild
	channels  []*model.Channel
	roles     []*model.Role
	members   []*model.Member
	messages  []*model.Message // in (channel, ord) order
	approvals []*model.Approval
	jobs      []*model.Job
	layout    []model.LayoutItem
	audit     []*model.AuditEntry // oldest first
	creds     []Credential
	sessions  []Session
	invites   []Invite
	seq       string
}

func scanJSON[T any](tx *sql.Tx, q string) ([]*T, error) {
	rows, err := tx.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*T
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		v := new(T)
		if err := json.Unmarshal([]byte(data), v); err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func readV1(tx *sql.Tx) (*v1Data, error) {
	d := &v1Data{}
	var err error
	if d.users, err = scanJSON[model.User](tx, `SELECT data FROM users ORDER BY id`); err != nil {
		return nil, err
	}
	if d.guilds, err = scanJSON[model.Guild](tx, `SELECT data FROM guilds ORDER BY id`); err != nil {
		return nil, err
	}
	if d.channels, err = scanJSON[model.Channel](tx, `SELECT data FROM channels ORDER BY id`); err != nil {
		return nil, err
	}
	if d.roles, err = scanJSON[model.Role](tx, `SELECT data FROM roles ORDER BY id`); err != nil {
		return nil, err
	}
	if d.members, err = scanJSON[model.Member](tx, `SELECT data FROM members ORDER BY guild_id, user_id`); err != nil {
		return nil, err
	}
	if d.messages, err = scanJSON[model.Message](tx, `SELECT data FROM messages ORDER BY channel_id, ord`); err != nil {
		return nil, err
	}
	if d.approvals, err = scanJSON[model.Approval](tx, `SELECT data FROM approvals ORDER BY id`); err != nil {
		return nil, err
	}
	if d.jobs, err = scanJSON[model.Job](tx, `SELECT data FROM jobs ORDER BY id`); err != nil {
		return nil, err
	}
	layout, err := scanJSON[model.LayoutItem](tx, `SELECT data FROM layout ORDER BY ord`)
	if err != nil {
		return nil, err
	}
	for _, l := range layout {
		d.layout = append(d.layout, *l)
	}
	rows, err := tx.Query(`SELECT id, guild_id, actor_id, action, target, detail, outcome, created_at FROM audit_log ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		a := &model.AuditEntry{}
		if err := rows.Scan(&a.ID, &a.GuildID, &a.ActorID, &a.Action, &a.Target, &a.Detail, &a.Outcome, &a.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		d.audit = append(d.audit, a)
	}
	rows.Close()
	rows, err = tx.Query(`SELECT user_id, hash, updated_at FROM credentials ORDER BY user_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c Credential
		var u int64
		if err := rows.Scan(&c.UserID, &c.Hash, &u); err != nil {
			rows.Close()
			return nil, err
		}
		c.UpdatedAt = time.Unix(u, 0)
		d.creds = append(d.creds, c)
	}
	rows.Close()
	rows, err = tx.Query(`SELECT id_hash, user_id, created_at, expires_at FROM sessions ORDER BY id_hash`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var se Session
		var c, e int64
		if err := rows.Scan(&se.IDHash, &se.UserID, &c, &e); err != nil {
			rows.Close()
			return nil, err
		}
		se.CreatedAt, se.ExpiresAt = time.Unix(c, 0), time.Unix(e, 0)
		d.sessions = append(d.sessions, se)
	}
	rows.Close()
	rows, err = tx.Query(`SELECT id, token_hash, guild_id, created_by, minor, coalesce(guardian_id,''), created_at, expires_at, consumed_at, coalesce(consumed_by,'') FROM invites ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var in Invite
		var minor int
		var c, e int64
		var consumed sql.NullInt64
		if err := rows.Scan(&in.ID, &in.TokenHash, &in.GuildID, &in.CreatedBy, &minor, &in.GuardianID, &c, &e, &consumed, &in.ConsumedBy); err != nil {
			rows.Close()
			return nil, err
		}
		in.Minor, in.CreatedAt, in.ExpiresAt = minor == 1, time.Unix(c, 0), time.Unix(e, 0)
		if consumed.Valid {
			t := time.Unix(consumed.Int64, 0)
			in.ConsumedAt = &t
		}
		d.invites = append(d.invites, in)
	}
	rows.Close()
	if err := tx.QueryRow(`SELECT value FROM meta WHERE key='seq'`).Scan(&d.seq); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	return d, nil
}

// importInto writes the v1 rows into the v2 tables and verifies the counts.
func (d *v1Data) importInto(tx *sql.Tx, now func() time.Time, sd seed.Data) (err error) {
	defer func() {
		if p := recover(); p != nil {
			se, ok := p.(storeError)
			if !ok {
				panic(p)
			}
			err = se.err
		}
	}()
	db := newDB(tx, true, now, sd)
	if d.seq != "" {
		db.exec(`UPDATE meta SET value=? WHERE key='seq'`, d.seq)
	}
	// People before agents, adults before minors, so the account triggers can see the owner/guardian rows.
	for _, pass := range []func(*model.User) bool{
		func(u *model.User) bool { return u.AccountType == model.Human && !u.IsMinor },
		func(u *model.User) bool { return u.AccountType == model.Human && u.IsMinor },
		func(u *model.User) bool { return u.AccountType != model.Human },
	} {
		for _, u := range d.users {
			if pass(u) {
				db.AddUser(u)
			}
		}
		db.flush()
	}
	for _, g := range d.guilds {
		db.AddGuild(g)
	}
	for _, r := range d.roles {
		db.AddRole(r)
	}
	for _, m := range d.members {
		db.AddMember(m)
	}
	for _, c := range d.channels {
		db.AddChannel(c)
	}
	for _, a := range d.approvals {
		db.AddApproval(a)
	}
	for _, j := range d.jobs {
		db.AddJob(j)
	}
	db.flush()
	for _, m := range d.messages {
		db.AddMessage(m) // seq follows the v1 order
	}
	db.SetLayout(d.layout)
	for _, a := range d.audit {
		db.AddAudit(a)
	}
	for i := range d.creds {
		db.PutCredential(&d.creds[i])
	}
	for _, se := range d.sessions {
		db.PutSession(&se)
	}
	for i := range d.invites {
		in := d.invites[i]
		db.AddInvite(&in)
		if in.ConsumedAt != nil {
			db.exec(`UPDATE invites SET consumed_at=?, consumed_by=? WHERE id=?`, in.ConsumedAt.Unix(), nullIfEmpty(in.ConsumedBy), in.ID)
		}
	}
	// The v1 server had no server-owner record: the earliest-created adult who owns a workspace is the owner (on a
	// bootstrapped server that is the bootstrap account).
	for _, u := range d.users {
		if u.AccountType == model.Human && !u.IsMinor {
			owns := false
			for _, g := range d.guilds {
				owns = owns || g.OwnerID == u.ID
			}
			if owns {
				db.SetServerOwner(u.ID)
				break
			}
		}
	}
	db.flush()
	want := map[string]int{"users": len(d.users), "workspaces": len(d.guilds), "roles": len(d.roles), "members": len(d.members),
		"channels": len(d.channels), "messages": len(d.messages), "approvals": len(d.approvals), "jobs": len(d.jobs), "layout": len(d.layout),
		"audit_log": len(d.audit), "credentials": len(d.creds), "sessions": len(d.sessions), "invites": len(d.invites)}
	for t, n := range want {
		if got := int(db.scalarInt(`SELECT count(*) FROM ` + t)); got != n {
			return fmt.Errorf("row count mismatch in %s: v1 had %d, v2 has %d", t, n, got)
		}
	}
	return nil
}
