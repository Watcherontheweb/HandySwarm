package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"skeinworks/shim/internal/model"
)

// ---------------------------------------------------------------- users

const userCols = `u.id, u.username, u.display_name, u.account_type, u.avatar_color, u.status, u.activity, u.guardian_id, u.is_minor, u.owner_id,
	a.user_id, a.title, a.model, a.host, a.context_window, a.output_reservation, a.context_used, a.tools, a.current_job_id
	FROM users u LEFT JOIN agent_profiles a ON a.user_id = u.id`

func (db *DB) scanUsers(rows *sql.Rows) []*model.User {
	defer rows.Close()
	var out []*model.User
	for rows.Next() {
		u := &model.User{}
		var activity, guardian, owner, agentID, title, mdl, host, tools, cur sql.NullString
		var cw, or, cu sql.NullInt64
		var minor int
		db.must(rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.AccountType, &u.AvatarColor, &u.Status, &activity, &guardian, &minor, &owner,
			&agentID, &title, &mdl, &host, &cw, &or, &cu, &tools, &cur))
		u.Activity, u.GuardianID, u.OwnerID, u.IsMinor = strPtr(activity), strPtr(guardian), strPtr(owner), minor == 1
		if agentID.Valid {
			u.Agent = &model.AgentInfo{Title: title.String, Model: mdl.String, Host: host.String, ContextWindow: int(cw.Int64),
				OutputReservation: int(or.Int64), ContextUsed: int(cu.Int64), CurrentJobID: strPtr(cur)}
			db.unjson(tools.String, &u.Agent.Tools)
		}
		out = append(out, db.users.adopt(u))
	}
	db.must(rows.Err())
	return out
}

func writeUser(db *DB, u *model.User) {
	db.exec(`INSERT INTO users(id, username, display_name, account_type, avatar_color, status, activity, is_minor, guardian_id, owner_id)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username, display_name=excluded.display_name,
		account_type=excluded.account_type, avatar_color=excluded.avatar_color, status=excluded.status, activity=excluded.activity,
		is_minor=excluded.is_minor, guardian_id=excluded.guardian_id, owner_id=excluded.owner_id`,
		u.ID, u.Username, u.DisplayName, string(u.AccountType), u.AvatarColor, u.Status, nullable(u.Activity), b2i(u.IsMinor), nullable(u.GuardianID), nullable(u.OwnerID))
	if a := u.Agent; a != nil {
		db.exec(`INSERT INTO agent_profiles(user_id, title, model, host, context_window, output_reservation, context_used, tools, current_job_id)
			VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET title=excluded.title, model=excluded.model, host=excluded.host,
			context_window=excluded.context_window, output_reservation=excluded.output_reservation, context_used=excluded.context_used,
			tools=excluded.tools, current_job_id=excluded.current_job_id`,
			u.ID, a.Title, a.Model, a.Host, a.ContextWindow, a.OutputReservation, a.ContextUsed, mustJSON(a.Tools), nullable(a.CurrentJobID))
	} else {
		db.exec(`DELETE FROM agent_profiles WHERE user_id=?`, u.ID)
	}
}

// User returns an account, or nil.
func (db *DB) User(id string) *model.User {
	if u, ok := db.users.rows[id]; ok {
		return u
	}
	if us := db.scanUsers(db.query(`SELECT `+userCols+` WHERE u.id=?`, id)); len(us) == 1 {
		return us[0]
	}
	return nil
}

// AddUser inserts a new account (written at the next flush).
func (db *DB) AddUser(u *model.User) { db.users.add(db, u) }

// UsersByID loads several accounts at once; unknown ids are absent from the map.
func (db *DB) UsersByID(ids []string) map[string]*model.User {
	out := map[string]*model.User{}
	var missing []any
	for _, id := range ids {
		if u, ok := db.users.rows[id]; ok {
			out[id] = u
		} else if id != "" {
			missing = append(missing, id)
		}
	}
	for len(missing) > 0 {
		n := min(len(missing), 500)
		for _, u := range db.scanUsers(db.query(`SELECT `+userCols+` WHERE u.id IN (`+placeholders(n)+`)`, missing[:n]...)) {
			out[u.ID] = u
		}
		missing = missing[n:]
	}
	return out
}

// AllUsers loads every account (the guardrails' view; a household is small).
func (db *DB) AllUsers() map[string]*model.User {
	out := map[string]*model.User{}
	for _, u := range db.scanUsers(db.query(`SELECT ` + userCols + ` ORDER BY u.id`)) {
		out[u.ID] = u
	}
	return out
}

// UserByUsername finds an account by username, case-insensitively.
func (db *DB) UserByUsername(name string) *model.User {
	us := db.scanUsers(db.query(`SELECT `+userCols+` WHERE u.username = ? COLLATE NOCASE`, name))
	if len(us) == 0 {
		return nil
	}
	return us[0]
}

// HumanCount is the number of human accounts (0 means the server still needs its first owner).
func (db *DB) HumanCount() int {
	return int(db.scalarInt(`SELECT count(*) FROM users WHERE account_type='human'`))
}

// UserCount is the number of accounts of any kind.
func (db *DB) UserCount() int { return int(db.scalarInt(`SELECT count(*) FROM users`)) }

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// ---------------------------------------------------------------- workspaces

func (db *DB) scanGuilds(rows *sql.Rows) []*model.Guild {
	defer rows.Close()
	var out []*model.Guild
	for rows.Next() {
		g := &model.Guild{}
		var tpl sql.NullString
		db.must(rows.Scan(&g.ID, &g.Name, &g.IconColor, &g.OwnerID, &tpl))
		g.Template = strPtr(tpl)
		out = append(out, db.guilds.adopt(g))
	}
	db.must(rows.Err())
	return out
}

func writeGuild(db *DB, g *model.Guild) {
	db.exec(`INSERT INTO workspaces(id, name, icon_color, owner_id, template) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
		name=excluded.name, icon_color=excluded.icon_color, owner_id=excluded.owner_id, template=excluded.template`,
		g.ID, g.Name, g.IconColor, g.OwnerID, nullable(g.Template))
}

const guildCols = `SELECT w.id, w.name, w.icon_color, w.owner_id, w.template FROM workspaces w`

func (db *DB) Guild(id string) *model.Guild {
	if g, ok := db.guilds.rows[id]; ok {
		return g
	}
	if gs := db.scanGuilds(db.query(guildCols+` WHERE w.id=?`, id)); len(gs) == 1 {
		return gs[0]
	}
	return nil
}

func (db *DB) AddGuild(g *model.Guild) { db.guilds.add(db, g) }

// GuildsOf returns the workspaces a user is a member of, by id.
func (db *DB) GuildsOf(userID string) []*model.Guild {
	return db.scanGuilds(db.query(guildCols+` JOIN members m ON m.workspace_id = w.id WHERE m.user_id=? ORDER BY w.id`, userID))
}

// SharedGuildIDs returns the workspaces both users are members of, sorted.
func (db *DB) SharedGuildIDs(a, b string) []string {
	return db.strings(`SELECT a.workspace_id FROM members a JOIN members b ON b.workspace_id = a.workspace_id AND b.user_id=?
		WHERE a.user_id=? ORDER BY a.workspace_id`, b, a)
}

// GuildIDs returns every workspace id (host commands).
func (db *DB) GuildIDs() []string { return db.strings(`SELECT id FROM workspaces ORDER BY id`) }

// ---------------------------------------------------------------- multi-workspace (HS-UX-P2-10)

// WorkspaceRecord is a workspace plus its swarm assignment, the shape the multi-workspace service reads and writes.
// It is additive: the existing model.Guild and the workspaces table are unchanged, and the swarm id lives in its own
// table so a single-workspace install keeps working without a migration of existing rows.
type WorkspaceRecord struct {
	ID        string
	Name      string
	SwarmID   string
	IconColor string
	OwnerID   string
}

// AgentAccess says whether an agent may see and act in one workspace. CanAct without CanSee is refused by the store:
// an agent that cannot see a workspace cannot act in it.
type AgentAccess struct {
	AgentID string
	CanSee  bool
	CanAct  bool
}

// WorkspaceStore is the read/write surface the multi-workspace service needs. It is additive: *DB satisfies it, and a
// test fake can too, so the service can be exercised without a database.
type WorkspaceStore interface {
	WSAll() []WorkspaceRecord
	WSGet(id string) (WorkspaceRecord, bool)
	WSPut(w WorkspaceRecord)
	WSSwarmOf(id string) (string, bool)
	WSSetSwarm(id, swarm string)
	WSAgentsOf(id string) []AgentAccess
	WSSetAgentAccess(id string, a AgentAccess)
	WSRemoveAgent(id, agent string)
}

// *DB is a WorkspaceStore. The assertion keeps the two in step at compile time.
var _ WorkspaceStore = (*DB)(nil)

// ErrAgentDenied is what the backend gate returns when an agent is not allowed to act in a workspace.
var ErrAgentDenied = errors.New("store: agent is not allowed in this workspace")

// ErrEmptyAgent is returned when an access row names no agent.
var ErrEmptyAgent = errors.New("store: agent access names no agent")

// ensureMultiWorkspaceTables creates the two additive tables the multi-workspace service needs. They are created on
// first use so an existing single-workspace install picks them up without a separate migration step, and so the
// tables are present before any read or write touches them.
func (db *DB) ensureMultiWorkspaceTables() {
	db.exec(`CREATE TABLE IF NOT EXISTS workspace_swarm(workspace_id TEXT PRIMARY KEY, swarm_id TEXT NOT NULL)`)
	db.exec(`CREATE TABLE IF NOT EXISTS workspace_agents(workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL, can_see INTEGER NOT NULL, can_act INTEGER NOT NULL,
		PRIMARY KEY(workspace_id, agent_id))`)
}

// WSAll returns every workspace with its swarm assignment, ordered by id.
func (db *DB) WSAll() []WorkspaceRecord {
	db.ensureMultiWorkspaceTables()
	rows := db.query(`SELECT w.id, w.name, w.icon_color, w.owner_id, coalesce(s.swarm_id, '') FROM workspaces w
		LEFT JOIN workspace_swarm s ON s.workspace_id = w.id ORDER BY w.id`)
	defer rows.Close()
	var out []WorkspaceRecord
	for rows.Next() {
		var r WorkspaceRecord
		db.must(rows.Scan(&r.ID, &r.Name, &r.IconColor, &r.OwnerID, &r.SwarmID))
		out = append(out, r)
	}
	db.must(rows.Err())
	return out
}

// WSGet returns one workspace and its swarm assignment, or false when the id names no workspace.
func (db *DB) WSGet(id string) (WorkspaceRecord, bool) {
	db.ensureMultiWorkspaceTables()
	rows := db.query(`SELECT w.id, w.name, w.icon_color, w.owner_id, coalesce(s.swarm_id, '') FROM workspaces w
		LEFT JOIN workspace_swarm s ON s.workspace_id = w.id WHERE w.id=?`, id)
	defer rows.Close()
	if !rows.Next() {
		db.must(rows.Err())
		return WorkspaceRecord{}, false
	}
	var r WorkspaceRecord
	db.must(rows.Scan(&r.ID, &r.Name, &r.IconColor, &r.OwnerID, &r.SwarmID))
	db.must(rows.Err())
	return r, true
}

// WSPut inserts or updates a workspace row. It does not touch the swarm assignment; use WSSetSwarm for that.
func (db *DB) WSPut(w WorkspaceRecord) {
	db.ensureMultiWorkspaceTables()
	db.exec(`INSERT INTO workspaces(id, name, icon_color, owner_id, template) VALUES(?,?,?,?,NULL)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, icon_color=excluded.icon_color, owner_id=excluded.owner_id`,
		w.ID, w.Name, w.IconColor, w.OwnerID)
}

// WSSwarmOf returns the swarm a workspace is assigned to, or false when none is assigned.
func (db *DB) WSSwarmOf(id string) (string, bool) {
	db.ensureMultiWorkspaceTables()
	rows := db.query(`SELECT swarm_id FROM workspace_swarm WHERE workspace_id=?`, id)
	defer rows.Close()
	if !rows.Next() {
		db.must(rows.Err())
		return "", false
	}
	var s string
	db.must(rows.Scan(&s))
	db.must(rows.Err())
	return s, true
}

// WSSetSwarm assigns (or reassigns) a workspace to a swarm. An empty swarm id clears the assignment.
func (db *DB) WSSetSwarm(id, swarm string) {
	db.ensureMultiWorkspaceTables()
	if swarm == "" {
		db.exec(`DELETE FROM workspace_swarm WHERE workspace_id=?`, id)
		return
	}
	db.exec(`INSERT INTO workspace_swarm(workspace_id, swarm_id) VALUES(?,?) ON CONFLICT(workspace_id) DO UPDATE SET swarm_id=excluded.swarm_id`, id, swarm)
}

// WSAgentsOf returns the per-agent access rows of a workspace, ordered by agent id.
func (db *DB) WSAgentsOf(id string) []AgentAccess {
	db.ensureMultiWorkspaceTables()
	rows := db.query(`SELECT agent_id, can_see, can_act FROM workspace_agents WHERE workspace_id=? ORDER BY agent_id`, id)
	defer rows.Close()
	var out []AgentAccess
	for rows.Next() {
		var a AgentAccess
		var see, act int
		db.must(rows.Scan(&a.AgentID, &see, &act))
		a.CanSee, a.CanAct = see == 1, act == 1
		out = append(out, a)
	}
	db.must(rows.Err())
	return out
}

// WSSetAgentAccess records which agents may see and act in a workspace. An agent that may act but not see is refused
// with ErrEmptyAgent's sibling rule: the row is written with CanSee forced on so the invariant "act implies see"
// always holds. An empty agent id is refused.
func (db *DB) WSSetAgentAccess(id string, a AgentAccess) {
	if strings.TrimSpace(a.AgentID) == "" {
		db.must(ErrEmptyAgent)
		return
	}
	see := a.CanSee
	if a.CanAct {
		see = true
	}
	db.ensureMultiWorkspaceTables()
	db.exec(`INSERT INTO workspace_agents(workspace_id, agent_id, can_see, can_act) VALUES(?,?,?,?)
		ON CONFLICT(workspace_id, agent_id) DO UPDATE SET can_see=excluded.can_see, can_act=excluded.can_act`,
		id, a.AgentID, b2i(see), b2i(a.CanAct))
}

// WSRemoveAgent drops an agent's access row from a workspace. An id that names no row is not an error.
func (db *DB) WSRemoveAgent(id, agent string) {
	db.ensureMultiWorkspaceTables()
	db.exec(`DELETE FROM workspace_agents WHERE workspace_id=? AND agent_id=?`, id, agent)
}

// AgentMaySee reports whether an agent may see a workspace.
func (db *DB) AgentMaySee(workspaceID, agent string) bool {
	for _, a := range db.WSAgentsOf(workspaceID) {
		if a.AgentID == agent {
			return a.CanSee
		}
	}
	return false
}

// AgentMayAct reports whether an agent may act in a workspace.
func (db *DB) AgentMayAct(workspaceID, agent string) bool {
	for _, a := range db.WSAgentsOf(workspaceID) {
		if a.AgentID == agent {
			return a.CanAct
		}
	}
	return false
}

// EnforceAgentAccess is the backend gate: it refuses with ErrAgentDenied unless the agent may act in the workspace.
// It is the single place the production path calls, so access is enforced server-side and not only hidden in the UI.
func (db *DB) EnforceAgentAccess(workspaceID, agent string) error {
	if !db.AgentMayAct(workspaceID, agent) {
		return ErrAgentDenied
	}
	return nil
}

// MigrateSingleWorkspace moves a legacy single-workspace install into one default workspace, carrying over the swarm
// assignment and every agent access. It is idempotent: when the default workspace already exists it leaves the state
// untouched and reports false, so running it twice loses nothing. The legacy workspace id is kept as the default id
// when it is non-empty, so existing references keep resolving; otherwise "ws-default" is used.
func (db *DB) MigrateSingleWorkspace(legacy WorkspaceRecord, agents []AgentAccess) (bool, error) {
	db.ensureMultiWorkspaceTables()
	id := legacy.ID
	if strings.TrimSpace(id) == "" {
		id = "ws-default"
	}
	if _, ok := db.WSGet(id); ok {
		return false, nil
	}
	rec := legacy
	rec.ID = id
	if strings.TrimSpace(rec.Name) == "" {
		rec.Name = "Default"
	}
	db.WSPut(rec)
	if legacy.SwarmID != "" {
		db.WSSetSwarm(id, legacy.SwarmID)
	}
	for _, a := range agents {
		db.WSSetAgentAccess(id, a)
	}
	return true, nil
}

// ---------------------------------------------------------------- roles

const roleCols = `SELECT r.id, r.workspace_id, r.name, r.color, r.position, r.hoist, r.scope,
	(SELECT coalesce(sum(1 << p.bit), 0) FROM role_permissions p WHERE p.role_id = r.id) FROM roles r`

func (db *DB) scanRoles(rows *sql.Rows) []*model.Role {
	defer rows.Close()
	var out []*model.Role
	for rows.Next() {
		r := &model.Role{}
		var color sql.NullString
		var hoist int
		var bits int64
		db.must(rows.Scan(&r.ID, &r.GuildID, &r.Name, &color, &r.Position, &hoist, &r.Scope, &bits))
		r.Color, r.Hoist, r.Permissions = strPtr(color), hoist == 1, uint64(bits)
		out = append(out, db.roles.adopt(r))
	}
	db.must(rows.Err())
	return out
}

func writeRole(db *DB, r *model.Role) {
	db.exec(`INSERT INTO roles(id, workspace_id, name, color, position, hoist, scope) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
		workspace_id=excluded.workspace_id, name=excluded.name, color=excluded.color, position=excluded.position, hoist=excluded.hoist, scope=excluded.scope`,
		r.ID, r.GuildID, r.Name, nullable(r.Color), r.Position, b2i(r.Hoist), r.Scope)
	db.exec(`DELETE FROM role_permissions WHERE role_id=?`, r.ID)
	for bit := 0; bit < 63; bit++ {
		if r.Permissions&(1<<uint(bit)) != 0 {
			db.exec(`INSERT INTO role_permissions(role_id, bit) VALUES(?,?)`, r.ID, bit)
		}
	}
	if r.Permissions>>63 != 0 {
		db.must(errBit63)
	}
}

var errBit63 = &bitError{}

type bitError struct{}

func (*bitError) Error() string { return "permission bit 63 is not representable" }

func (db *DB) Role(id string) *model.Role {
	if r, ok := db.roles.rows[id]; ok {
		return r
	}
	if rs := db.scanRoles(db.query(roleCols+` WHERE id=?`, id)); len(rs) == 1 {
		return rs[0]
	}
	return nil
}

func (db *DB) AddRole(r *model.Role) { db.roles.add(db, r) }

// ErrRoleInUse is what RemoveRole returns (inside a *RoleInUseError) when a member still holds the role.
var ErrRoleInUse = errors.New("store: role is still held by members")

// RoleInUseError says which role RemoveRole refused to remove and how many members hold it. It carries no member
// ids and no names.
type RoleInUseError struct {
	RoleID  string
	Members int
}

func (e *RoleInUseError) Error() string {
	return fmt.Sprintf("store: role %s is still held by %d member(s)", e.RoleID, e.Members)
}

// Is makes errors.Is(err, ErrRoleInUse) true for every RoleInUseError.
func (e *RoleInUseError) Is(target error) bool { return target == ErrRoleInUse }

// RemoveRole removes a role and its own permission bits. A role that any member still holds is refused with a
// *RoleInUseError and nothing is recorded: the member_roles rows are never removed on the role's behalf (migration 4
// made that foreign key RESTRICT, so nothing cascades either). Pending changes are written first (db.query does that) so an assignment made
// or withdrawn earlier in this transaction counts. An id that names no role is not an error.
func (db *DB) RemoveRole(id string) error {
	db.mustWrite()
	n := 0
	rows := db.query(`SELECT count(*) FROM member_roles WHERE role_id=?`, id)
	for rows.Next() {
		db.must(rows.Scan(&n))
	}
	db.must(rows.Err())
	rows.Close()
	if n > 0 {
		return &RoleInUseError{RoleID: id, Members: n}
	}
	db.roles.remove(db, id)
	return nil
}
func (db *DB) rolePtrsOf(gid string) []*model.Role {
	return db.scanRoles(db.query(roleCols+` WHERE workspace_id=?`, gid))
}

// RolesOf returns a workspace's roles sorted by position, highest first (stable output for events).
func (db *DB) RolesOf(guildID string) []model.Role {
	var out []model.Role
	for _, r := range db.scanRoles(db.query(roleCols+` WHERE workspace_id=? ORDER BY r.position DESC, r.id`, guildID)) {
		out = append(out, *r)
	}
	return out
}

// ---------------------------------------------------------------- members

const memberCols = `SELECT m.workspace_id, m.user_id, m.joined_at,
	(SELECT json_group_array(mr.role_id ORDER BY mr.ord) FROM member_roles mr WHERE mr.workspace_id = m.workspace_id AND mr.user_id = m.user_id)
	FROM members m`

func (db *DB) scanMembers(rows *sql.Rows) []*model.Member {
	defer rows.Close()
	var out []*model.Member
	for rows.Next() {
		m := &model.Member{}
		var roles string
		var joined int64
		db.must(rows.Scan(&m.GuildID, &m.UserID, &joined, &roles))
		m.JoinedAt = millisToISO(joined)
		m.Roles = []string{}
		db.unjson(roles, &m.Roles)
		out = append(out, db.members.adopt(m))
	}
	db.must(rows.Err())
	return out
}

func writeMember(db *DB, m *model.Member) {
	db.exec(`INSERT INTO members(workspace_id, user_id, joined_at) VALUES(?,?,?) ON CONFLICT(workspace_id, user_id) DO UPDATE SET joined_at=excluded.joined_at`,
		m.GuildID, m.UserID, isoToMillis(m.JoinedAt))
	db.exec(`DELETE FROM member_roles WHERE workspace_id=? AND user_id=?`, m.GuildID, m.UserID)
	for i, rid := range m.Roles {
		db.exec(`INSERT OR IGNORE INTO member_roles(workspace_id, user_id, role_id, ord) VALUES(?,?,?,?)`, m.GuildID, m.UserID, rid, i)
	}
}

func (db *DB) Member(gid, uid string) *model.Member {
	if m, ok := db.members.rows[MKey(gid, uid)]; ok {
		return m
	}
	if ms := db.scanMembers(db.query(memberCols+` WHERE m.workspace_id=? AND m.user_id=?`, gid, uid)); len(ms) == 1 {
		return ms[0]
	}
	return nil
}

func (db *DB) AddMember(m *model.Member)    { db.members.add(db, m) }
func (db *DB) RemoveMember(gid, uid string) {
	db.flush()
	db.exec(`DELETE FROM member_roles WHERE workspace_id=? AND user_id=?`, gid, uid)
	db.members.remove(db, MKey(gid, uid))
}

// MemberRowsOf returns a workspace's members ordered by user id.
func (db *DB) MemberRowsOf(gid string) []*model.Member {
	return db.scanMembers(db.query(memberCols+` WHERE m.workspace_id=? ORDER BY m.user_id`, gid))
}

// MembersOf returns member user ids of a workspace, sorted.
func (db *DB) MembersOf(guildID string) []string {
	return db.strings(`SELECT user_id FROM members WHERE workspace_id=? ORDER BY user_id`, guildID)
}

// ---------------------------------------------------------------- channels

const channelCols = `SELECT c.id, c.workspace_id, c.name, c.kind, c.parent_id, c.position, c.topic,
	(SELECT json_group_array(r.user_id ORDER BY r.ord) FROM channel_recipients r WHERE r.channel_id = c.id),
	(SELECT json_group_array(a.user_id ORDER BY a.ord) FROM channel_agents a WHERE a.channel_id = c.id)
	FROM channels c`

func (db *DB) scanChannels(rows *sql.Rows) []*model.Channel {
	defer rows.Close()
	var out []*model.Channel
	for rows.Next() {
		c := &model.Channel{}
		var gid, parent sql.NullString
		var rec, agents string
		db.must(rows.Scan(&c.ID, &gid, &c.Name, &c.Kind, &parent, &c.Position, &c.Topic, &rec, &agents))
		c.GuildID, c.ParentID = strPtr(gid), strPtr(parent)
		db.unjson(rec, &c.Recipients)
		db.unjson(agents, &c.AgentIDs)
		if len(c.Recipients) == 0 {
			c.Recipients = nil
		}
		if len(c.AgentIDs) == 0 {
			c.AgentIDs = nil
		}
		out = append(out, db.channels.adopt(c))
	}
	db.must(rows.Err())
	return out
}

func writeChannel(db *DB, c *model.Channel) {
	db.exec(`INSERT INTO channels(id, workspace_id, name, kind, parent_id, position, topic) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
		workspace_id=excluded.workspace_id, name=excluded.name, kind=excluded.kind, parent_id=excluded.parent_id, position=excluded.position, topic=excluded.topic`,
		c.ID, nullable(c.GuildID), c.Name, c.Kind, nullable(c.ParentID), c.Position, c.Topic)
	db.exec(`DELETE FROM channel_recipients WHERE channel_id=?`, c.ID)
	for i, u := range c.Recipients {
		db.exec(`INSERT OR IGNORE INTO channel_recipients(channel_id, user_id, ord) VALUES(?,?,?)`, c.ID, u, i)
	}
	db.exec(`DELETE FROM channel_agents WHERE channel_id=?`, c.ID)
	for i, u := range c.AgentIDs {
		db.exec(`INSERT OR IGNORE INTO channel_agents(channel_id, user_id, ord) VALUES(?,?,?)`, c.ID, u, i)
	}
}

func (db *DB) Channel(id string) *model.Channel {
	if c, ok := db.channels.rows[id]; ok {
		return c
	}
	if cs := db.scanChannels(db.query(channelCols+` WHERE c.id=?`, id)); len(cs) == 1 {
		return cs[0]
	}
	return nil
}

func (db *DB) AddChannel(c *model.Channel) { db.channels.add(db, c) }

// ChannelsOf returns a workspace's channels by position.
func (db *DB) ChannelsOf(guildID string) []*model.Channel {
	return db.scanChannels(db.query(channelCols+` WHERE c.workspace_id=? ORDER BY c.position, c.id`, guildID))
}

// DMsOf returns the direct chats a user is in, by id.
func (db *DB) DMsOf(userID string) []*model.Channel {
	return db.scanChannels(db.query(channelCols+` WHERE c.kind='dm' AND c.id IN (SELECT channel_id FROM channel_recipients WHERE user_id=?) ORDER BY c.id`, userID))
}

// FindDM returns the most recent direct chat between two accounts, if any.
func (db *DB) FindDM(a, b string) *model.Channel {
	cs := db.FindDMs(a, b)
	if len(cs) == 0 {
		return nil
	}
	return cs[0]
}

// FindDMs returns all direct chats between two accounts, newest first.
func (db *DB) FindDMs(a, b string) []*model.Channel {
	return db.scanChannels(db.query(channelCols+` WHERE c.kind='dm' AND c.id IN (SELECT channel_id FROM channel_recipients WHERE user_id=?)
		AND c.id IN (SELECT channel_id FROM channel_recipients WHERE user_id=?) ORDER BY c.id DESC`, a, b))
}

// FindRoom finds a text room by name in a workspace.
func (db *DB) FindRoom(guildID, name string) *model.Channel {
	for _, c := range db.ChannelsOf(guildID) {
		if c.Kind == "text" && c.Name == name {
			return c
		}
	}
	return nil
}

// ---------------------------------------------------------------- messages

const messageCols = `SELECT id, channel_id, author_id, content, created_at, streaming, tool_calls, kind, approval_id, job_id FROM messages`

func (db *DB) scanMessages(rows *sql.Rows) []*model.Message {
	defer rows.Close()
	var out []*model.Message
	for rows.Next() {
		m := &model.Message{}
		var streaming int
		var tools string
		var ap, job sql.NullString
		var created int64
		db.must(rows.Scan(&m.ID, &m.ChannelID, &m.AuthorID, &m.Content, &created, &streaming, &tools, &m.Kind, &ap, &job))
		m.CreatedAt = millisToISO(created)
		m.Streaming, m.ApprovalID, m.JobID = streaming == 1, ap.String, job.String
		db.unjson(tools, &m.ToolCalls)
		if len(m.ToolCalls) == 0 {
			m.ToolCalls = nil
		}
		out = append(out, db.messages.adopt(m))
	}
	db.must(rows.Err())
	return out
}

func writeMessage(db *DB, m *model.Message) {
	db.exec(`INSERT INTO messages(id, channel_id, seq, author_id, content, created_at, streaming, kind, approval_id, job_id, tool_calls)
		VALUES(?, ?, (SELECT coalesce(max(seq), 0) + 1 FROM messages WHERE channel_id = ?), ?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET author_id=excluded.author_id, content=excluded.content, created_at=excluded.created_at,
		streaming=excluded.streaming, kind=excluded.kind, approval_id=excluded.approval_id, job_id=excluded.job_id, tool_calls=excluded.tool_calls`,
		m.ID, m.ChannelID, m.ChannelID, m.AuthorID, m.Content, isoToMillis(m.CreatedAt), b2i(m.Streaming), m.Kind, nullIfEmpty(m.ApprovalID), nullIfEmpty(m.JobID), mustJSON(m.ToolCalls))
}

// Messages returns a channel's messages, oldest first.
func (db *DB) Messages(channelID string) []*model.Message {
	return db.scanMessages(db.query(messageCols+` WHERE channel_id=? ORDER BY seq`, channelID))
}

// MessagesBefore returns up to limit messages older than the message before (the newest when before is ""), oldest
// first.
func (db *DB) MessagesBefore(channelID, before string, limit int) []*model.Message {
	inner := `SELECT id FROM messages WHERE channel_id=?`
	args := []any{channelID}
	if before != "" {
		inner += ` AND seq < (SELECT seq FROM messages WHERE id=? AND channel_id=?)`
		args = append(args, before, channelID)
	}
	inner += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	return db.scanMessages(db.query(messageCols+` WHERE id IN (`+inner+`) ORDER BY seq`, args...))
}

// Message finds a message by channel and id.
func (db *DB) Message(channelID, id string) *model.Message {
	if m, ok := db.messages.rows[id]; ok {
		if m.ChannelID == channelID {
			return m
		}
		return nil
	}
	if ms := db.scanMessages(db.query(messageCols+` WHERE id=? AND channel_id=?`, id, channelID)); len(ms) == 1 {
		return ms[0]
	}
	return nil
}

// AddMessage appends a message to its channel. It is written at once, so channel order (seq) is the order of the
// AddMessage calls.
func (db *DB) AddMessage(m *model.Message) { db.messages.add(db, m); db.flush() }

// ---------------------------------------------------------------- approvals

const approvalCols = `SELECT id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at FROM approvals`

func (db *DB) scanApprovals(rows *sql.Rows) []*model.Approval {
	defer rows.Close()
	var out []*model.Approval
	for rows.Next() {
		a := &model.Approval{}
		var decided sql.NullInt64
		var created int64
		db.must(rows.Scan(&a.ID, &a.GuildID, &a.ChannelID, &a.RequesterID, &a.ApproverID, &a.Summary, &a.Reason, &a.Status, &created, &decided))
		a.CreatedAt = millisToISO(created)
		a.DecidedAt = millisISOStrPtr(decided)
		out = append(out, db.approvals.adopt(a))
	}
	db.must(rows.Err())
	return out
}

func writeApproval(db *DB, a *model.Approval) {
	db.exec(`INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET workspace_id=excluded.workspace_id, channel_id=excluded.channel_id,
		requester_id=excluded.requester_id, approver_id=excluded.approver_id, summary=excluded.summary, reason=excluded.reason,
		status=excluded.status, created_at=excluded.created_at, decided_at=excluded.decided_at`,
		a.ID, a.GuildID, a.ChannelID, a.RequesterID, a.ApproverID, a.Summary, a.Reason, a.Status, isoToMillis(a.CreatedAt), isoMillisPtr(a.DecidedAt))
}

func (db *DB) Approval(id string) *model.Approval {
	if a, ok := db.approvals.rows[id]; ok {
		return a
	}
	if as := db.scanApprovals(db.query(approvalCols+` WHERE id=?`, id)); len(as) == 1 {
		return as[0]
	}
	return nil
}

func (db *DB) AddApproval(a *model.Approval) { db.approvals.add(db, a) }

// DecideApproval records a final decision (approved or denied) on a pending approval and stamps decided_at. A
// decided approval — including an expired one — stays final: the decision is refused and the row is left untouched.
// It reports whether the row changed.
func (db *DB) DecideApproval(id, status string) bool {
	a := db.Approval(id)
	if a == nil || a.Status != model.ApprovalPending {
		return false
	}
	a.Status = status
	a.DecidedAt = ptr(db.NowISO())
	return true
}

// ExpireApproval ends a pending approval as expired and stamps decided_at. Only a pending row changes: an approved,
// denied, canceled or already expired approval stays final and can never be approved or denied afterwards. It reports
// whether the row changed.
func (db *DB) ExpireApproval(id string) bool { return db.DecideApproval(id, model.ApprovalExpired) }

// ApprovalsInGuilds returns the approvals of the given workspaces, by id.
func (db *DB) ApprovalsInGuilds(gids []string) []*model.Approval {
	if len(gids) == 0 {
		return nil
	}
	args := make([]any, len(gids))
	for i, g := range gids {
		args[i] = g
	}
	return db.scanApprovals(db.query(approvalCols+` WHERE workspace_id IN (`+placeholders(len(gids))+`) ORDER BY id`, args...))
}

// ---------------------------------------------------------------- jobs

const jobCols = `SELECT id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, created_at, updated_at,
	note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id,
	tool_calls, output, history FROM jobs`

func (db *DB) scanJobs(rows *sql.Rows) []*model.Job {
	defer rows.Close()
	var out []*model.Job
	for rows.Next() {
		j := &model.Job{}
		var worker, gid, ch, agent, ap, msg sql.NullString
		var plan, tools, hist string
		var need, grants int64
		var created, updated int64
		db.must(rows.Scan(&j.ID, &j.Title, &j.Project, &j.Status, &worker, &j.RequestedBy, &j.Phase, &j.Progress, &j.TokensIn, &j.TokensOut,
			&created, &updated, &j.Note, &j.Kind, &gid, &ch, &agent, &j.Prompt, &plan, &need, &grants, &ap, &j.ApprovedBy, &j.Adapter,
			&j.Worker, &msg, &tools, &j.Output, &hist))
		j.CreatedAt, j.UpdatedAt = millisToISO(created), millisToISO(updated)
		j.WorkerID, j.GuildID, j.ChannelID, j.AgentID, j.ApprovalID, j.MessageID = strPtr(worker), gid.String, ch.String, agent.String, ap.String, msg.String
		j.Need, j.Grants = uint64(need), uint64(grants)
		db.unjson(plan, &j.Plan)
		db.unjson(tools, &j.ToolCalls)
		db.unjson(hist, &j.History)
		if len(j.Plan) == 0 {
			j.Plan = nil
		}
		if len(j.ToolCalls) == 0 {
			j.ToolCalls = nil
		}
		if len(j.History) == 0 {
			j.History = nil
		}
		out = append(out, db.jobs.adopt(j))
	}
	db.must(rows.Err())
	return out
}

func writeJob(db *DB, j *model.Job) {
	db.exec(`INSERT INTO jobs(id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, created_at, updated_at,
		note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id, tool_calls,
		output, history) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,
		project=excluded.project, status=excluded.status, worker_id=excluded.worker_id, requested_by=excluded.requested_by, phase=excluded.phase,
		progress=excluded.progress, tokens_in=excluded.tokens_in, tokens_out=excluded.tokens_out, created_at=excluded.created_at,
		updated_at=excluded.updated_at, note=excluded.note, kind=excluded.kind, workspace_id=excluded.workspace_id, channel_id=excluded.channel_id,
		agent_id=excluded.agent_id, prompt=excluded.prompt, plan=excluded.plan, need=excluded.need, grants=excluded.grants,
		approval_id=excluded.approval_id, approved_by=excluded.approved_by, adapter=excluded.adapter, worker=excluded.worker,
		message_id=excluded.message_id, tool_calls=excluded.tool_calls, output=excluded.output, history=excluded.history`,
		j.ID, j.Title, j.Project, j.Status, nullable(j.WorkerID), j.RequestedBy, j.Phase, j.Progress, j.TokensIn, j.TokensOut, isoToMillis(j.CreatedAt), isoToMillis(j.UpdatedAt),
		j.Note, j.Kind, nullIfEmpty(j.GuildID), nullIfEmpty(j.ChannelID), nullIfEmpty(j.AgentID), j.Prompt, mustJSON(j.Plan), int64(j.Need), int64(j.Grants),
		nullIfEmpty(j.ApprovalID), j.ApprovedBy, j.Adapter, j.Worker, nullIfEmpty(j.MessageID), mustJSON(j.ToolCalls), j.Output, mustJSON(j.History))
}

func (db *DB) Job(id string) *model.Job {
	if j, ok := db.jobs.rows[id]; ok {
		return j
	}
	if js := db.scanJobs(db.query(jobCols+` WHERE id=?`, id)); len(js) == 1 {
		return js[0]
	}
	return nil
}

func (db *DB) AddJob(j *model.Job) { db.jobs.add(db, j) }

// JobsWithStatus returns the jobs in any of the given statuses, by id.
func (db *DB) JobsWithStatus(statuses ...string) []*model.Job {
	args := make([]any, len(statuses))
	for i, s := range statuses {
		args[i] = s
	}
	return db.scanJobs(db.query(jobCols+` WHERE status IN (`+placeholders(len(statuses))+`) ORDER BY id`, args...))
}

// JobByApproval returns the job held behind an approval, if any.
func (db *DB) JobByApproval(approvalID string) *model.Job {
	js := db.scanJobs(db.query(jobCols+` WHERE approval_id=? ORDER BY id LIMIT 1`, approvalID))
	if len(js) == 0 {
		return nil
	}
	return js[0]
}

// jobCandidates narrows the jobs a user might see (JobVisible decides).
func (db *DB) jobCandidates(me string) []*model.Job {
	if me == "" {
		return db.scanJobs(db.query(jobCols + ` ORDER BY id`))
	}
	return db.scanJobs(db.query(jobCols+` WHERE requested_by=?1 OR workspace_id IN (SELECT workspace_id FROM members WHERE user_id=?1)
		OR channel_id IN (SELECT channel_id FROM channel_recipients WHERE user_id=?1) OR approval_id IN (SELECT id FROM approvals WHERE approver_id=?1)
		ORDER BY id`, me))
}

// ---------------------------------------------------------------- audit log (append-only)

func (db *DB) AddAudit(e *model.AuditEntry) {
	db.mustWrite() // before the timestamp is converted, so a write in a read-only view reports ErrReadOnly
	db.exec(`INSERT INTO audit_log(id, workspace_id, actor_id, action, target, detail, outcome, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		e.ID, e.GuildID, e.ActorID, e.Action, e.Target, e.Detail, e.Outcome, isoToMillis(e.CreatedAt))
}

// AuditOf returns a workspace's audit log, newest first.
func (db *DB) AuditOf(gid string, limit int) []model.AuditEntry {
	rows := db.query(`SELECT id, workspace_id, actor_id, action, target, detail, outcome, created_at FROM audit_log WHERE workspace_id=? ORDER BY seq DESC LIMIT ?`, gid, limit)
	defer rows.Close()
	out := []model.AuditEntry{}
	for rows.Next() {
		var e model.AuditEntry
		var created int64
		db.must(rows.Scan(&e.ID, &e.GuildID, &e.ActorID, &e.Action, &e.Target, &e.Detail, &e.Outcome, &created))
		e.CreatedAt = millisToISO(created)
		out = append(out, e)
	}
	db.must(rows.Err())
	return out
}

// ---------------------------------------------------------------- layout

func (db *DB) Layout() []model.LayoutItem {
	rows := db.query(`SELECT kind, item_id, name, color, guilds FROM layout ORDER BY ord`)
	defer rows.Close()
	out := []model.LayoutItem{}
	for rows.Next() {
		var l model.LayoutItem
		var color sql.NullString
		var gs string
		db.must(rows.Scan(&l.Kind, &l.ID, &l.Name, &color, &gs))
		l.Color = strPtr(color)
		db.unjson(gs, &l.Guilds)
		if len(l.Guilds) == 0 {
			l.Guilds = nil
		}
		out = append(out, l)
	}
	db.must(rows.Err())
	return out
}

// SetLayout replaces the rail layout.
func (db *DB) SetLayout(items []model.LayoutItem) {
	db.exec(`DELETE FROM layout`)
	for i, l := range items {
		db.exec(`INSERT INTO layout(ord, kind, item_id, name, color, guilds) VALUES(?,?,?,?,?,?)`, i, l.Kind, l.ID, l.Name, nullable(l.Color), mustJSON(l.Guilds))
	}
}

// AppendLayout adds one item at the end of the rail.
func (db *DB) AppendLayout(l model.LayoutItem) {
	db.exec(`INSERT INTO layout(ord, kind, item_id, name, color, guilds) VALUES((SELECT coalesce(max(ord), -1) + 1 FROM layout),?,?,?,?,?)`,
		l.Kind, l.ID, l.Name, nullable(l.Color), mustJSON(l.Guilds))
}
