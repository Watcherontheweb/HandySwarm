package store

import (
	"sort"
	"strings"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/seed"
)

// World builds the guardrails view of one workspace, or nil: its roles, members and every account.
func (db *DB) World(guildID string) *guardrails.World {
	g := db.Guild(guildID)
	if g == nil {
		return nil
	}
	w := &guardrails.World{Guild: g, Roles: map[string]*model.Role{}, Members: map[string]*model.Member{}}
	for _, r := range db.rolePtrsOf(guildID) {
		w.Roles[r.ID] = r
	}
	for _, m := range db.MemberRowsOf(guildID) {
		w.Members[m.UserID] = m
	}
	// Every account: the policy also judges people and agents who are NOT members (an agent from another workspace
	// is refused as "not in this workspace", not as unknown). A household has a few dozen accounts at most.
	w.Users = db.AllUsers()
	return w
}

// withOwnersAndGuardians loads the accounts and, transitively, their owners and guardians.
func (db *DB) withOwnersAndGuardians(ids []string) map[string]*model.User {
	out := map[string]*model.User{}
	for len(ids) > 0 {
		var next []string
		for id, u := range db.UsersByID(ids) {
			if _, ok := out[id]; ok {
				continue
			}
			out[id] = u
			for _, p := range []*string{u.OwnerID, u.GuardianID} {
				if p != nil {
					if _, ok := out[*p]; !ok {
						next = append(next, *p)
					}
				}
			}
		}
		ids = next
	}
	return out
}

// TemplateChanges is what ApplyTemplate changed, for gateway events.
type TemplateChanges struct {
	NewChannels []*model.Channel
	Members     []*model.Member
	ByKey       map[string]string
}

func assignKey(t *seed.Template, g *model.Guild, u *model.User) string {
	switch {
	case g.OwnerID == u.ID:
		return t.Assign.Owner
	case u.AccountType == model.Agent:
		return t.Assign.Agent
	case u.IsMinor:
		return t.Assign.Minor
	default:
		return t.Assign.Adult
	}
}

// ApplyTemplate replaces a workspace's role ladder, adds missing rooms and re-roles members (mock applyTemplate).
func (db *DB) ApplyTemplate(guildID string, t *seed.Template) TemplateChanges {
	g := db.Guild(guildID)
	members := db.MemberRowsOf(guildID)
	for _, r := range db.rolePtrsOf(guildID) {
		// Since migration 4 a role's foreign keys are RESTRICT: the member_roles and role_permissions rows that used to
		// cascade away with it are deleted here, first. (The members are all marked dirty below, so their role rows are
		// written again, pointing at the new roles, when the transaction flushes.)
		db.flush()
		db.exec(`DELETE FROM member_roles WHERE role_id=?`, r.ID)
		db.exec(`DELETE FROM role_permissions WHERE role_id=?`, r.ID)
		db.must(db.RemoveRole(r.ID))
	}
	db.AddRole(&model.Role{ID: guildID, GuildID: guildID, Name: "@everyone", Position: 0, Permissions: t.Everyone, Scope: "any"})
	ch := TemplateChanges{ByKey: map[string]string{}}
	for _, tr := range t.Roles {
		rid := guildID + "-r-" + tr.Key
		ch.ByKey[tr.Key] = rid
		db.AddRole(&model.Role{ID: rid, GuildID: guildID, Name: tr.Name, Color: ptr(tr.Color), Position: tr.Position, Permissions: tr.Permissions, Hoist: tr.Hoist, Scope: tr.Scope})
	}
	pos := len(db.ChannelsOf(guildID))
	for _, f := range t.Folders {
		var cat *model.Channel
		for _, c := range db.ChannelsOf(guildID) {
			if c.Kind == "category" && strings.EqualFold(c.Name, f.Name) {
				cat = c
				break
			}
		}
		if cat == nil {
			cat = &model.Channel{ID: db.ID("c"), GuildID: ptr(guildID), Name: f.Name, Kind: "category", Position: pos}
			pos++
			db.AddChannel(cat)
			ch.NewChannels = append(ch.NewChannels, cat)
		}
		for _, room := range f.Rooms {
			if db.FindRoom(guildID, room.Name) != nil {
				continue
			}
			c := &model.Channel{ID: db.ID("c"), GuildID: ptr(guildID), Name: room.Name, Kind: "text", ParentID: ptr(cat.ID), Position: pos, Topic: room.Topic}
			pos++
			db.AddChannel(c)
			ch.NewChannels = append(ch.NewChannels, c)
		}
	}
	users := db.UsersByID(db.MembersOf(guildID))
	for _, m := range members {
		m.Roles = []string{ch.ByKey[assignKey(t, g, users[m.UserID])]}
		db.members.dirty[MKey(m.GuildID, m.UserID)] = true // the old role rows were deleted above
		ch.Members = append(ch.Members, m)
	}
	g.Template = ptr(t.ID)
	return ch
}

// TemplatePreview is the dry run the Templates tab shows.
type TemplatePreview struct {
	Template string   `json:"template"`
	Removes  []string `json:"removes"`
	Roles    []struct {
		Name     string  `json:"name"`
		Color    string  `json:"color"`
		Position int     `json:"position"`
		Scope    string  `json:"scope"`
		Note     *string `json:"note"`
	} `json:"roles"`
	Rooms []struct {
		Folder string `json:"folder"`
		Name   string `json:"name"`
		Exists bool   `json:"exists"`
	} `json:"rooms"`
	Assignments []struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	} `json:"assignments"`
}

func (db *DB) TemplatePreview(guildID string, t *seed.Template) TemplatePreview {
	p := TemplatePreview{Template: t.ID, Removes: []string{}}
	names := map[string]bool{}
	for _, c := range db.ChannelsOf(guildID) {
		names[strings.ToLower(c.Name)] = true
	}
	for _, f := range t.Folders {
		for _, r := range f.Rooms {
			p.Rooms = append(p.Rooms, struct {
				Folder string `json:"folder"`
				Name   string `json:"name"`
				Exists bool   `json:"exists"`
			}{f.Name, r.Name, names[r.Name]})
		}
	}
	g := db.Guild(guildID)
	ids := db.MembersOf(guildID)
	users := db.UsersByID(ids)
	for _, uid := range ids {
		k := assignKey(t, g, users[uid])
		name := "?"
		for _, r := range t.Roles {
			if r.Key == k {
				name = r.Name
			}
		}
		p.Assignments = append(p.Assignments, struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		}{uid, name})
	}
	for _, r := range db.RolesOf(guildID) {
		if r.ID != guildID {
			p.Removes = append(p.Removes, r.Name)
		}
	}
	for _, r := range t.Roles {
		var note *string
		if r.Note != "" {
			note = ptr(r.Note)
		}
		p.Roles = append(p.Roles, struct {
			Name     string  `json:"name"`
			Color    string  `json:"color"`
			Position int     `json:"position"`
			Scope    string  `json:"scope"`
			Note     *string `json:"note"`
		}{r.Name, r.Color, r.Position, r.Scope, note})
	}
	return p
}

// SeedDemo loads the demo household, mirroring the mock server's seed() exactly so the Go shim and the mock show the
// same world. It sets no passwords: the caller adds credentials (skein-shim -seed-demo uses SKEIN_DEMO_PASSWORD).
func (db *DB) SeedDemo() {
	s := db.Seed
	for i := range s.Users {
		u := s.Users[i]
		db.AddUser(&u)
	}
	for _, j := range s.Jobs {
		job := j.Job
		job.CreatedAt, job.UpdatedAt = db.Ago(j.CreatedMinAgo), db.Ago(j.UpdatedMinAgo)
		job.GuildID = "g-skein" // the seeded queue is the SkeinWorks project's
		db.AddJob(&job)
	}
	db.SetLayout(s.Layout)
	for _, g := range s.Guilds {
		db.AddGuild(&model.Guild{ID: g.ID, Name: g.Name, IconColor: g.IconColor, OwnerID: g.OwnerID})
		for _, u := range g.Members {
			db.AddMember(&model.Member{GuildID: g.ID, UserID: u, Roles: []string{}, JoinedAt: db.Ago(10_000)})
		}
		ch := db.ApplyTemplate(g.ID, s.TemplateByID(g.Template))
		for u, k := range s.RoleOverrides[g.ID] {
			db.Member(g.ID, u).Roles = []string{ch.ByKey[k]}
		}
	}
	var delivery *string
	for _, c := range db.ChannelsOf("g-skein") {
		if c.Name == "Delivery" {
			delivery = ptr(c.ID)
		}
	}
	db.AddChannel(&model.Channel{ID: "c-m6-spike", GuildID: ptr("g-skein"), Name: "m6-gui-spike", Kind: "text", ParentID: delivery, Position: 99,
		Topic: "Topic room: Aide, Coordinator, Coder One and Checker working the M6 spike", AgentIDs: []string{"a-coordinator", "a-coder-1", "a-checker", "a-aide"}})
	byChannel := map[string][]*model.Message{}
	for _, gid := range sortedKeys(s.SeedMessages) {
		for _, sm := range s.SeedMessages[gid] {
			c := db.FindRoom(gid, sm.Channel)
			if c == nil {
				continue
			}
			m := &model.Message{ID: db.ID("m"), ChannelID: c.ID, AuthorID: sm.Author, Content: sm.Content, CreatedAt: db.Ago(sm.MinAgo)}
			for _, t := range sm.Tools {
				m.ToolCalls = append(m.ToolCalls, model.ToolCall{ID: db.ID("tc"), Name: t.Name, Args: t.Args, Status: t.Status, Result: t.Result, DurationMS: t.MS})
			}
			byChannel[c.ID] = append(byChannel[c.ID], m)
		}
	}
	homework := db.FindRoom("g-home", "homework")
	approver, why := guardrails.RouteApproval(*db.World("g-home"), "a-homework")
	ap := &model.Approval{ID: "ap-1", GuildID: "g-home", ChannelID: homework.ID, RequesterID: "a-homework", ApproverID: approver.ID,
		Summary: `Web Access for one search: "volcano pictures for a school report"`, Reason: why, Status: "pending", CreatedAt: db.Ago(8)}
	db.AddApproval(ap)
	// The job behind ap-1: planned and held by the guardrails, never dispatched until Madam approves it.
	hw := &model.Job{ID: "HW-1", Title: "volcano pictures for a school report", Project: "Homework", Status: model.JobAwaitingApproval, RequestedBy: "u-miss",
		Phase: "awaiting approval", CreatedAt: db.Ago(8), UpdatedAt: db.Ago(8), Note: "Waiting for " + approver.DisplayName + ": " + why,
		Kind: "mention", GuildID: "g-home", ChannelID: homework.ID, AgentID: "a-homework", Prompt: "Can you find volcano pictures for my school report?",
		Plan: []model.PlannedTool{{Name: "search_web", Args: `"volcano pictures for kids" safe=strict`, Need: perms.WebAccess | perms.UseTools}},
		Need: perms.WebAccess | perms.UseTools, ApprovalID: ap.ID,
		History: []model.JobTransition{{Status: model.JobAwaitingApproval, At: db.Ago(8), Note: "held for " + approver.DisplayName}}}
	hw.WorkerID = ptr("a-homework")
	db.AddJob(hw)
	byChannel[homework.ID] = append(byChannel[homework.ID], &model.Message{ID: db.ID("m"), ChannelID: homework.ID, AuthorID: "a-homework", CreatedAt: db.Ago(8), Kind: "approval", ApprovalID: ap.ID,
		Content:   "I can help with that, but searching the web needs permission. Because I act for Miss, I have asked her guardian.",
		ToolCalls: []model.ToolCall{{ID: db.ID("tc"), Name: "search_web", Args: `"volcano pictures for kids"`, Status: "blocked", Result: "Blocked: Web Access is outside Miss's permissions. Approval requested.", DurationMS: 3}}})
	for _, d := range s.DMSeeds {
		c := &model.Channel{ID: "dm-" + d.Agent, Kind: "dm", Recipients: []string{"u-owner", d.Agent}}
		db.AddChannel(c)
		for _, m := range d.Messages {
			byChannel[c.ID] = append(byChannel[c.ID], &model.Message{ID: db.ID("m"), ChannelID: c.ID, AuthorID: m.Author, Content: m.Content, CreatedAt: db.Ago(m.MinAgo)})
		}
	}
	for _, cid := range sortedKeys(byChannel) {
		list := byChannel[cid]
		sort.SliceStable(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
		c := db.Channel(cid)
		seen := map[string]bool{}
		for _, m := range list {
			db.AddMessage(m)
			if c.Kind == "text" && c.ID != "c-m6-spike" && !seen[m.AuthorID] {
				if u := db.User(m.AuthorID); u != nil && u.AccountType == model.Agent {
					seen[u.ID] = true
					c.AgentIDs = append(c.AgentIDs, u.ID)
				}
			}
		}
	}
	// Seeded audit history, oldest first (the log is read newest first).
	for _, e := range []model.AuditEntry{
		{GuildID: "g-skein", ActorID: "u-owner", Action: "template.apply", Target: "Corporate", Detail: "6 roles, 5 rooms", Outcome: "allowed", CreatedAt: db.Ago(9_000)},
		{GuildID: "g-home", ActorID: "u-owner", Action: "template.apply", Target: "Family", Detail: "6 roles, 4 rooms", Outcome: "allowed", CreatedAt: db.Ago(9_000)},
		{GuildID: "g-home", ActorID: "u-madam", Action: "role.update", Target: "Head of Household", Detail: "Tried to add Spend Credits: role is at or above her highest role", Outcome: "blocked", CreatedAt: db.Ago(60)},
	} {
		e.ID = db.ID("au")
		db.AddAudit(&e)
	}
	db.SetServerOwner("u-owner")
}

// Ready builds the READY payload for one user: only their workspaces, rooms and DMs.
func (db *DB) Ready(me string) model.ReadyPayload {
	r := model.ReadyPayload{UserID: me, Users: []model.User{}, Guilds: []model.Guild{}, Channels: []model.Channel{}, Roles: []model.Role{}, Members: []model.Member{}, Layout: []model.LayoutItem{}, Approvals: []model.Approval{}, Jobs: []model.Job{}}
	gids := map[string]bool{}
	var gidList []string
	for _, g := range db.GuildsOf(me) {
		gids[g.ID] = true
		gidList = append(gidList, g.ID)
		r.Guilds = append(r.Guilds, *g)
	}
	// Users: only people and agents the viewer shares a workspace or a chat with, plus their owners and guardians
	// (needed to show caps and routing). Accounts elsewhere on the server stay invisible.
	seen := []string{me}
	var chans []*model.Channel
	for _, gid := range gidList {
		chans = append(chans, db.ChannelsOf(gid)...)
		for _, m := range db.MemberRowsOf(gid) {
			r.Members = append(r.Members, *m)
			seen = append(seen, m.UserID)
		}
		for _, role := range db.rolePtrsOf(gid) {
			r.Roles = append(r.Roles, *role)
		}
	}
	for _, c := range db.DMsOf(me) {
		chans = append(chans, c)
		seen = append(seen, c.Recipients...)
	}
	sort.Slice(chans, func(i, j int) bool { return chans[i].ID < chans[j].ID })
	for _, c := range chans {
		r.Channels = append(r.Channels, *c)
	}
	users := db.withOwnersAndGuardians(seen)
	for _, id := range sortedKeys(users) {
		r.Users = append(r.Users, *users[id])
	}
	sort.Slice(r.Roles, func(i, j int) bool { return r.Roles[i].ID < r.Roles[j].ID })
	sort.Slice(r.Members, func(i, j int) bool {
		return MKey(r.Members[i].GuildID, r.Members[i].UserID) < MKey(r.Members[j].GuildID, r.Members[j].UserID)
	})
	for _, l := range db.Layout() {
		if l.Kind == "folder" {
			var gs []string
			for _, g := range l.Guilds {
				if gids[g] {
					gs = append(gs, g)
				}
			}
			if len(gs) > 0 {
				l.Guilds = gs
				r.Layout = append(r.Layout, l)
			}
		} else if gids[l.ID] {
			r.Layout = append(r.Layout, l)
		}
	}
	for _, a := range db.ApprovalsInGuilds(gidList) {
		r.Approvals = append(r.Approvals, *a)
	}
	for _, j := range db.jobCandidates(me) {
		if db.JobVisible(j, me) {
			r.Jobs = append(r.Jobs, j.Clone())
		}
	}
	return r
}

// JobVisible: a job in a DM is seen by the DM's two parties (and the approver, if any); any other job by the
// members of its workspace. "" (internal) sees everything.
func (db *DB) JobVisible(j *model.Job, me string) bool {
	if me == "" || j.RequestedBy == me {
		return true
	}
	if c := db.Channel(j.ChannelID); c != nil && c.Kind == "dm" {
		if contains(c.Recipients, me) {
			return true
		}
		if a := db.Approval(j.ApprovalID); a != nil && a.ApproverID == me {
			return true
		}
		return false
	}
	return j.GuildID != "" && db.Member(j.GuildID, me) != nil
}

// JobAudience is who receives a job's events (see JobVisible).
func (db *DB) JobAudience(j *model.Job) map[string]bool {
	out := map[string]bool{j.RequestedBy: true}
	if c := db.Channel(j.ChannelID); c != nil && c.Kind == "dm" {
		for _, u := range c.Recipients {
			out[u] = true
		}
		if a := db.Approval(j.ApprovalID); a != nil {
			out[a.ApproverID] = true
		}
		return out
	}
	if j.GuildID != "" {
		for _, u := range db.MembersOf(j.GuildID) {
			out[u] = true
		}
	}
	return out
}

// RemoveGuild deletes a workspace and everything that belongs to it, children first. Every foreign key is RESTRICT
// since migration 4, so nothing here happens by cascade: each dependent table is named, in an order that never
// leaves a reference dangling. Users, direct chats (they belong to no workspace), the server owner and the audit log
// are not touched. Anything outside the workspace that still points into it (for example an approval from another
// workspace on one of its channels) makes the delete fail with a foreign key error, which is the point.
func (db *DB) RemoveGuild(id string) {
	db.mustWrite()
	db.flush() // settle what this transaction already changed, so the deletes below see it
	inWS := `(SELECT id FROM channels WHERE workspace_id=?)`
	for _, st := range []string{
		`DELETE FROM messages WHERE channel_id IN ` + inWS + ` OR approval_id IN (SELECT id FROM approvals WHERE workspace_id=?)
			OR job_id IN (SELECT id FROM jobs WHERE workspace_id=? OR channel_id IN ` + inWS + `)`,
		`DELETE FROM jobs WHERE workspace_id=? OR channel_id IN ` + inWS + ` OR approval_id IN (SELECT id FROM approvals WHERE workspace_id=?)`,
		`DELETE FROM approvals WHERE workspace_id=?`,
		`DELETE FROM channel_recipients WHERE channel_id IN ` + inWS,
		`DELETE FROM channel_agents WHERE channel_id IN ` + inWS,
	} {
		db.exec(st, repeatArg(id, strings.Count(st, "?"))...)
	}
	// channels: leaves first, so a category goes after the rooms inside it
	for {
		n, _ := db.exec(`DELETE FROM channels WHERE workspace_id=? AND id NOT IN (SELECT parent_id FROM channels WHERE parent_id IS NOT NULL)`, id).RowsAffected()
		if n == 0 {
			break
		}
	}
	db.exec(`DELETE FROM channels WHERE workspace_id=?`, id) // anything left is refused by RESTRICT with its reason
	db.exec(`DELETE FROM member_roles WHERE workspace_id=?`, id)
	db.exec(`DELETE FROM members WHERE workspace_id=?`, id)
	db.exec(`DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE workspace_id=?)`, id)
	db.exec(`DELETE FROM roles WHERE workspace_id=?`, id)
	db.exec(`DELETE FROM invites WHERE workspace_id=?`, id)
	db.exec(`DELETE FROM workspaces WHERE id=?`, id)
	db.forgetGuild(id)
}

func repeatArg(v string, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// forgetGuild drops the transaction's cached copies of a removed workspace's rows, so the next flush does not write
// them back.
func (db *DB) forgetGuild(id string) {
	gone := map[string]bool{}
	for k, c := range db.channels.rows {
		if c.GuildID != nil && *c.GuildID == id {
			gone[k] = true
		}
	}
	for k, m := range db.messages.rows {
		if gone[m.ChannelID] {
			delete(db.messages.rows, k)
			delete(db.messages.fp, k)
			delete(db.messages.dirty, k)
		}
	}
	for k := range gone {
		delete(db.channels.rows, k)
		delete(db.channels.fp, k)
		delete(db.channels.dirty, k)
	}
	for k, r := range db.roles.rows {
		if r.GuildID == id {
			delete(db.roles.rows, k)
			delete(db.roles.fp, k)
			delete(db.roles.dirty, k)
		}
	}
	for k, m := range db.members.rows {
		if m.GuildID == id {
			delete(db.members.rows, k)
			delete(db.members.fp, k)
			delete(db.members.dirty, k)
		}
	}
	for k, a := range db.approvals.rows {
		if a.GuildID == id {
			delete(db.approvals.rows, k)
			delete(db.approvals.fp, k)
			delete(db.approvals.dirty, k)
		}
	}
	for k, j := range db.jobs.rows {
		if j.GuildID == id || gone[j.ChannelID] {
			delete(db.jobs.rows, k)
			delete(db.jobs.fp, k)
			delete(db.jobs.dirty, k)
		}
	}
	delete(db.guilds.rows, id)
	delete(db.guilds.fp, id)
	delete(db.guilds.dirty, id)
}
