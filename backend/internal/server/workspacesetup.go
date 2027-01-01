package server

import (
	"net/http"
	"sort"
	"strings"

	"skeinworks/shim/internal/store"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

// createWorkspace is POST /api/guilds {"name","template","add_bots"}: the signed-in owner adds a workspace ("Add workspace").
// It is the counterpart of first-run setup, which creates the owner account only and no workspace.
func (s *Server) createWorkspace(r *http.Request, me string) (any, error) {
	var body struct {
		Name     string `json:"name"`
		Template string `json:"template"`
		AddBots  bool   `json:"add_bots"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	name, err := auth.CheckDisplayName(body.Name)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Workspace name must be 1–40 characters")
	}
	var out *model.Guild
	err = s.update(me, func(t *tx) error {
		u := t.db.User(me)
		if u == nil || u.AccountType != model.Human || u.IsMinor {
			return fail(http.StatusForbidden, "Only an adult person can add a workspace")
		}
		if owner := t.db.ServerOwner(); owner != "" && owner != me {
			return fail(http.StatusForbidden, "Only the owner can add a workspace")
		}
		for _, g := range t.db.GuildsOf(me) {
			if strings.EqualFold(g.Name, name) {
				return fail(http.StatusConflict, "A workspace with that name already exists")
			}
		}
		tpl := body.Template
		// A request that names no type gets an empty workspace, never a preset one.
		if tpl == "" {
			tpl = "blank"
		}
		workspaceTemplate := t.db.Seed.WorkspaceTemplate(tpl)
		if workspaceTemplate == nil {
			return fail(http.StatusBadRequest, "Choose a workspace type.")
		}
		g := &model.Guild{ID: t.db.ID("g"), Name: name, IconColor: "#e67e22", OwnerID: me, Template: &tpl}
		t.db.AddGuild(g)
		t.db.AddMember(&model.Member{GuildID: g.ID, UserID: me, Roles: []string{}, JoinedAt: t.db.NowISO()})
		t.db.ApplyTemplate(g.ID, workspaceTemplate)
		// Existing bots join only when the person asks for them to.
		if body.AddBots {
			t.addOwnedAgents(g.ID, me)
		}
		t.db.AppendLayout(model.LayoutItem{Kind: "guild", ID: g.ID})
		t.audit(g.ID, "workspace.create", name, "Workspace created", "allowed")
		out = t.db.Guild(g.ID)
		if out == nil {
			out = g
		}
		return nil
	})
	return out, err
}

// addOwnedAgents makes every bot owned by owner a member of guildID (skipping bots already in it), with the
// workspace template's agent role when it has one.
func (t *tx) addOwnedAgents(guildID, owner string) {
	g := t.db.Guild(guildID)
	roles := []string{}
	if g != nil && g.Template != nil {
		if tpl := t.db.Seed.TemplateByID(*g.Template); tpl != nil && tpl.Assign.Agent != "" {
			if rid := guildID + "-r-" + tpl.Assign.Agent; t.db.Role(rid) != nil {
				roles = []string{rid}
			}
		}
	}
	for id, u := range t.db.AllUsers() {
		if u.AccountType != model.Agent || u.OwnerID == nil || *u.OwnerID != owner {
			continue
		}
		if t.db.Member(guildID, id) != nil {
			continue
		}
		t.db.AddMember(&model.Member{GuildID: guildID, UserID: id, Roles: append([]string{}, roles...), JoinedAt: t.db.NowISO()})
	}
}

// addAgentToWorkspace is POST /api/guilds/{id}/agents {"agent_id"}: the workspace owner (or the node's owner) adds
// one of their own bots to this workspace, from the workspace's Members & roles settings.
func (s *Server) addAgentToWorkspace(r *http.Request, me string) (any, error) {
	gid := r.PathValue("id")
	var body struct {
		AgentID string `json:"agent_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out *model.Member
	err := s.update(me, func(t *tx) error {
		g := t.db.Guild(gid)
		if g == nil {
			return fail(http.StatusNotFound, "Workspace not found")
		}
		u := t.db.User(me)
		if u == nil || u.AccountType != model.Human || u.IsMinor {
			return fail(http.StatusForbidden, "Only an adult person can add a bot to a workspace")
		}
		w := t.db.World(gid)
		if g.OwnerID != me && t.db.ServerOwner() != me && (w == nil || !perms.Has(effective(w, me), perms.AddAgents)) {
			return fail(http.StatusForbidden, "You need Add Agents to Rooms to add a bot here")
		}
		if t.db.Member(gid, me) == nil {
			return fail(http.StatusForbidden, "You are not in this workspace")
		}
		a := t.db.User(body.AgentID)
		if a == nil || a.AccountType != model.Agent {
			return fail(http.StatusBadRequest, "Pick one of your bots")
		}
		if a.OwnerID == nil || *a.OwnerID != me {
			return fail(http.StatusForbidden, "You can only add bots that you made")
		}
		if t.db.Member(gid, a.ID) != nil {
			return fail(http.StatusConflict, a.DisplayName+" is already in this workspace")
		}
		roles := []string{}
		if g.Template != nil {
			if tpl := t.db.Seed.TemplateByID(*g.Template); tpl != nil && tpl.Assign.Agent != "" {
				if rid := gid + "-r-" + tpl.Assign.Agent; t.db.Role(rid) != nil {
					roles = []string{rid}
				}
			}
		}
		t.db.AddMember(&model.Member{GuildID: gid, UserID: a.ID, Roles: roles, JoinedAt: t.db.NowISO()})
		t.audit(gid, "member.add", a.DisplayName, "Bot added to the workspace", "allowed")
		out = t.db.Member(gid, a.ID)
		return nil
	})
	return out, err
}

// listOwnedAgents is GET /api/agents/mine: the signed-in person's bots, with the workspaces each one is in.
func (s *Server) listOwnedAgents(r *http.Request, me string) (any, error) {
	type row struct {
		ID         string   `json:"id"`
		Name       string   `json:"display_name"`
		Workspaces []string `json:"workspace_ids"`
	}
	out := []row{}
	err := s.view(func(db *store.DB) error {
		for id, u := range db.AllUsers() {
			if u.AccountType != model.Agent || u.OwnerID == nil || *u.OwnerID != me {
				continue
			}
			ws := []string{}
			for _, g := range db.GuildsOf(id) {
				ws = append(ws, g.ID)
			}
			out = append(out, row{ID: id, Name: u.DisplayName, Workspaces: ws})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return map[string]any{"agents": out}, err
}
