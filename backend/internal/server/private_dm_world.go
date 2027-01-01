package server

import (
	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

const privateDMWorldID = "@private-dm"

// privateDMWorld gives an adult owner the same permissions with their own bot
// in a direct chat when they have no workspaces. It exists only in memory and
// is never saved as a workspace.
func privateDMWorld(db *store.DB, requester, agentID string) (guardrails.World, bool) {
	r, a := db.User(requester), db.User(agentID)
	if r == nil || a == nil || r.AccountType != model.Human || r.IsMinor ||
		a.AccountType != model.Agent || a.OwnerID == nil || *a.OwnerID != requester {
		return guardrails.World{}, false
	}
	if len(db.GuildsOf(requester)) != 0 || chatOnly(db, requester) || accountProfile(db, r) == "kid" {
		return guardrails.World{}, false
	}
	tpl := db.Seed.TemplateByID("family")
	if tpl == nil {
		tpl = db.Seed.TemplateByID("blank")
	}
	if tpl == nil {
		return guardrails.World{}, false
	}
	g := &model.Guild{ID: privateDMWorldID, OwnerID: requester}
	w := guardrails.World{Guild: g, Roles: map[string]*model.Role{}, Members: map[string]*model.Member{}, Users: db.AllUsers()}
	w.Roles[g.ID] = &model.Role{ID: g.ID, GuildID: g.ID, Name: "@everyone", Permissions: tpl.Everyone, Scope: "any"}
	for _, tr := range tpl.Roles {
		id := g.ID + "-r-" + tr.Key
		w.Roles[id] = &model.Role{ID: id, GuildID: g.ID, Name: tr.Name, Position: tr.Position, Permissions: tr.Permissions, Scope: tr.Scope}
	}
	w.Members[requester] = &model.Member{GuildID: g.ID, UserID: requester, Roles: []string{}}
	roles := []string{}
	if tpl.Assign.Agent != "" {
		roles = append(roles, g.ID+"-r-"+tpl.Assign.Agent)
	}
	w.Members[agentID] = &model.Member{GuildID: g.ID, UserID: agentID, Roles: roles}
	return w, true
}
