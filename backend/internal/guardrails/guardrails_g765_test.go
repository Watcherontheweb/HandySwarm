package guardrails

// G7-65 guardrails coverage tests (written by the lander after the coder's
// file only parsed the package sources). They drive the role checks with a
// small synthetic workspace. Synthetic data only.

import (
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

func g765World() World {
	owner := "owner-1"
	w := World{
		Guild: &model.Guild{ID: "guild-1", OwnerID: owner},
		Roles: map[string]*model.Role{
			"guild-1": {ID: "guild-1", Position: 0, Scope: "any"},
			"low":     {ID: "low", Position: 2, Scope: "any"},
			"humans":  {ID: "humans", Position: 3, Scope: "human"},
			"agents":  {ID: "agents", Position: 1, Scope: "agent"},
			"mods":    {ID: "mods", Position: 5, Scope: "any", Permissions: perms.ManageRoles | perms.SendMessages},
			"high":    {ID: "high", Position: 7, Scope: "any"},
		},
		Members: map[string]*model.Member{
			"owner-1":  {UserID: "owner-1"},
			"mod-1":    {UserID: "mod-1", Roles: []string{"mods"}},
			"peer-1":   {UserID: "peer-1", Roles: []string{"mods"}},
			"member-1": {UserID: "member-1", Roles: []string{"low"}},
			"agent-1":  {UserID: "agent-1"},
		},
		Users: map[string]*model.User{
			"owner-1":  {ID: "owner-1", AccountType: model.Human},
			"mod-1":    {ID: "mod-1", AccountType: model.Human},
			"peer-1":   {ID: "peer-1", AccountType: model.Human},
			"member-1": {ID: "member-1", AccountType: model.Human},
			"agent-1":  {ID: "agent-1", AccountType: model.Agent, OwnerID: &owner},
		},
	}
	return w
}

func g765Want(t *testing.T, name string, v Verdict, want string) {
	t.Helper()
	if want == "" {
		if v != nil {
			t.Errorf("%s: refused %q, want allowed", name, v.Error())
		}
		return
	}
	if v == nil {
		t.Errorf("%s: allowed, want refusal containing %q", name, want)
		return
	}
	if !strings.Contains(v.Error(), want) {
		t.Errorf("%s: refusal %q, want it to contain %q", name, v.Error(), want)
	}
}

func TestG765Guardrails_CanEditRole(t *testing.T) {
	w := g765World()
	g765Want(t, "mod edits @everyone", CanEditRole(w, "mod-1", w.Roles["guild-1"]), "")
	g765Want(t, "mod edits lower role", CanEditRole(w, "mod-1", w.Roles["low"]), "")
	g765Want(t, "mod edits higher role", CanEditRole(w, "mod-1", w.Roles["high"]), "at or above your highest role")
	g765Want(t, "mod edits own role", CanEditRole(w, "mod-1", w.Roles["mods"]), "at or above your highest role")
	g765Want(t, "owner edits highest role", CanEditRole(w, "owner-1", w.Roles["high"]), "")
}

func TestG765Guardrails_CanGrantBit(t *testing.T) {
	w := g765World()
	g765Want(t, "mod grants a bit it holds", CanGrantBit(w, "mod-1", w.Roles["low"], perms.SendMessages), "")
	g765Want(t, "mod grants a bit it lacks", CanGrantBit(w, "mod-1", w.Roles["low"], perms.Administrator), "can't grant a permission you don't hold")
	g765Want(t, "human-only bit on agent role", CanGrantBit(w, "owner-1", w.Roles["agents"], perms.Administrator), "Human-only permission")
	g765Want(t, "owner grants on human role", CanGrantBit(w, "owner-1", w.Roles["humans"], perms.Administrator), "")
	g765Want(t, "edit refusal comes first", CanGrantBit(w, "mod-1", w.Roles["high"], perms.SendMessages), "at or above your highest role")
}

func TestG765Guardrails_CanMoveRole(t *testing.T) {
	w := g765World()
	g765Want(t, "owner moves @everyone", CanMoveRole(w, "owner-1", w.Roles["guild-1"], 3), "@everyone always sits at the bottom")
	g765Want(t, "mod moves to its own rank", CanMoveRole(w, "mod-1", w.Roles["low"], 5), "moved to or above your own highest role")
	g765Want(t, "mod moves above its rank", CanMoveRole(w, "mod-1", w.Roles["low"], 6), "moved to or above your own highest role")
	g765Want(t, "mod moves to position 0", CanMoveRole(w, "mod-1", w.Roles["low"], 0), "Only @everyone sits at position 0")
	g765Want(t, "mod moves below its rank", CanMoveRole(w, "mod-1", w.Roles["low"], 4), "")
	g765Want(t, "owner moves high anywhere", CanMoveRole(w, "owner-1", w.Roles["high"], 99), "")
	g765Want(t, "edit refusal comes first", CanMoveRole(w, "mod-1", w.Roles["high"], 1), "at or above your highest role")
}

func TestG765Guardrails_CanAssignRole(t *testing.T) {
	w := g765World()
	g765Want(t, "give @everyone", CanAssignRole(w, "mod-1", "member-1", w.Roles["guild-1"], true), "Everyone has @everyone")
	g765Want(t, "unknown target", CanAssignRole(w, "mod-1", "nobody-1", w.Roles["low"], true), "Unknown account")
	g765Want(t, "human role to agent", CanAssignRole(w, "owner-1", "agent-1", w.Roles["humans"], true), "Human-only role")
	g765Want(t, "agent role to person", CanAssignRole(w, "owner-1", "member-1", w.Roles["agents"], true), "Agent-only role")
	g765Want(t, "take human role from agent", CanAssignRole(w, "owner-1", "agent-1", w.Roles["humans"], false), "")
	g765Want(t, "re-role the owner", CanAssignRole(w, "mod-1", "owner-1", w.Roles["low"], true), "workspace owner cannot be re-roled")
	g765Want(t, "equal-rank peer", CanAssignRole(w, "mod-1", "peer-1", w.Roles["low"], true), "ranked below you")
	g765Want(t, "lower member", CanAssignRole(w, "mod-1", "member-1", w.Roles["low"], false), "")
	g765Want(t, "self", CanAssignRole(w, "mod-1", "mod-1", w.Roles["low"], true), "")
	g765Want(t, "edit refusal comes first", CanAssignRole(w, "mod-1", "member-1", w.Roles["high"], true), "at or above your highest role")
}
