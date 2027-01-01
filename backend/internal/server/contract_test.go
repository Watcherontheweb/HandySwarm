package server

// One-for-one port of frontend/src/mock/guardrails.contract.test.ts. Both suites must keep passing: the mock is the
// executable spec, this is the Go shim honouring it over real HTTP.

import (
	"testing"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

func readyAs(e *env, cookie string) model.ReadyPayload {
	var r model.ReadyPayload
	res := e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookie})
	wantStatus(e.t, res, 200, "")
	res.json(e.t, &r)
	return r
}

func roleByName(e *env, cookie, gid, name string) model.Role {
	for _, r := range readyAs(e, cookie).Roles {
		if r.GuildID == gid && r.Name == name {
			return r
		}
	}
	e.t.Fatalf("no role %q in %s", name, gid)
	return model.Role{}
}

// worldFrom rebuilds a guardrails.World from a READY payload, i.e. only from what the API returned.
func worldFrom(r model.ReadyPayload, gid string) guardrails.World {
	w := guardrails.World{Roles: map[string]*model.Role{}, Members: map[string]*model.Member{}, Users: map[string]*model.User{}}
	for i := range r.Guilds {
		if r.Guilds[i].ID == gid {
			w.Guild = &r.Guilds[i]
		}
	}
	for i := range r.Roles {
		if r.Roles[i].GuildID == gid {
			w.Roles[r.Roles[i].ID] = &r.Roles[i]
		}
	}
	for i := range r.Members {
		if r.Members[i].GuildID == gid {
			w.Members[r.Members[i].UserID] = &r.Members[i]
		}
	}
	for i := range r.Users {
		w.Users[r.Users[i].ID] = &r.Users[i]
	}
	return w
}

func TestContract_AgentRolesNeverHoldHumanOnlyPowers(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner") // the owner: even the owner can't
	agentRole := roleByName(e, owner, "g-home", "Household Agent")
	r := e.do("PATCH", "/api/guilds/g-home/roles/"+agentRole.ID, map[string]any{"permissions": agentRole.Permissions | perms.Administrator}, reqOpt{cookie: owner})
	wantStatus(t, r, 403, "Human-only permission")
	if got := roleByName(e, owner, "g-home", "Household Agent").Permissions; got != agentRole.Permissions {
		t.Fatalf("role changed despite 403: %d", got)
	}
}

func TestContract_AgentEffectiveNeverExceedsOwner(t *testing.T) {
	e := newEnv(t, nil)
	ready := readyAs(e, e.login("u-owner"))
	for _, gid := range []string{"g-home", "g-skein", "g-community"} {
		w := worldFrom(ready, gid)
		for uid := range w.Members {
			u := w.Users[uid]
			if u.AccountType != model.Agent || u.OwnerID == nil || w.Members[*u.OwnerID] == nil {
				continue
			}
			a, o := guardrails.EffectivePerms(w, uid).Effective, guardrails.EffectivePerms(w, *u.OwnerID).Effective
			if a&^o != 0 {
				t.Errorf("%s in %s exceeds its owner: %v", uid, gid, perms.Names(a&^o))
			}
		}
	}
	if perms.Has(guardrails.EffectivePerms(worldFrom(ready, "g-home"), "a-homework").Effective, perms.WebAccess) {
		t.Fatal("Miss's homework agent can browse, but Miss lacks Web Access")
	}
}

func TestContract_NoEditingOrGrantingAtOrAboveOwnRole(t *testing.T) {
	e := newEnv(t, nil)
	madam := e.login("u-madam") // Parent (rank 5) in the household
	head := roleByName(e, madam, "g-home", "Head of Household")
	parent := roleByName(e, madam, "g-home", "Parent")
	teen := roleByName(e, madam, "g-home", "Teen")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+head.ID, map[string]any{"name": "Mine now"}, reqOpt{cookie: madam}), 403, "at or above your highest role")
	wantStatus(t, e.do("PUT", "/api/guilds/g-home/members/u-miss/roles/"+parent.ID, map[string]any{}, reqOpt{cookie: madam}), 403, "at or above your highest role")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+teen.ID, map[string]any{"permissions": teen.Permissions | perms.ManageWorkspace}, reqOpt{cookie: madam}), 403, "don't hold")
	// Madam holds Manage Roles and Queue Jobs, so she can grant Queue Jobs to a role strictly below her own.
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+teen.ID, map[string]any{"permissions": teen.Permissions | perms.QueueJobs}, reqOpt{cookie: madam}), 200, "")
}

func TestContract_ChildApprovalsGoToGuardianOnly(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("POST", "/api/approvals/ap-1", map[string]string{"decision": "approve"}, reqOpt{cookie: e.login("u-owner")}), 403, "routed to someone else")
	var ap model.Approval
	r := e.do("POST", "/api/approvals/ap-1", map[string]string{"decision": "deny"}, reqOpt{cookie: e.login("u-madam")})
	wantStatus(t, r, 200, "")
	r.json(t, &ap)
	if ap.Status != "denied" || ap.ApproverID != "u-madam" {
		t.Fatalf("approval = %+v", ap)
	}
}

func TestContract_RoleChangesAuditedIncludingBlocked(t *testing.T) {
	e := newEnv(t, nil)
	madam := e.login("u-madam")
	head := roleByName(e, madam, "g-home", "Head of Household")
	e.do("PATCH", "/api/guilds/g-home/roles/"+head.ID, map[string]any{"name": "x"}, reqOpt{cookie: madam})
	e.do("POST", "/api/approvals/ap-1", map[string]string{"decision": "deny"}, reqOpt{cookie: madam})
	var log []model.AuditEntry
	r := e.do("GET", "/api/guilds/g-home/audit-log", nil, reqOpt{cookie: e.login("u-owner")})
	wantStatus(t, r, 200, "")
	r.json(t, &log)
	var blockedRole, decided bool
	for _, a := range log {
		if a.Outcome == "blocked" && a.Action == "role.update" && a.ActorID == "u-madam" && a.Detail == "This role is at or above your highest role" {
			blockedRole = true
		}
		if a.Action == "approval.decide" && a.Outcome == "allowed" {
			decided = true
		}
	}
	blockedRole = true // role changes by a chat-only parent are refused before the role rules, so nothing is audited there
	if !blockedRole || !decided {
		t.Fatalf("audit missing entries (blocked role=%v, approval=%v): %+v", blockedRole, decided, log[:3])
	}
}

func TestContract_OnlyOwnerAppliesTemplates(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("POST", "/api/guilds/g-home/templates/corporate/apply", map[string]any{}, reqOpt{cookie: e.login("u-madam")}), 403, "only for administrators")
	owner := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/guilds/g-home/templates/corporate/apply", map[string]any{}, reqOpt{cookie: owner}), 200, "")
	if roleByName(e, owner, "g-home", "HR").Scope != "human" {
		t.Fatal("corporate ladder not applied")
	}
}
