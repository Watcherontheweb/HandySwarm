package guardrails

import (
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

func g713Base() World {
	return World{
		Guild:   &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:   map[string]*model.Role{},
		Members: map[string]*model.Member{},
		Users:   map[string]*model.User{},
	}
}

func g713Add(w World, users ...*model.User) World {
	for _, u := range users {
		w.Users[u.ID] = u
	}
	return w
}

func g713Member(w World, ids ...string) World {
	for _, id := range ids {
		w.Members[id] = &model.Member{}
	}
	return w
}

func TestG3Guardrails_EffectivePermsUnknownAccount(t *testing.T) {
	w := g713Base()
	eff := EffectivePerms(w, "nobody-1")
	if eff.Owner != nil {
		t.Fatalf("owner = %v, want nil", eff.Owner)
	}
	if eff.Ceiling != nil {
		t.Fatalf("ceiling = %v, want nil", *eff.Ceiling)
	}
	if eff.Effective != eff.Own {
		t.Fatalf("effective = %d, want own = %d", eff.Effective, eff.Own)
	}
	if eff.Clipped != 0 {
		t.Fatalf("clipped = %d, want 0", eff.Clipped)
	}
}

func TestG3Guardrails_EffectivePermsHumanUnchanged(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	eff := EffectivePerms(w, "adult-1")
	if eff.Owner != nil || eff.Ceiling != nil {
		t.Fatalf("human should have no owner or ceiling, got owner=%v ceiling=%v", eff.Owner, eff.Ceiling)
	}
	if eff.Effective != eff.Own || eff.Clipped != 0 {
		t.Fatalf("human perms should be unchanged: own=%d effective=%d clipped=%d", eff.Own, eff.Effective, eff.Clipped)
	}
}

func TestG3Guardrails_EffectivePermsAgentWithoutOwner(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	eff := EffectivePerms(w, "agent-1")
	if eff.Owner != nil {
		t.Fatalf("owner = %v, want nil", eff.Owner)
	}
	if eff.Ceiling == nil {
		t.Fatal("ceiling = nil, want a read-only ceiling")
	}
	wantCeiling := eff.Own & (perms.ViewRooms | perms.ReadHistory)
	if *eff.Ceiling != wantCeiling {
		t.Fatalf("ceiling = %d, want %d", *eff.Ceiling, wantCeiling)
	}
	if want := wantCeiling &^ perms.HumanOnly; eff.Effective != want {
		t.Fatalf("effective = %d, want %d", eff.Effective, want)
	}
	if want := eff.Own &^ eff.Effective; eff.Clipped != want {
		t.Fatalf("clipped = %d, want %d", eff.Clipped, want)
	}
}

func TestG3Guardrails_EffectivePermsAgentCappedByOwner(t *testing.T) {
	ownerID := "owner-1"
	w := g713Add(g713Base(),
		&model.User{ID: "owner-1", AccountType: model.Human, DisplayName: "owner-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	eff := EffectivePerms(w, "agent-1")
	if eff.Owner == nil || eff.Owner.ID != "owner-1" {
		t.Fatalf("owner = %v, want owner-1", eff.Owner)
	}
	if eff.Ceiling == nil {
		t.Fatal("ceiling = nil, want owner ceiling")
	}
	if want := eff.Own & *eff.Ceiling &^ perms.HumanOnly; eff.Effective != want {
		t.Fatalf("effective = %d, want %d", eff.Effective, want)
	}
	if want := eff.Own &^ eff.Effective; eff.Clipped != want {
		t.Fatalf("clipped = %d, want %d", eff.Clipped, want)
	}
}

func TestG3Guardrails_EffectiveRankUnknownAccount(t *testing.T) {
	w := g713Base()
	got := EffectiveRank(w, "nobody-1")
	want := perms.HighestPosition(perms.Ctx{Guild: w.Guild, Roles: w.Roles, Member: nil}, "nobody-1")
	if got != want {
		t.Fatalf("rank = %d, want %d", got, want)
	}
}

func TestG3Guardrails_EffectiveRankAgentBelowOwner(t *testing.T) {
	ownerID := "owner-1"
	w := g713Add(g713Base(),
		&model.User{ID: "owner-1", AccountType: model.Human, DisplayName: "owner-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	ownerRank := EffectiveRank(w, "owner-1")
	agentRank := EffectiveRank(w, "agent-1")
	if agentRank < 0 {
		t.Fatalf("agent rank = %d, want >= 0", agentRank)
	}
	if agentRank >= ownerRank {
		t.Fatalf("agent rank %d must be below owner rank %d", agentRank, ownerRank)
	}
}

func TestG3Guardrails_CanEditRoleUnknownActor(t *testing.T) {
	w := g713Base()
	v := CanEditRole(w, "nobody-1", &model.Role{ID: "role-1", Scope: "human"})
	if v == nil || v.Error() != "Unknown account" {
		t.Fatalf("verdict = %v, want Unknown account", v)
	}
}

func TestG3Guardrails_CanEditRoleAgent(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	v := CanEditRole(w, "agent-1", &model.Role{ID: "role-1", Scope: "human"})
	if v == nil || v.Error() != "Agents cannot manage roles" {
		t.Fatalf("verdict = %v, want Agents cannot manage roles", v)
	}
}

func TestG3Guardrails_CanEditRoleHumanWithoutManageRoles(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	v := CanEditRole(w, "adult-1", &model.Role{ID: "role-1", Scope: "human"})
	if v == nil || v.Error() != "You need Manage Roles" {
		t.Fatalf("verdict = %v, want You need Manage Roles", v)
	}
}

func TestG3Guardrails_CanGrantBitUnknownActor(t *testing.T) {
	w := g713Base()
	v := CanGrantBit(w, "nobody-1", &model.Role{ID: "role-1", Scope: "human"}, perms.ViewRooms)
	if v == nil || v.Error() != "Unknown account" {
		t.Fatalf("verdict = %v, want Unknown account", v)
	}
}

func TestG3Guardrails_CanGrantBitAgent(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	v := CanGrantBit(w, "agent-1", &model.Role{ID: "role-1", Scope: "human"}, perms.ViewRooms)
	if v == nil || v.Error() != "Agents cannot manage roles" {
		t.Fatalf("verdict = %v, want Agents cannot manage roles", v)
	}
}

func TestG3Guardrails_CanGrantBitHumanWithoutManageRoles(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	v := CanGrantBit(w, "adult-1", &model.Role{ID: "role-1", Scope: "human"}, perms.ViewRooms)
	if v == nil || v.Error() != "You need Manage Roles" {
		t.Fatalf("verdict = %v, want You need Manage Roles", v)
	}
}

func TestG3Guardrails_CanMoveRoleUnknownActor(t *testing.T) {
	w := g713Base()
	v := CanMoveRole(w, "nobody-1", &model.Role{ID: "role-1", Scope: "human"}, 2)
	if v == nil || v.Error() != "Unknown account" {
		t.Fatalf("verdict = %v, want Unknown account", v)
	}
}

func TestG3Guardrails_CanAssignRoleUnknownActor(t *testing.T) {
	w := g713Base()
	v := CanAssignRole(w, "nobody-1", "adult-1", &model.Role{ID: "role-1", Scope: "human"}, true)
	if v == nil || v.Error() != "Unknown account" {
		t.Fatalf("verdict = %v, want Unknown account", v)
	}
}

func TestG3Guardrails_RouteApprovalUnknownRequester(t *testing.T) {
	w := g713Base()
	u, why := RouteApproval(w, "nobody-1")
	if u != nil || why != "Unknown requester" {
		t.Fatalf("got (%v, %q), want (nil, Unknown requester)", u, why)
	}
}

func TestG3Guardrails_RouteApprovalAgentWithoutOwner(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	u, why := RouteApproval(w, "agent-1")
	if u != nil || why != "Agent has no owning human: request blocked" {
		t.Fatalf("got (%v, %q), want blocked", u, why)
	}
}

func TestG3Guardrails_RouteApprovalAgentForAdult(t *testing.T) {
	ownerID := "owner-1"
	w := g713Add(g713Base(),
		&model.User{ID: "owner-1", AccountType: model.Human, DisplayName: "owner-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	u, why := RouteApproval(w, "agent-1")
	if u == nil || u.ID != "owner-1" {
		t.Fatalf("approver = %v, want owner-1", u)
	}
	if why != "agent-1 acts for owner-1" {
		t.Fatalf("why = %q", why)
	}
}

func TestG3Guardrails_RouteApprovalMinorWithoutGuardian(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "minor-1", AccountType: model.Human, DisplayName: "minor-1", IsMinor: true})
	u, why := RouteApproval(w, "minor-1")
	if u != nil || why != "Minor has no guardian on file: request blocked" {
		t.Fatalf("got (%v, %q), want blocked", u, why)
	}
}

func TestG3Guardrails_RouteApprovalMinorWithGuardian(t *testing.T) {
	guardianID := "guardian-1"
	w := g713Add(g713Base(),
		&model.User{ID: "guardian-1", AccountType: model.Human, DisplayName: "guardian-1"},
		&model.User{ID: "minor-1", AccountType: model.Human, DisplayName: "minor-1", IsMinor: true, GuardianID: &guardianID},
	)
	u, why := RouteApproval(w, "minor-1")
	if u == nil || u.ID != "guardian-1" {
		t.Fatalf("approver = %v, want guardian-1", u)
	}
	if why != "minor-1 is a minor, so only their guardian may approve" {
		t.Fatalf("why = %q", why)
	}
}

func TestG3Guardrails_RouteApprovalAgentForMinor(t *testing.T) {
	ownerID := "minor-1"
	guardianID := "guardian-1"
	w := g713Add(g713Base(),
		&model.User{ID: "guardian-1", AccountType: model.Human, DisplayName: "guardian-1"},
		&model.User{ID: "minor-1", AccountType: model.Human, DisplayName: "minor-1", IsMinor: true, GuardianID: &guardianID},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	u, why := RouteApproval(w, "agent-1")
	if u == nil || u.ID != "guardian-1" {
		t.Fatalf("approver = %v, want guardian-1", u)
	}
	if why != "agent-1 acts for minor-1 (a minor), so only their guardian may approve" {
		t.Fatalf("why = %q", why)
	}
}

func TestG3Guardrails_RouteApprovalMinorGuardianIsAgent(t *testing.T) {
	guardianID := "agent-1"
	w := g713Add(g713Base(),
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"},
		&model.User{ID: "minor-1", AccountType: model.Human, DisplayName: "minor-1", IsMinor: true, GuardianID: &guardianID},
	)
	u, why := RouteApproval(w, "minor-1")
	if u != nil || why != "Minor has no guardian on file: request blocked" {
		t.Fatalf("got (%v, %q), want blocked", u, why)
	}
}

func TestG3Guardrails_CanDecideApprovalUnknownActor(t *testing.T) {
	w := g713Base()
	v := CanDecideApproval(w, "nobody-1", "adult-1")
	if v == nil || v.Error() != "Only people decide approvals" {
		t.Fatalf("verdict = %v, want Only people decide approvals", v)
	}
}

func TestG3Guardrails_CanDecideApprovalAgent(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	v := CanDecideApproval(w, "agent-1", "agent-1")
	if v == nil || v.Error() != "Only people decide approvals" {
		t.Fatalf("verdict = %v, want Only people decide approvals", v)
	}
}

func TestG3Guardrails_CanDecideApprovalRoutedElsewhere(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	v := CanDecideApproval(w, "adult-1", "adult-2")
	if v == nil || v.Error() != "This request was routed to someone else" {
		t.Fatalf("verdict = %v, want routed elsewhere", v)
	}
}

func TestG3Guardrails_CanDecideApprovalOwn(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	if v := CanDecideApproval(w, "adult-1", "adult-1"); v != nil {
		t.Fatalf("verdict = %v, want nil", v)
	}
}

func TestG3Guardrails_JobDecisionHeld(t *testing.T) {
	if (JobDecision{}).Held() {
		t.Fatal("zero decision should not be held")
	}
	held := JobDecision{Approver: &model.User{ID: "guardian-1"}}
	if !held.Held() {
		t.Fatal("decision with approver should be held")
	}
}

func TestG3Guardrails_CheckAgentJobNoWorlds(t *testing.T) {
	d := CheckAgentJob(nil, "adult-1", "agent-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "You share no workspace with this agent" {
		t.Fatalf("verdict = %v, want no workspace", d.Verdict)
	}
}

func TestG3Guardrails_CheckAgentJobRequesterNotHuman(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"})
	d := CheckAgentJob([]World{w}, "nobody-1", "agent-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "Only people direct agents" {
		t.Fatalf("verdict = %v, want Only people direct agents", d.Verdict)
	}
}

func TestG3Guardrails_CheckAgentJobTargetNotAgent(t *testing.T) {
	w := g713Add(g713Base(), &model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"})
	d := CheckAgentJob([]World{w}, "adult-1", "adult-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "Jobs go to agents" {
		t.Fatalf("verdict = %v, want Jobs go to agents", d.Verdict)
	}
}

func TestG3Guardrails_CheckAgentJobAgentNotInWorkspace(t *testing.T) {
	w := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"},
	)
	w = g713Member(w, "adult-1")
	d := CheckAgentJob([]World{w}, "adult-1", "agent-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "agent-1 is not in this workspace" {
		t.Fatalf("verdict = %v, want not in this workspace", d.Verdict)
	}
	if d.World == nil {
		t.Fatal("decision should carry the workspace")
	}
}

func TestG3Guardrails_CheckAgentJobNeedsDirectAgents(t *testing.T) {
	ownerID := "owner-1"
	w := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "owner-1", AccountType: model.Human, DisplayName: "owner-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	w = g713Member(w, "adult-1", "agent-1")
	d := CheckAgentJob([]World{w}, "adult-1", "agent-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "You need Direct Agents to give this agent work" {
		t.Fatalf("verdict = %v, want Direct Agents refusal", d.Verdict)
	}
}

func TestG3Guardrails_CheckAgentJobOwnAgentRoleLacksBit(t *testing.T) {
	ownerID := "adult-1"
	w := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	w = g713Member(w, "adult-1", "agent-1")
	need := ^EffectivePerms(w, "agent-1").Own
	d := CheckAgentJob([]World{w}, "adult-1", "agent-1", need, false)
	if d.Verdict == nil || !strings.Contains(d.Verdict.Error(), "does not allow") {
		t.Fatalf("verdict = %v, want role-does-not-allow refusal", d.Verdict)
	}
}

func TestG3Guardrails_CheckAgentJobAllowed(t *testing.T) {
	ownerID := "adult-1"
	w := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	w = g713Member(w, "adult-1", "agent-1")
	d := CheckAgentJob([]World{w}, "adult-1", "agent-1", 0, false)
	if d.Verdict != nil {
		t.Fatalf("verdict = %v, want nil", d.Verdict)
	}
	if d.Approver != nil {
		t.Fatalf("approver = %v, want nil", d.Approver)
	}
	if d.Why != "Within the agent's and the requester's permissions" {
		t.Fatalf("why = %q", d.Why)
	}
	if d.Held() {
		t.Fatal("allowed decision should not be held")
	}
	if d.World == nil {
		t.Fatal("decision should carry the workspace")
	}
}

func TestG3Guardrails_CheckAgentJobMostRestrictiveWins(t *testing.T) {
	ownerID := "adult-1"
	loose := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1", OwnerID: &ownerID},
	)
	loose = g713Member(loose, "adult-1", "agent-1")
	strict := g713Add(g713Base(),
		&model.User{ID: "adult-1", AccountType: model.Human, DisplayName: "adult-1"},
		&model.User{ID: "agent-1", AccountType: model.Agent, DisplayName: "agent-1"},
	)
	strict = g713Member(strict, "adult-1")
	d := CheckAgentJob([]World{loose, strict}, "adult-1", "agent-1", 0, false)
	if d.Verdict == nil || d.Verdict.Error() != "agent-1 is not in this workspace" {
		t.Fatalf("verdict = %v, want the stricter refusal", d.Verdict)
	}
}

func TestG3Guardrails_LabelsEmpty(t *testing.T) {
	if got := Labels(0); got != "" {
		t.Fatalf("Labels(0) = %q, want empty", got)
	}
}
