package guardrails_test

import (
	"testing"
	"time"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

func world(t *testing.T, gid string) guardrails.World {
	var w guardrails.World
	_ = store.NewDemoMemory(time.Now).View(func(db *store.DB) error { w = *db.World(gid); return nil })
	return w
}

func TestAgentRankBelowOwner(t *testing.T) {
	w := world(t, "g-home")
	if r := guardrails.EffectiveRank(w, "a-homework"); r >= guardrails.EffectiveRank(w, "u-miss") {
		t.Fatalf("agent rank %d not below owner", r)
	}
}

func TestHumanOnlyStrippedFromAgents(t *testing.T) {
	w := world(t, "g-home")
	w.Roles["g-home-r-helper"].Permissions |= perms.Administrator // even if a role somehow held it
	if e := guardrails.EffectivePerms(w, "a-aide").Effective; e&perms.HumanOnly != 0 {
		t.Fatalf("agent holds human-only bits: %v", perms.Names(e&perms.HumanOnly))
	}
}

func TestRouting(t *testing.T) {
	w := world(t, "g-home")
	for req, want := range map[string]string{"a-homework": "u-madam", "u-miss": "u-madam", "u-ym": "u-owner", "a-aide": "u-owner", "u-madam": "u-madam"} {
		if a, why := guardrails.RouteApproval(w, req); a == nil || a.ID != want {
			t.Errorf("%s routed to %v (%s), want %s", req, a, why, want)
		}
	}
	if guardrails.CanDecideApproval(w, "a-aide", "a-aide") == nil {
		t.Error("an agent decided an approval")
	}
}

func TestCheckAgentJob(t *testing.T) {
	home, skein := world(t, "g-home"), world(t, "g-skein")
	web := perms.WebAccess | perms.UseTools
	one := func(w guardrails.World) []guardrails.World { return []guardrails.World{w} }

	// Miss asks her own Homework Helper to search the web: outside her permissions, held for Madam.
	d := guardrails.CheckAgentJob(one(home), "u-miss", "a-homework", web, false)
	if !d.Held() || d.Approver.ID != "u-madam" {
		t.Fatalf("minor's web job: %+v", d)
	}
	// Explaining needs nothing: allowed straight away.
	if d := guardrails.CheckAgentJob(one(home), "u-miss", "a-homework", 0, false); d.Verdict != nil || d.Held() {
		t.Fatalf("plain question: %+v", d)
	}
	// Young Master asks Aide (not his agent) to search: he lacks Web Access, so his guardian decides.
	if d := guardrails.CheckAgentJob(one(home), "u-ym", "a-aide", web, false); !d.Held() || d.Approver.ID != "u-owner" {
		t.Fatalf("teen via someone else's agent: %+v", d)
	}
	// Owner's coder can run tests; Owner can't make it browse if its role lacks the bit.
	if d := guardrails.CheckAgentJob(one(skein), "u-owner", "a-coder-1", perms.UseTools, true); d.Verdict != nil || d.Held() {
		t.Fatalf("owner's coder: %+v", d)
	}
	// Agents never direct agents, and an agent outside the workspace is refused.
	if d := guardrails.CheckAgentJob(one(home), "a-aide", "a-homework", 0, false); d.Verdict == nil {
		t.Fatal("agent directed an agent")
	}
	if d := guardrails.CheckAgentJob(one(home), "u-owner", "a-coder-1", 0, false); d.Verdict == nil {
		t.Fatal("agent outside the workspace accepted")
	}
	// An explicit job needs Queue Jobs: children don't have it.
	if d := guardrails.CheckAgentJob(one(home), "u-miss", "a-homework", 0, true); d.Verdict == nil {
		t.Fatal("child queued a job without Queue Jobs")
	}
	// No shared workspace at all.
	if d := guardrails.CheckAgentJob(nil, "u-miss", "a-coder-1", 0, false); d.Verdict == nil {
		t.Fatal("no workspace accepted")
	}
	// A bit the agent's role never grants is refused outright, even for a minor (no approval can add it).
	if d := guardrails.CheckAgentJob(one(home), "u-miss", "a-homework", perms.SpendCredits, false); d.Verdict == nil || d.Held() {
		t.Fatalf("approval offered for a bit outside the agent's role: %+v", d)
	}
}

// permissive returns a copy of home where Miss and Homework Helper have every permission, so on its own it allows
// the web job that home holds for a guardian.
func permissive(home guardrails.World) guardrails.World {
	w := guardrails.World{Guild: &model.Guild{ID: "g-lax", Name: "Lax", OwnerID: "u-miss"}, Roles: map[string]*model.Role{
		"r-all": {ID: "r-all", GuildID: "g-lax", Name: "Everything", Permissions: perms.All, Scope: "any"},
	}, Members: map[string]*model.Member{}, Users: home.Users}
	w.Members["u-miss"] = &model.Member{GuildID: "g-lax", UserID: "u-miss", Roles: []string{"r-all"}}
	w.Members["a-homework"] = &model.Member{GuildID: "g-lax", UserID: "a-homework", Roles: []string{"r-all"}}
	return w
}

// A permissive second workspace must never rescue a request a stricter shared workspace holds or refuses, in either order.
func TestCheckAgentJob_MostRestrictiveWins(t *testing.T) {
	home, lax := world(t, "g-home"), permissive(world(t, "g-home"))
	web := perms.WebAccess | perms.UseTools
	if d := guardrails.CheckAgentJob([]guardrails.World{lax}, "u-miss", "a-homework", web, false); d.Verdict != nil || d.Held() {
		t.Fatalf("the permissive workspace alone should allow: %+v", d)
	}
	for name, worlds := range map[string][]guardrails.World{"home first": {home, lax}, "lax first": {lax, home}} {
		d := guardrails.CheckAgentJob(worlds, "u-miss", "a-homework", web, false)
		if !d.Held() || d.Approver.ID != "u-madam" || d.World.Guild.ID != "g-home" {
			t.Fatalf("%s: want a guardian hold decided in g-home, got %+v", name, d)
		}
	}
	// A refusal beats both a hold and an allow: Miss may not queue explicit jobs in home.
	for name, worlds := range map[string][]guardrails.World{"refuse last": {lax, home}, "refuse first": {home, lax}} {
		if d := guardrails.CheckAgentJob(worlds, "u-miss", "a-homework", 0, true); d.Verdict == nil || d.World.Guild.ID != "g-home" {
			t.Fatalf("%s: a refusing workspace must win: %+v", name, d)
		}
	}
	// And a hold beats an allow even when the refusing tier is absent and several allow.
	if d := guardrails.CheckAgentJob([]guardrails.World{lax, lax, home}, "u-miss", "a-homework", web, false); !d.Held() {
		t.Fatalf("hold lost to allows: %+v", d)
	}
}
