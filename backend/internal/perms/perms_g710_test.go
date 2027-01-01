package perms

import (
	"testing"

	"skeinworks/shim/internal/model"
)

func g710Role(t *testing.T, name string, pos int, perms uint64) *model.Role {
	t.Helper()
	return &model.Role{Name: name, Position: pos, Permissions: perms}
}

func TestG710_HasBit(t *testing.T) {
	if Has(0, ViewRooms) {
		t.Fatal("zero perms must not have any bit")
	}
	if !Has(ViewRooms, ViewRooms) {
		t.Fatal("exact bit must be held")
	}
	if !Has(ViewRooms|SendMessages, SendMessages) {
		t.Fatal("bit set inside a mask must be held")
	}
	if Has(ViewRooms, SendMessages) {
		t.Fatal("unrelated bit must not be held")
	}
	if !Has(All, Administrator) {
		t.Fatal("All must include Administrator")
	}
	if Has(All^Administrator, Administrator) {
		t.Fatal("mask without the bit must not hold it")
	}
}

func TestG710_NamesCatalogueOrder(t *testing.T) {
	got := Names(All)
	if len(got) != len(Catalogue) {
		t.Fatalf("Names(All) has %d labels, want %d", len(got), len(Catalogue))
	}
	for i, p := range Catalogue {
		if got[i] != p.Label {
			t.Fatalf("label %d is %q, want %q", i, got[i], p.Label)
		}
	}
}

func TestG710_NamesEmpty(t *testing.T) {
	if got := Names(0); len(got) != 0 {
		t.Fatalf("Names(0) = %v, want empty", got)
	}
}

func TestG710_NamesSingleBit(t *testing.T) {
	got := Names(SpendCredits)
	if len(got) != 1 || got[0] != "Spend Credits" {
		t.Fatalf("Names(SpendCredits) = %v, want [Spend Credits]", got)
	}
}

func TestG710_CatalogueBitsUnique(t *testing.T) {
	seen := map[uint64]string{}
	for _, p := range Catalogue {
		if p.Bit == 0 {
			t.Fatalf("catalogue entry %q has bit 0", p.Key)
		}
		if prev, ok := seen[p.Bit]; ok {
			t.Fatalf("bits collide: %q and %q both use bit %d", prev, p.Key, p.Bit)
		}
		seen[p.Bit] = p.Key
	}
	var want uint64
	for _, p := range Catalogue {
		want |= p.Bit
	}
	if All != want {
		t.Fatalf("All = %d, want %d", All, want)
	}
	var wantHuman uint64
	for _, p := range Catalogue {
		if p.HumanOnly {
			wantHuman |= p.Bit
		}
	}
	if HumanOnly != wantHuman {
		t.Fatalf("HumanOnly = %d, want %d", HumanOnly, wantHuman)
	}
	if HumanOnly&^All != 0 {
		t.Fatal("HumanOnly must be a subset of All")
	}
}

func TestG710_GuildPermsOwnerGetsAll(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{},
		Member: &model.Member{Roles: []string{}},
	}
	if got := GuildPerms(c, "owner-1"); got != All {
		t.Fatalf("owner perms = %d, want All (%d)", got, All)
	}
}

func TestG710_GuildPermsNoMember(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"guild-1": g710Role(t, "@everyone", 0, ViewRooms),
		},
		Member: nil,
	}
	if got := GuildPerms(c, "adult-1"); got != 0 {
		t.Fatalf("memberless perms = %d, want 0", got)
	}
}

func TestG710_GuildPermsEveryoneOnly(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{"guild-1": g710Role(t, "@everyone", 0, ViewRooms|ReadHistory)},
		Member: &model.Member{Roles: nil},
	}
	if got := GuildPerms(c, "adult-1"); got != ViewRooms|ReadHistory {
		t.Fatalf("everyone-only perms = %d, want %d", got, ViewRooms|ReadHistory)
	}
}

func TestG710_GuildPermsUnionsRoles(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"guild-1":   g710Role(t, "@everyone", 0, ViewRooms),
			"role-a":    g710Role(t, "role-a", 1, SendMessages),
			"role-b":    g710Role(t, "role-b", 2, AttachFiles|SendMessages),
			"role-miss": g710Role(t, "role-miss", 3, ManageRooms),
		},
		Member: &model.Member{Roles: []string{"role-a", "role-b", "role-unknown"}},
	}
	want := SendMessages | AttachFiles
	if got := GuildPerms(c, "adult-1"); got != want {
		t.Fatalf("union perms = %d, want %d", got, want)
	}
}

func TestG710_GuildPermsAssignedRoleOverridesEveryone(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"guild-1": g710Role(t, "@everyone", 0, ViewRooms|ReadHistory),
			"r-child": g710Role(t, "Child", 2, SendMessages),
		},
		Member: &model.Member{Roles: []string{"r-child"}},
	}
	got := GuildPerms(c, "kid-1")
	if Has(got, ViewRooms) || Has(got, ReadHistory) {
		t.Fatalf("assigned role without ViewRooms/ReadHistory must not inherit them from @everyone: got %d", got)
	}
	if !Has(got, SendMessages) {
		t.Fatalf("assigned role bit must still be held: got %d", got)
	}
}

func TestG710_GuildPermsAdminRoleExpandsToAll(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"guild-1": g710Role(t, "@everyone", 0, ViewRooms),
			"role-ad": g710Role(t, "admin-ish", 5, Administrator|SendMessages),
		},
		Member: &model.Member{Roles: []string{"role-ad"}},
	}
	if got := GuildPerms(c, "adult-1"); got != All {
		t.Fatalf("admin role perms = %d, want All (%d)", got, All)
	}
}

func TestG710_HighestPositionOwner(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{},
		Member: &model.Member{Roles: []string{"role-a"}},
	}
	if got := HighestPosition(c, "owner-1"); got != OwnerRank {
		t.Fatalf("owner rank = %d, want OwnerRank (%d)", got, OwnerRank)
	}
}

func TestG710_HighestPositionNoMember(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{"role-a": g710Role(t, "role-a", 7, 0)},
		Member: nil,
	}
	if got := HighestPosition(c, "adult-1"); got != 0 {
		t.Fatalf("memberless highest position = %d, want 0", got)
	}
}

func TestG710_HighestPositionPicksMax(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"role-a":    g710Role(t, "role-a", 2, 0),
			"role-b":    g710Role(t, "role-b", 9, 0),
			"role-c":    g710Role(t, "role-c", 5, 0),
			"role-gone": g710Role(t, "role-gone", 50, 0),
		},
		Member: &model.Member{Roles: []string{"role-a", "role-b", "role-c", "role-missing"}},
	}
	if got := HighestPosition(c, "adult-1"); got != 9 {
		t.Fatalf("highest position = %d, want 9", got)
	}
}

func TestG710_CanManageRoleOwner(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{},
		Member: nil,
	}
	top := g710Role(t, "top", 100, 0)
	if !CanManageRole(c, "owner-1", top) {
		t.Fatal("owner may manage any role")
	}
}

func TestG710_CanManageRoleBelowOwn(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"role-mid": g710Role(t, "role-mid", 5, 0),
		},
		Member: &model.Member{Roles: []string{"role-mid"}},
	}
	low := g710Role(t, "low", 4, 0)
	if !CanManageRole(c, "adult-1", low) {
		t.Fatal("a role strictly below the actor's highest may be managed")
	}
}

func TestG710_CanManageRoleRefusesEqualOrAbove(t *testing.T) {
	c := Ctx{
		Guild: &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles: map[string]*model.Role{
			"role-mid": g710Role(t, "role-mid", 5, 0),
		},
		Member: &model.Member{Roles: []string{"role-mid"}},
	}
	equal := g710Role(t, "equal", 5, 0)
	above := g710Role(t, "above", 6, 0)
	if CanManageRole(c, "adult-1", equal) {
		t.Fatal("a role at the actor's own position must be refused")
	}
	if CanManageRole(c, "adult-1", above) {
		t.Fatal("a role above the actor's highest must be refused")
	}
}

func TestG710_CanManageRoleMemberlessRefuses(t *testing.T) {
	c := Ctx{
		Guild:  &model.Guild{ID: "guild-1", OwnerID: "owner-1"},
		Roles:  map[string]*model.Role{},
		Member: nil,
	}
	any := g710Role(t, "any", 0, 0)
	if CanManageRole(c, "adult-1", any) {
		t.Fatal("a member with no roles (highest 0) must not manage a position-0 role")
	}
}

func TestG710_SortedEmpty(t *testing.T) {
	if got := Sorted(map[string]*model.Role{}); len(got) != 0 {
		t.Fatalf("Sorted(empty) = %v, want empty", got)
	}
}

func TestG710_SortedHighestFirstThenName(t *testing.T) {
	roles := map[string]*model.Role{
		"r-b": g710Role(t, "beta", 5, 0),
		"r-a": g710Role(t, "alpha", 5, 0),
		"r-c": g710Role(t, "gamma", 9, 0),
		"r-d": g710Role(t, "delta", 1, 0),
		"r-e": g710Role(t, "everyone", 0, 0),
	}
	got := Sorted(roles)
	want := []string{"gamma", "alpha", "beta", "delta", "everyone"}
	if len(got) != len(want) {
		t.Fatalf("Sorted returned %d roles, want %d", len(got), len(want))
	}
	for i, name := range want {
		if got[i].Name != name {
			t.Fatalf("position %d is %q, want %q", i, got[i].Name, name)
		}
	}
}

func TestG710_SortedDoesNotMutateInput(t *testing.T) {
	roles := map[string]*model.Role{
		"r-a": g710Role(t, "alpha", 1, 0),
		"r-b": g710Role(t, "beta", 2, 0),
	}
	Sorted(roles)
	if len(roles) != 2 {
		t.Fatalf("input map changed size: %d", len(roles))
	}
}
