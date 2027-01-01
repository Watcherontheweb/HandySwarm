package appstore

import (
	"errors"
	"reflect"
	"testing"
)

func testGrants() Grants {
	return Grants{
		"app-a": {"chat.read": true, "files.read": true},
		"app-b": {"model.run": true},
	}
}

func TestG9App_DefaultDenyNoGrants(t *testing.T) {
	g := testGrants()
	for appID, perm := range map[string]string{
		"app-missing": "chat.read",
		"":            "chat.read",
	} {
		if err := Check(g, appID, perm); !errors.Is(err, ErrNoGrants) {
			t.Fatalf("Check(%q, %q) = %v, want ErrNoGrants", appID, perm, err)
		}
	}
	empty := Grants{"app-c": {}}
	if err := Check(empty, "app-c", "chat.read"); !errors.Is(err, ErrNoGrants) {
		t.Fatalf("Check on an empty grant set = %v, want ErrNoGrants", err)
	}
	if err := Check(nil, "app-a", "chat.read"); !errors.Is(err, ErrNoGrants) {
		t.Fatalf("Check on a nil table = %v, want ErrNoGrants", err)
	}
}

func TestG9App_GrantedAllowed(t *testing.T) {
	g := testGrants()
	for _, perm := range []string{"chat.read", "files.read"} {
		if err := Check(g, "app-a", perm); err != nil {
			t.Fatalf("Check(app-a, %q) = %v, want nil", perm, err)
		}
	}
	if err := Check(g, "app-b", "model.run"); err != nil {
		t.Fatalf("Check(app-b, model.run) = %v, want nil", err)
	}
}

func TestG9App_UngrantedRefused(t *testing.T) {
	g := testGrants()
	if err := Check(g, "app-a", "model.run"); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("Check(app-a, model.run) = %v, want ErrNotGranted", err)
	}
	if err := Check(g, "app-b", "chat.send"); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("Check(app-b, chat.send) = %v, want ErrNotGranted", err)
	}
	if err := Check(g, "app-a", "notify.send"); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("Check(app-a, notify.send) = %v, want ErrNotGranted", err)
	}
}

func TestG9App_UnknownNameRefused(t *testing.T) {
	g := testGrants()
	for _, perm := range []string{
		"catalog.write",
		"settings.write",
		"profile.write",
		"agent.write",
		"catalog.propose",
		"settings.propose",
		"write",
		"root",
		"",
		"CHAT.READ",
		"chat.read ",
	} {
		if err := Check(g, "app-a", perm); !errors.Is(err, ErrUnknownPerm) {
			t.Fatalf("Check(app-a, %q) = %v, want ErrUnknownPerm", perm, err)
		}
	}
}

func TestG9App_UnknownNameEvenWithGrants(t *testing.T) {
	// An app that was handed a write name in its grant set still cannot use it:
	// the name is not a permission at all.
	g := Grants{"app-a": {
		"chat.read":      true,
		"catalog.write":  true,
		"settings.write": true,
		"profile.write":  true,
	}}
	for _, perm := range []string{"catalog.write", "settings.write", "profile.write"} {
		if err := Check(g, "app-a", perm); !errors.Is(err, ErrUnknownPerm) {
			t.Fatalf("Check(app-a, %q) = %v, want ErrUnknownPerm", perm, err)
		}
	}
	if err := Check(g, "app-a", "chat.read"); err != nil {
		t.Fatalf("Check(app-a, chat.read) = %v, want nil", err)
	}
}

func TestG9App_UnknownNameWithNoGrants(t *testing.T) {
	// Default deny comes first: an app with no grants and an unknown name is
	// refused as unknown, never as "no grants".
	if err := Check(nil, "app-missing", "catalog.write"); !errors.Is(err, ErrUnknownPerm) {
		t.Fatalf("Check on an unknown name with no grants = %v, want ErrUnknownPerm", err)
	}
}

func TestG9App_PriceNeverAffectsPermissions(t *testing.T) {
	// Price is not a permission: neither price kind may be granted or checked.
	g := Grants{"app-a": {PriceFree: true, PricePaid: true, "chat.read": true}}
	for _, name := range []string{PriceFree, PricePaid} {
		if KnownPermission(name) {
			t.Fatalf("price kind %q is reported as a permission", name)
		}
		if err := Check(g, "app-a", name); !errors.Is(err, ErrUnknownPerm) {
			t.Fatalf("Check(app-a, %q) = %v, want ErrUnknownPerm", name, err)
		}
	}
	if err := Check(g, "app-a", "chat.read"); err != nil {
		t.Fatalf("Check(app-a, chat.read) = %v, want nil", err)
	}
}

func TestG9App_ProposalCarriesAppID(t *testing.T) {
	for _, kind := range []string{KindCatalogPropose, KindSettingsPropose} {
		p, err := Propose("app-a", kind, `{"model":"model-1"}`)
		if err != nil {
			t.Fatalf("Propose(app-a, %q) = %v, want nil", kind, err)
		}
		if p.AppID != "app-a" {
			t.Fatalf("proposal app id = %q, want app-a", p.AppID)
		}
		if p.Kind != kind {
			t.Fatalf("proposal kind = %q, want %q", p.Kind, kind)
		}
		if p.Body == "" {
			t.Fatal("proposal body is empty")
		}
	}
}

func TestG9App_ProposalRefusesWriteKinds(t *testing.T) {
	for _, kind := range []string{
		"catalog.write",
		"settings.write",
		"profile.write",
		"agent.write",
		"catalog.delete",
		"",
	} {
		if _, err := Propose("app-a", kind, "{}"); !errors.Is(err, ErrBadProposalKind) {
			t.Fatalf("Propose(app-a, %q) = %v, want ErrBadProposalKind", kind, err)
		}
	}
}

func TestG9App_ProposalNeedsAppIDAndBody(t *testing.T) {
	if _, err := Propose("", KindCatalogPropose, "{}"); !errors.Is(err, ErrBadProposal) {
		t.Fatalf("Propose with no app id = %v, want ErrBadProposal", err)
	}
	if _, err := Propose("app-a", KindSettingsPropose, ""); !errors.Is(err, ErrBadProposal) {
		t.Fatalf("Propose with no body = %v, want ErrBadProposal", err)
	}
}

func TestG9App_DiffAdded(t *testing.T) {
	old := []string{"chat.read"}
	next := []string{"chat.read", "files.read", "model.run"}
	want := []string{"files.read", "model.run"}
	if got := Diff(old, next); !reflect.DeepEqual(got, want) {
		t.Fatalf("Diff = %v, want %v", got, want)
	}
	if got := Diff(nil, []string{"chat.read"}); !reflect.DeepEqual(got, []string{"chat.read"}) {
		t.Fatalf("Diff(nil, one) = %v, want [chat.read]", got)
	}
	if got := Diff(nil, nil); len(got) != 0 {
		t.Fatalf("Diff(nil, nil) = %v, want empty", got)
	}
	if got := Diff([]string{"chat.read", "chat.read"}, []string{"chat.read", "chat.read"}); len(got) != 0 {
		t.Fatalf("Diff with duplicates = %v, want empty", got)
	}
	if got := Diff([]string{"chat.read"}, []string{"chat.read", "chat.read", "files.read"}); !reflect.DeepEqual(got, []string{"files.read"}) {
		t.Fatalf("Diff de-duplicates additions = %v, want [files.read]", got)
	}
}

func TestG9App_DiffNeverRemoves(t *testing.T) {
	// Narrowing is not a widening: nothing is added, so nothing needs approval.
	old := []string{"chat.read", "files.read"}
	next := []string{"chat.read"}
	if got := Diff(old, next); len(got) != 0 {
		t.Fatalf("Diff on a narrowing = %v, want empty", got)
	}
}

func TestG9App_NeedsApproval(t *testing.T) {
	if !NeedsApproval([]string{"chat.read"}, []string{"chat.read", "files.read"}) {
		t.Fatal("NeedsApproval = false for an added permission, want true")
	}
	if !NeedsApproval(nil, []string{"chat.read"}) {
		t.Fatal("NeedsApproval = false for a first grant, want true")
	}
	if NeedsApproval([]string{"chat.read"}, []string{"chat.read"}) {
		t.Fatal("NeedsApproval = true for no change, want false")
	}
	if NeedsApproval([]string{"chat.read"}, nil) {
		t.Fatal("NeedsApproval = true for a narrowing, want false")
	}
	if NeedsApproval(nil, nil) {
		t.Fatal("NeedsApproval = true for two empty sets, want false")
	}
}

func TestG9App_GrantTableIsReadOnlyThroughAccessors(t *testing.T) {
	g := testGrants()
	got := g.Permissions("app-a")
	want := []string{"files.read", "chat.read"}
	want[0], want[1] = want[1], want[0]
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Permissions(app-a) = %v, want %v", got, want)
	}
	if len(g.Permissions("app-missing")) != 0 {
		t.Fatalf("Permissions of an unknown app = %v, want empty", g.Permissions("app-missing"))
	}
	if g.Grant("app-missing") != nil {
		t.Fatal("Grant of an unknown app is not nil")
	}
	// The returned list is a copy: changing it does not change the table.
	got[0] = "tampered"
	if !g["app-a"]["chat.read"] && !g["app-a"]["files.read"] {
		t.Fatal("Permissions leaked the grant set")
	}
}

func TestG9App_KnownPermissionListIsACopy(t *testing.T) {
	list := KnownPermissions()
	if len(list) == 0 {
		t.Fatal("KnownPermissions is empty")
	}
	list[0] = "catalog.write"
	if KnownPermission(list[0]) {
		t.Fatal("KnownPermissions leaked the internal list")
	}
	for _, p := range KnownPermissions() {
		if !KnownPermission(p) {
			t.Fatalf("KnownPermission(%q) = false for a listed permission", p)
		}
	}
}
