package appstore_test

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/fold"
)

func TestG9Community_ManifestValidates(t *testing.T) {
	m, err := appstore.CommunityManifest()
	if err != nil {
		t.Fatalf("community manifest: %v", err)
	}
	if err := appstore.Validate(m); err != nil {
		t.Fatalf("community manifest fails G9-01: %v", err)
	}
	if m.AppID != appstore.CommunityAppID || m.Version != appstore.CommunityVersion || m.Price != appstore.PriceFree {
		t.Fatalf("manifest = %+v", m)
	}
	if len(m.Models) != 0 {
		t.Fatalf("community app requests %d models", len(m.Models))
	}
}

func TestG9Community_PermissionsLimitedAndCopied(t *testing.T) {
	m, err := appstore.CommunityManifest()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ui.panel": true, "net.named": true}
	if len(m.Permissions) != len(want) {
		t.Fatalf("permissions = %v", m.Permissions)
	}
	for _, p := range m.Permissions {
		if !want[p] {
			t.Fatalf("unexpected permission %q", p)
		}
	}
	p := appstore.CommunityPermissions()
	p[0] = "inventory.read"
	if appstore.CommunityPermissions()[0] == "inventory.read" {
		t.Fatal("CommunityPermissions shares its backing array")
	}
}

func TestG9Community_CheckRefusesWidenedManifest(t *testing.T) {
	base, err := appstore.CommunityManifest()
	if err != nil {
		t.Fatal(err)
	}
	wider := base
	wider.Permissions = append(appstore.CommunityPermissions(), "inventory.read")
	if err := appstore.CheckCommunityManifest(wider); !errors.Is(err, appstore.ErrNotCommunityPermission) {
		t.Fatalf("widened permissions: err = %v", err)
	}
	paid := base
	paid.Price = appstore.PricePaid
	if appstore.CheckCommunityManifest(paid) == nil {
		t.Fatal("a paid community manifest was accepted")
	}
	model := base
	model.Models = []appstore.ModelRequest{{Name: "m", SourceURL: "https://models.example/m.bin", Licence: "l", SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", SizeBytes: 1}}
	if appstore.CheckCommunityManifest(model) == nil {
		t.Fatal("a community manifest with a model request was accepted")
	}
	other := base
	other.AppID = "example.other"
	if appstore.CheckCommunityManifest(other) == nil {
		t.Fatal("another app id passed the community check")
	}
	bad := base
	bad.Format = 0
	if appstore.CheckCommunityManifest(bad) == nil {
		t.Fatal("a manifest failing G9-01 passed the community check")
	}
}

func TestG9Community_PreinstalledRequiredButDisabled(t *testing.T) {
	r := appstore.PreinstallRecord()
	if !r.Installed || !r.IsRequired() {
		t.Fatalf("record = %+v, want installed and required", r)
	}
	if r.Enabled || len(r.Grants) != 0 || r.Sharing {
		t.Fatalf("record = %+v, want disabled, no grants, sharing off", r)
	}
}

func TestG9Community_EnableNeedsSignedEntry(t *testing.T) {
	r := appstore.PreinstallRecord()
	got, err := r.Enable(false)
	if !errors.Is(err, appstore.ErrEnableNeedsSignedEntry) || got.Enabled {
		t.Fatalf("unsigned enable: %+v, %v", got, err)
	}
	got, err = r.Enable(true)
	if err != nil || !got.Enabled || got.Sharing {
		t.Fatalf("signed enable: %+v, %v", got, err)
	}
}

func TestG9Community_GrantNeedsSignedEntryAndStaysInSet(t *testing.T) {
	r, _ := appstore.PreinstallRecord().Enable(true)
	if got, err := r.Grant("net.named", false); !errors.Is(err, appstore.ErrGrantNeedsSignedEntry) || len(got.Grants) != 0 {
		t.Fatalf("unsigned grant: %+v, %v", got, err)
	}
	if _, err := r.Grant("inventory.read", true); !errors.Is(err, appstore.ErrNotCommunityPermission) {
		t.Fatalf("out-of-set grant: %v", err)
	}
	g, err := r.Grant("net.named", true)
	if err != nil || len(g.Grants) != 1 || g.Sharing {
		t.Fatalf("signed grant: %+v, %v", g, err)
	}
	g2, _ := g.Grant("net.named", true)
	if len(g2.Grants) != 1 {
		t.Fatalf("repeated grant duplicated: %v", g2.Grants)
	}
	if len(r.Grants) != 0 {
		t.Fatal("Grant changed the original record")
	}
}

func TestG9Community_SharingOffUntilSignedOptIn(t *testing.T) {
	r := appstore.PreinstallRecord()
	if _, err := r.OptInSharing(true); !errors.Is(err, appstore.ErrSharingNeedsSignedOptIn) {
		t.Fatalf("opt-in while disabled: %v", err)
	}
	on, _ := r.Enable(true)
	if got, err := on.OptInSharing(false); !errors.Is(err, appstore.ErrSharingNeedsSignedOptIn) || got.Sharing {
		t.Fatalf("unsigned opt-in: %+v, %v", got, err)
	}
	shared, err := on.OptInSharing(true)
	if err != nil || !shared.Sharing {
		t.Fatalf("signed opt-in: %+v, %v", shared, err)
	}
	off := shared.Disable()
	if off.Enabled || off.Sharing {
		t.Fatalf("disable left %+v", off)
	}
}

func TestG9Community_KindsMatchFold(t *testing.T) {
	if appstore.KindAppEnable != fold.KindAppEnable {
		t.Fatalf("enable kind %q, fold has %q", appstore.KindAppEnable, fold.KindAppEnable)
	}
	if appstore.KindAppGrantSet != fold.KindAppGrantSet {
		t.Fatalf("grant kind %q, fold has %q", appstore.KindAppGrantSet, fold.KindAppGrantSet)
	}
	if appstore.KindCommunityShareOptIn == appstore.KindAppEnable || appstore.KindCommunityShareOptIn == appstore.KindAppGrantSet {
		t.Fatal("the sharing opt-in shares a kind with enable or grant")
	}
}
