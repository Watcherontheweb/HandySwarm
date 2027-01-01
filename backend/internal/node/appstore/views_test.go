package appstore

import (
	"strings"
	"testing"
	"unicode"
)

func g908HasUnsafeRune(s string) bool {
	for _, r := range s {
		if r == '<' || r == '>' || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func TestG908_PlainText_StripsControlCharsAndAngleBrackets(t *testing.T) {
	in := "he" + string(rune(0)) + "llo" + "\u001b[2m <script>alert(1)</script> " + "\u007f" + "world"
	got := PlainText(in)
	if g908HasUnsafeRune(got) {
		t.Fatalf("PlainText kept unsafe characters: %q", got)
	}
	if !strings.Contains(got, "hello") || !strings.Contains(got, "world") {
		t.Fatalf("PlainText dropped ordinary text: %q", got)
	}
}

func TestG908_PermissionLabel_EveryKnownPermissionHasAPlainLabel(t *testing.T) {
	known := KnownPermissions()
	if len(known) == 0 {
		t.Fatal("no known permissions")
	}
	for _, p := range known {
		if p == "" {
			continue
		}
		label := PermissionLabel(p)
		if label == "" {
			t.Fatalf("permission %q has no label", p)
		}
		if strings.HasPrefix(label, "unknown permission") {
			t.Fatalf("known permission %q has no plain label: %q", p, label)
		}
		if g908HasUnsafeRune(label) {
			t.Fatalf("label for %q is not plain text: %q", p, label)
		}
	}
}

func TestG908_PermissionLabel_UnknownPermissionIsMarked(t *testing.T) {
	label := PermissionLabel("not_a_real_permission_xyz")
	if !strings.HasPrefix(label, "unknown permission") {
		t.Fatalf("unknown permission label = %q", label)
	}
}

func TestG908_PermissionLabel_EmptyPermissionIsMarked(t *testing.T) {
	label := PermissionLabel("")
	if !strings.HasPrefix(label, "unknown permission") {
		t.Fatalf("empty permission label = %q", label)
	}
}

func TestG908_Listing_SanitizesRows(t *testing.T) {
	l := BuildListing([]ListingInput{
		{ID: "app-1", Name: "<b>Notes</b>", Publisher: "pub" + "\u0000" + "-1", Price: "free"},
	})
	if len(l.Items) != 1 {
		t.Fatalf("listing has %d items, want 1", len(l.Items))
	}
	item := l.Items[0]
	if g908HasUnsafeRune(item.Name) {
		t.Fatalf("name kept unsafe characters: %q", item.Name)
	}
	if !strings.Contains(item.Name, "Notes") {
		t.Fatalf("name dropped ordinary text: %q", item.Name)
	}
	if item.Publisher != "pub-1" {
		t.Fatalf("publisher = %q, want %q", item.Publisher, "pub-1")
	}
	if item.Price != "free" {
		t.Fatalf("price = %q, want %q", item.Price, "free")
	}
}

func TestG908_Listing_KeepsBlockedFlag(t *testing.T) {
	l := BuildListing([]ListingInput{{ID: "app-2", Blocked: true}})
	if !l.Items[0].Blocked {
		t.Fatal("blocked flag was lost")
	}
}

func TestG908_AppPage_DescriptionIsPlainText(t *testing.T) {
	p := BuildAppPage(AppPageInput{ID: "app-1", Description: "line" + "\u0000" + " <i>text</i>"})
	if g908HasUnsafeRune(p.Description) {
		t.Fatalf("description kept unsafe characters: %q", p.Description)
	}
	if !strings.Contains(p.Description, "text") {
		t.Fatalf("description dropped ordinary text: %q", p.Description)
	}
}

func TestG908_AppPage_PermissionsCarryLabels(t *testing.T) {
	known := KnownPermissions()
	p := BuildAppPage(AppPageInput{Permissions: known})
	if len(p.Permissions) != len(known) {
		t.Fatalf("app page has %d permissions, want %d", len(p.Permissions), len(known))
	}
	for i, pv := range p.Permissions {
		if pv.Label == "" {
			t.Fatalf("permission %d has no label", i)
		}
	}
}

func TestG908_AppPage_ListsRequestedModels(t *testing.T) {
	p := BuildAppPage(AppPageInput{
		ID: "app-1",
		Models: []RequestedModelInput{{
			Name:      "model-a",
			SizeBytes: 2048,
			SourceURL: "https://models.example/model-a",
			Licence:   "apache-2.0",
			Hash:      "def456",
		}},
	})
	if len(p.Models) != 1 {
		t.Fatalf("app page has %d models, want 1", len(p.Models))
	}
	if p.Models[0].Name != "model-a" || p.Models[0].SizeBytes != 2048 {
		t.Fatalf("model view = %+v", p.Models[0])
	}
}

func TestG908_InstallScreen_ShowsRequestedModels(t *testing.T) {
	s := BuildInstallScreen(InstallInput{
		AppID: "app-1",
		Models: []RequestedModelInput{{
			Name:      "model" + "\u0000" + "-a",
			SizeBytes: 1024,
			SourceURL: "https://models.example/model-a",
			Licence:   "apache-2.0",
			Hash:      "abc123",
		}},
	})
	if len(s.Models) != 1 {
		t.Fatalf("install screen has %d models, want 1", len(s.Models))
	}
	m := s.Models[0]
	if m.Name != "model-a" {
		t.Fatalf("model name = %q, want %q", m.Name, "model-a")
	}
	if m.SizeBytes != 1024 {
		t.Fatalf("model size = %d, want 1024", m.SizeBytes)
	}
	if m.SourceURL != "https://models.example/model-a" {
		t.Fatalf("model source = %q", m.SourceURL)
	}
	if m.Licence != "apache-2.0" {
		t.Fatalf("model licence = %q", m.Licence)
	}
	if m.Hash != "abc123" {
		t.Fatalf("model hash = %q", m.Hash)
	}
}

func TestG908_InstallScreen_BlockedAppHasNoInstallAction(t *testing.T) {
	s := BuildInstallScreen(InstallInput{AppID: "app-1", Blocked: true})
	if s.CanInstall {
		t.Fatal("blocked app got an install action")
	}
	if !s.Blocked {
		t.Fatal("blocked flag was lost")
	}
}

func TestG908_InstallScreen_UnblockedAppCanInstall(t *testing.T) {
	s := BuildInstallScreen(InstallInput{AppID: "app-1"})
	if !s.CanInstall {
		t.Fatal("unblocked app got no install action")
	}
}

func TestG908_InstallScreen_ModelDownloadNeedsPasskeyAdminApproval(t *testing.T) {
	s := BuildInstallScreen(InstallInput{AppID: "app-1"})
	if !strings.Contains(s.ModelDownload, "passkey") {
		t.Fatalf("model download notice does not mention a passkey: %q", s.ModelDownload)
	}
	if !strings.Contains(s.ModelDownload, "admin") {
		t.Fatalf("model download notice does not mention an admin: %q", s.ModelDownload)
	}
}
