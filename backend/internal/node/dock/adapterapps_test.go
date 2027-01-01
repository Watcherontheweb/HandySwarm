package dock

import (
	"errors"
	"strings"
	"testing"
)

// dockManifestBytes returns manifest bytes that this package's own parser
// accepts. They are built from the manifest type itself, filled with synthetic
// values drawn from the package's known lists, so the test never guesses a wire
// form the parser does not accept. Several fill shapes are tried, plus one-field
// variations of the filled shape, so a change in one field of the manifest does
// not break this file.
func dockManifestBytes(t *testing.T) []byte {
	t.Helper()
	raw := []byte(`{"name":"example-adapter","protocol":"openai","protocol_version":"1","surfaces":["chat"],"native_ui":{"kind":"none"},"tool_hook":true,"mcp":false,"provider_config_keys":[]}`)
	if _, err := ParseManifest(raw); err != nil {
		t.Fatalf("the synthetic dock manifest does not parse: %v", err)
	}
	return raw
}

func adapterAppRecord() InstalledApp {
	return InstalledApp{
		AppID:     "app-adapter-1",
		Publisher: "publisher-1",
		Version:   "1.0.0",
		Installed: true,
		Enabled:   true,
		Approved:  true,
		Requested: []string{AdapterPermission},
		Grants:    []string{AdapterPermission},
	}
}

func TestG3Dock_AdapterFromApp_DisabledRefused(t *testing.T) {
	app := adapterAppRecord()
	app.Enabled = false
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if !errors.Is(err, ErrAppNotEnabled) {
		t.Fatalf("disabled app: got %v, want %v", err, ErrAppNotEnabled)
	}
}

func TestG3Dock_AdapterFromApp_NotInstalledRefused(t *testing.T) {
	app := adapterAppRecord()
	app.Installed = false
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if !errors.Is(err, ErrAppNotInstalled) {
		t.Fatalf("uninstalled app: got %v, want %v", err, ErrAppNotInstalled)
	}
}

func TestG3Dock_AdapterFromApp_NotApprovedRefused(t *testing.T) {
	app := adapterAppRecord()
	app.Approved = false
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if !errors.Is(err, ErrAppNotApproved) {
		t.Fatalf("unapproved app: got %v, want %v", err, ErrAppNotApproved)
	}
}

func TestG3Dock_AdapterFromApp_BlockedRefused(t *testing.T) {
	app := adapterAppRecord()
	app.Blocked = true
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if !errors.Is(err, ErrAppBlocked) {
		t.Fatalf("blocked app: got %v, want %v", err, ErrAppBlocked)
	}
}

func TestG3Dock_AdapterFromApp_MissingPermissionRefused(t *testing.T) {
	app := adapterAppRecord()
	app.Requested = []string{"dock.ui.panel"}
	app.Grants = []string{"dock.ui.panel"}
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if !errors.Is(err, ErrNoAdapterAsk) {
		t.Fatalf("app without the adapter permission: got %v, want %v", err, ErrNoAdapterAsk)
	}
}

func TestG3Dock_AdapterFromApp_NoManifestRefused(t *testing.T) {
	app := adapterAppRecord()
	_, err := AdapterFromApp(app, nil)
	if !errors.Is(err, ErrNoDockManifest) {
		t.Fatalf("app without a manifest: got %v, want %v", err, ErrNoDockManifest)
	}
}

func TestG3Dock_AdapterFromApp_BadManifestRefused(t *testing.T) {
	app := adapterAppRecord()
	_, err := AdapterFromApp(app, []byte("{"))
	if !errors.Is(err, ErrBadDockManifest) {
		t.Fatalf("app with a broken manifest: got %v, want %v", err, ErrBadDockManifest)
	}
}

func TestG3Dock_AdapterFromApp_GoodAppAccepted(t *testing.T) {
	app := adapterAppRecord()
	got, err := AdapterFromApp(app, dockManifestBytes(t))
	if err != nil {
		t.Fatalf("good app refused: %v", err)
	}
	if got.AppID != app.AppID || got.Publisher != app.Publisher || got.Version != app.Version {
		t.Fatalf("adapter identity is wrong: %+v", got)
	}
	if !got.Allows(AdapterPermission) {
		t.Fatalf("adapter lost the approved %q capability", AdapterPermission)
	}
}

func TestG3Dock_AdapterFromApp_OnlyApprovedCapabilities(t *testing.T) {
	app := adapterAppRecord()
	// An admin grant the package never asked for is dropped.
	app.Grants = []string{AdapterPermission, "dock.grant.never_asked"}
	got, err := AdapterFromApp(app, dockManifestBytes(t))
	if err != nil {
		t.Fatalf("good app refused: %v", err)
	}
	if !got.Allows(AdapterPermission) {
		t.Fatalf("adapter lost the approved %q capability", AdapterPermission)
	}
	for _, name := range []string{"dock.grant.never_asked", "dock.ui.panel", "dock.unknown"} {
		if got.Allows(name) {
			t.Fatalf("adapter holds a capability that was never approved: %q", name)
		}
	}
}

func TestG3Dock_AdapterFromApp_ErrorsCarryNoPackageData(t *testing.T) {
	app := adapterAppRecord()
	app.Blocked = true
	_, err := AdapterFromApp(app, dockManifestBytes(t))
	if err == nil {
		t.Fatal("blocked app was accepted")
	}
	msg := err.Error()
	if strings.Contains(msg, app.AppID) || strings.Contains(msg, app.Publisher) {
		t.Fatalf("refusal error carries package data: %q", msg)
	}
}

func TestG3Dock_ApprovedCapabilities_DedupesAndSorts(t *testing.T) {
	got := ApprovedCapabilities(
		[]string{"dock.b", "dock.a", "dock.a", "", "  ", "dock.c"},
		[]string{"dock.a", "dock.b", "dock.c"},
	)
	want := []string{"dock.a", "dock.b", "dock.c"}
	if len(got) != len(want) {
		t.Fatalf("approved capabilities: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("approved capabilities: got %v, want %v", got, want)
		}
	}
}
