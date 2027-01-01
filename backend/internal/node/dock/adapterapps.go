// Package dock: third-party adapters delivered as Gate 9 store apps.
//
// An adapter is never trusted because it is a package: it is trusted only when
// the store record says it is installed, enabled, admin-approved and not
// blocked, and when the package itself asks for the dock adapter permission.
// Capabilities are default deny (O6): an admin grant that the package did not
// ask for is dropped, and a request that no admin approved is dropped.
package dock

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// AdapterPermission is the store permission a package must request to run as a
// dock adapter. Weights are not checked here: G9-01 already refuses them.
const AdapterPermission = "dock.adapter"

var (
	ErrAppNotInstalled = errors.New("dock: app is not installed")
	ErrAppNotEnabled   = errors.New("dock: app is installed but not enabled")
	ErrAppBlocked      = errors.New("dock: app is blocked")
	ErrAppNotApproved  = errors.New("dock: app is not admin-approved")
	ErrNoDockManifest  = errors.New("dock: package carries no dock manifest")
	ErrBadDockManifest = errors.New("dock: package dock manifest does not parse")
	ErrNoAdapterAsk    = errors.New("dock: app does not request the dock.adapter permission")
)

// InstalledApp is the installed Gate 9 store record an adapter is built from.
// Requested holds the permissions the package asked for; Grants holds the
// permissions an admin signed off on. Nothing else is granted, and no timer,
// agent or server approves anything here.
type InstalledApp struct {
	AppID     string
	Publisher string
	Version   string
	Installed bool
	Enabled   bool
	Approved  bool
	Blocked   bool
	Requested []string
	Grants    []string
}

// AdapterApp is a third-party adapter that passed the dock gate.
type AdapterApp struct {
	AppID        string
	Publisher    string
	Version      string
	Manifest     Manifest
	Capabilities CapabilitySet
}

// Allows reports whether the adapter holds an approved capability. Default
// deny: anything an admin did not approve is simply not in the set.
func (a AdapterApp) Allows(name string) bool { return a.Capabilities.Allows(name) }

// AdapterFromApp turns an installed store record and the dock manifest bytes
// carried by its package into a dock adapter. Every refusal has its own error
// so the caller can tell the household why the adapter is not running.
func AdapterFromApp(app InstalledApp, raw []byte) (AdapterApp, error) {
	if !app.Installed {
		return AdapterApp{}, ErrAppNotInstalled
	}
	if !app.Enabled {
		return AdapterApp{}, ErrAppNotEnabled
	}
	if app.Blocked {
		return AdapterApp{}, ErrAppBlocked
	}
	if !app.Approved {
		return AdapterApp{}, ErrAppNotApproved
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return AdapterApp{}, ErrNoDockManifest
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return AdapterApp{}, fmt.Errorf("%w: %v", ErrBadDockManifest, err)
	}
	if !asksAdapter(app.Requested) {
		return AdapterApp{}, ErrNoAdapterAsk
	}
	return AdapterApp{
		AppID:        app.AppID,
		Publisher:    app.Publisher,
		Version:      app.Version,
		Manifest:     m,
		Capabilities: Capabilities(ApprovedCapabilities(app.Grants, app.Requested), app.Requested),
	}, nil
}

// ApprovedCapabilities is the default-deny capability list: only what an admin
// approved and the package actually asked for, deduplicated and sorted.
func ApprovedCapabilities(granted, requested []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(granted))
	for _, g := range granted {
		g = strings.TrimSpace(g)
		if g == "" || seen[g] {
			continue
		}
		if !hasString(requested, g) {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

func asksAdapter(requested []string) bool {
	for _, r := range requested {
		if strings.TrimSpace(r) == AdapterPermission {
			return true
		}
	}
	return false
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) == want {
			return true
		}
	}
	return false
}
