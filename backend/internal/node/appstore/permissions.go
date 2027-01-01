package appstore

import (
	"errors"
	"fmt"
	"sort"
)

// knownPermissions is the closed list of permission names an admin may grant
// to an installed app. Default deny: anything not on this list is unknown and
// is refused, including every name that would write the catalog, the settings
// or an agent profile. Those changes are proposals an admin approves with a
// signed action, never a grant.
var knownPermissions = []string{
	"chat.read",
	"chat.send",
	"files.read",
	"model.run",
	"net.fetch",
	"notify.send",
	"profile.read",
}

// Proposal kinds. An app asks for a change with one of these; the value is
// approved by an admin signing an action, not by a timer, an agent or a server.
const (
	KindCatalogPropose  = "catalog.propose"
	KindSettingsPropose = "settings.propose"
)

var (
	// ErrNoGrants refuses an app that has no approved grants at all.
	ErrNoGrants = errors.New("appstore: app has no approved grants")
	// ErrNotGranted refuses a permission the app was not granted.
	ErrNotGranted = errors.New("appstore: permission is not granted")
	// ErrUnknownPerm refuses a permission name that is not on the closed list.
	ErrUnknownPerm = errors.New("appstore: unknown permission name")
	// ErrBadProposalKind refuses a proposal kind that is not an admin proposal.
	ErrBadProposalKind = errors.New("appstore: proposal kind is not an admin proposal")
	// ErrBadProposal refuses a proposal with no app id or no body.
	ErrBadProposal = errors.New("appstore: proposal needs an app id and a body")
)

// Grant is the set of permission names an admin approved for one app.
type Grant map[string]bool

// Grants maps an app id to the permissions an admin approved for it. An app
// that is absent, or present with an empty set, has no grants and is refused.
type Grants map[string]Grant

// Proposal is a change an installed app asks an admin to approve. It carries
// the app id so the approval is bound to the app that asked for it.
type Proposal struct {
	AppID string
	Kind  string
	Body  string
}

// KnownPermissions returns the permission names an admin may grant.
func KnownPermissions() []string {
	return append([]string(nil), knownPermissions...)
}

// KnownPermission reports whether name is a permission an admin may grant.
func KnownPermission(name string) bool {
	for _, p := range knownPermissions {
		if p == name {
			return true
		}
	}
	return false
}

// Grant returns the approved permission set for appID, or nil when the app has
// no grants.
func (g Grants) Grant(appID string) Grant { return g[appID] }

// Permissions returns the approved permission names for appID, sorted.
func (g Grants) Permissions(appID string) []string {
	set := g[appID]
	out := make([]string, 0, len(set))
	for name, on := range set {
		if on {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Check refuses an app with no grants, a permission that was not granted, and
// any permission name that is not on the closed list. Writes are never
// granted, so a request for catalog.write, settings.write, profile.write or
// any other write name is refused as unknown.
func Check(grants Grants, appID, perm string) error {
	if !KnownPermission(perm) {
		return fmt.Errorf("%w: %q", ErrUnknownPerm, perm)
	}
	set := grants[appID]
	if len(set) == 0 {
		return fmt.Errorf("%w: %q", ErrNoGrants, appID)
	}
	if !set[perm] {
		return fmt.Errorf("%w: %q", ErrNotGranted, perm)
	}
	return nil
}

// Propose builds a proposal for an admin to approve by signed action. Only the
// two admin proposal kinds are accepted; every other kind, including any write
// name, is refused.
func Propose(appID, kind, body string) (Proposal, error) {
	if appID == "" || body == "" {
		return Proposal{}, ErrBadProposal
	}
	switch kind {
	case KindCatalogPropose, KindSettingsPropose:
	default:
		return Proposal{}, fmt.Errorf("%w: %q", ErrBadProposalKind, kind)
	}
	return Proposal{AppID: appID, Kind: kind, Body: body}, nil
}

// Diff returns the permissions in next that are not in old, sorted and
// de-duplicated. It never returns a permission that was already held.
func Diff(old, next []string) []string {
	have := make(map[string]bool, len(old))
	for _, p := range old {
		have[p] = true
	}
	seen := map[string]bool{}
	added := []string{}
	for _, p := range next {
		if have[p] || seen[p] {
			continue
		}
		seen[p] = true
		added = append(added, p)
	}
	sort.Strings(added)
	return added
}

// NeedsApproval reports whether widening a grant set adds anything, which is
// the only case that needs an admin's signed approval.
func NeedsApproval(old, next []string) bool {
	return len(Diff(old, next)) > 0
}
