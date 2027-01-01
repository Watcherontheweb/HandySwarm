package appstore

import "errors"

// Community app packaging (G9-10). The community app ships with the release
// as an ordinary store app: preinstalled but disabled (proposed default Q2),
// with no grants. Enabling it and every grant need admin-signed fold entries
// (G9-04 kinds app.enable and app.grant_set), and sharing stays off until a
// separate signed opt-in that Gate 10 owns. Required never means enabled.
//
// Reachability: the Gate 9 exit sweep (G9-11) mounts CommunityManifest and
// PreinstallRecord on the node's store view; nothing here starts, enables or
// shares anything.

const (
	// CommunityAppID is the store id of the community app.
	CommunityAppID = "org.skeinworks.community"
	// CommunityVersion is the synthetic version of the shipped package.
	CommunityVersion = "0.1.0"
	// CommunityPublisher is the publisher named in the manifest. The community
	// app is a project app: it is signed by the project keys directly, so it
	// names PublisherProject and carries no publisher signature.
	CommunityPublisher = PublisherProject
	// CommunityLicence is the licence named in the manifest.
	CommunityLicence = "project-licence"
	// CommunityProductRange is the product range the package is built for.
	CommunityProductRange = "skeinworks-1"

	// KindAppEnable is the fold kind that enables an installed app. The fold
	// owns it (fold.KindAppEnable); appstore only names it because the fold
	// imports appstore and not the other way round.
	KindAppEnable = "app.enable"
	// KindAppGrantSet is the fold kind that sets an app's permissions
	// (fold.KindAppGrantSet).
	KindAppGrantSet = "app.grant_set"
	// KindCommunityShareOptIn is the separate signed opt-in that turns
	// community sharing on. Gate 10 owns it; no grant can stand in for it.
	KindCommunityShareOptIn = "community.share.opt_in"
)

// communityPermissions are the only permissions the community app asks for,
// taken from the fixed G9-01 set: a panel and named egress. Sharing is not a
// permission at all: it is governed by the separate signed opt-in, so no
// grant can turn it on.
var communityPermissions = []string{"ui.panel", "net.named"}

// communitySHA is the synthetic digest of the packaged panel bundle. The
// release build replaces the bundle; the manifest shape is what this slice
// fixes.
const communitySHA = "5f2b1c0e9d8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c"

// Refusals.
var (
	ErrEnableNeedsSignedEntry  = errors.New("appstore: enabling the community app needs an admin-signed app.enable fold entry")
	ErrGrantNeedsSignedEntry   = errors.New("appstore: a community app grant needs an admin-signed app.grant_set fold entry")
	ErrSharingNeedsSignedOptIn = errors.New("appstore: community sharing needs a separate signed opt-in")
	ErrNotCommunityPermission  = errors.New("appstore: the community app may not ask for that permission")
)

// CommunityPermissions returns the permissions the community app is limited
// to, as a fresh slice the caller may change.
func CommunityPermissions() []string {
	return append([]string(nil), communityPermissions...)
}

// CommunityManifest returns the store manifest of the community app: free,
// no requested models, and only the community permissions. It is validated
// with the G9-01 rules before it is returned.
func CommunityManifest() (Manifest, error) {
	m := Manifest{
		Format:       FormatVersion,
		AppID:        CommunityAppID,
		Version:      CommunityVersion,
		Kind:         KindUIPanel,
		ProductRange: CommunityProductRange,
		OS:           "any",
		Arch:         "any",
		Files:        []File{{Path: "panel/community.js", SHA256: communitySHA, Size: 4096}},
		Permissions:  CommunityPermissions(),
		Licence:      CommunityLicence,
		Publisher:    CommunityPublisher,
		Price:        PriceFree,
	}
	if err := CheckCommunityManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// CheckCommunityManifest refuses a community manifest that fails the G9-01
// rules, requests a model, is not free, or asks for a permission outside the
// community set.
func CheckCommunityManifest(m Manifest) error {
	if err := Validate(m); err != nil {
		return err
	}
	if m.AppID != CommunityAppID {
		return errors.New("appstore: not the community app")
	}
	if len(m.Models) != 0 {
		return errors.New("appstore: the community app requests no models")
	}
	if m.Price != PriceFree {
		return errors.New("appstore: the community app is free")
	}
	for _, p := range m.Permissions {
		if !known(p, communityPermissions) {
			return ErrNotCommunityPermission
		}
	}
	return nil
}

// Preinstall is the install record that ships with the release.
type Preinstall struct {
	AppID     string   `json:"app_id"`
	Version   string   `json:"version"`
	Installed bool     `json:"installed"`
	Required  bool     `json:"required"`
	Enabled   bool     `json:"enabled"`
	Grants    []string `json:"grants"`
	Sharing   bool     `json:"sharing"`
}

// IsRequired reports that the app ships with the release. Required never
// means enabled.
func (r Preinstall) IsRequired() bool { return r.Required }

// PreinstallRecord returns the record that ships with the release: installed
// and required, but disabled, with no grants and sharing off.
func PreinstallRecord() Preinstall {
	return Preinstall{
		AppID:     CommunityAppID,
		Version:   CommunityVersion,
		Installed: true,
		Required:  true,
	}
}

// Enable returns the record enabled. It is refused unless the caller holds
// an admin-signed app.enable fold entry that the fold has accepted.
func (r Preinstall) Enable(adminSignedEntry bool) (Preinstall, error) {
	if !adminSignedEntry {
		return r, ErrEnableNeedsSignedEntry
	}
	r.Enabled = true
	return r, nil
}

// Grant returns the record with one more permission. It is refused without
// an admin-signed app.grant_set fold entry, and for any permission outside
// the community set. A grant never turns sharing on.
func (r Preinstall) Grant(permission string, adminSignedEntry bool) (Preinstall, error) {
	if !adminSignedEntry {
		return r, ErrGrantNeedsSignedEntry
	}
	if !known(permission, communityPermissions) {
		return r, ErrNotCommunityPermission
	}
	if known(permission, r.Grants) {
		return r, nil
	}
	r.Grants = append(append([]string(nil), r.Grants...), permission)
	return r, nil
}

// OptInSharing returns the record with sharing on. It is refused without the
// separate signed opt-in, and while the app is disabled: disabling the
// community app stops all sharing at once.
func (r Preinstall) OptInSharing(signedOptIn bool) (Preinstall, error) {
	if !signedOptIn || !r.Enabled {
		return r, ErrSharingNeedsSignedOptIn
	}
	r.Sharing = true
	return r, nil
}

// Disable returns the record disabled, which also stops sharing.
func (r Preinstall) Disable() Preinstall {
	r.Enabled = false
	r.Sharing = false
	return r
}
