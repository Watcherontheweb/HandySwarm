// Store page view models for Gate 9 (G9-08). Pure functions only; no
// handler mounts them yet. The next slice (the store page handlers) maps
// IndexEntry values into ListingInput / AppPageInput / InstallInput and
// calls BuildListing, BuildAppPage and BuildInstallScreen.
package appstore

import (
	"strings"
	"sync"
	"unicode"
)

// PlainText makes an untrusted string safe to show as plain text:
// control characters and angle brackets are removed.
func PlainText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '<' || r == '>' {
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// storePermissionLabels gives plain-language labels for permissions whose
// machine name does not read well on its own.
var storePermissionLabels = map[string]string{
	"camera":        "Can use the camera",
	"microphone":    "Can use the microphone",
	"location":      "Can see where this device is",
	"contacts":      "Can read your contacts",
	"notifications": "Can show notifications",
	"network":       "Can reach the network",
	"files":         "Can read and write files in its own folder",
	"clipboard":     "Can read the clipboard",
	"downloads":     "Can download files",
	"storage":       "Can store data on this device",
}

var (
	storeKnownOnce  sync.Once
	storeKnownNames map[string]bool
)

// storeKnownPermissionNames snapshots the known permission list once, so
// every known permission gets a plain label and every other name is marked
// as unknown. It is built lazily to avoid package init ordering.
func storeKnownPermissionNames() map[string]bool {
	storeKnownOnce.Do(func() {
		m := make(map[string]bool, len(KnownPermissions()))
		for _, p := range KnownPermissions() {
			if p == "" {
				continue
			}
			m[p] = true
		}
		storeKnownNames = m
	})
	return storeKnownNames
}

// PermissionLabel returns a plain-language label for a permission name.
// Names that are not known permissions are marked so the page can show them
// as unexpected.
func PermissionLabel(name string) string {
	if !storeKnownPermissionNames()[name] {
		return "unknown permission: " + PlainText(name)
	}
	if l, ok := storePermissionLabels[name]; ok {
		return l
	}
	if h := storeHumanize(name); h != "" {
		return h
	}
	return "Can use a device capability"
}

func storeHumanize(name string) string {
	words := strings.FieldsFunc(name, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ':' || r == '/' || unicode.IsSpace(r)
	})
	for i, w := range words {
		if w == "" {
			continue
		}
		rs := []rune(w)
		rs[0] = unicode.ToUpper(rs[0])
		words[i] = string(rs)
	}
	return strings.Join(words, " ")
}

// ListingItem is one row of the store listing.
type ListingItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Price     string `json:"price"`
	Blocked   bool   `json:"blocked"`
}

// ListingInput is the untrusted shape a store page hands to BuildListing.
type ListingInput struct {
	ID        string
	Name      string
	Publisher string
	Price     string
	Blocked   bool
}

// Listing is the store listing page view model.
type Listing struct {
	Items []ListingItem `json:"items"`
}

// BuildListing sanitizes listing rows for the store page.
func BuildListing(in []ListingInput) Listing {
	l := Listing{Items: make([]ListingItem, 0, len(in))}
	for _, row := range in {
		l.Items = append(l.Items, ListingItem{
			ID:        PlainText(row.ID),
			Name:      PlainText(row.Name),
			Publisher: PlainText(row.Publisher),
			Price:     PlainText(row.Price),
			Blocked:   row.Blocked,
		})
	}
	return l
}

// PermissionView is a permission shown on an app page or install screen.
type PermissionView struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// RequestedModelView is a model an app asks to download, shown like a
// permission. The download itself is handed to the modeldl request flow
// and needs a passkey-approved admin approval.
type RequestedModelView struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	SourceURL string `json:"source_url"`
	Licence   string `json:"licence"`
	Hash      string `json:"hash"`
}

// RequestedModelInput is the untrusted shape of one requested model.
type RequestedModelInput struct {
	Name      string
	SizeBytes int64
	SourceURL string
	Licence   string
	Hash      string
}

// AppPage is the app page view model.
type AppPage struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Publisher   string               `json:"publisher"`
	Description string               `json:"description"`
	Price       string               `json:"price"`
	Blocked     bool                 `json:"blocked"`
	Permissions []PermissionView     `json:"permissions"`
	Models      []RequestedModelView `json:"models"`
}

// AppPageInput is the untrusted shape a store page hands to BuildAppPage.
type AppPageInput struct {
	ID          string
	Name        string
	Publisher   string
	Description string
	Price       string
	Blocked     bool
	Permissions []string
	Models      []RequestedModelInput
}

// BuildAppPage sanitizes an app page for the store.
func BuildAppPage(in AppPageInput) AppPage {
	return AppPage{
		ID:          PlainText(in.ID),
		Name:        PlainText(in.Name),
		Publisher:   PlainText(in.Publisher),
		Description: PlainText(in.Description),
		Price:       PlainText(in.Price),
		Blocked:     in.Blocked,
		Permissions: permissionViews(in.Permissions),
		Models:      requestedModelViews(in.Models),
	}
}

func permissionViews(names []string) []PermissionView {
	out := make([]PermissionView, 0, len(names))
	for _, n := range names {
		out = append(out, PermissionView{Name: PlainText(n), Label: PermissionLabel(n)})
	}
	return out
}

func requestedModelViews(in []RequestedModelInput) []RequestedModelView {
	out := make([]RequestedModelView, 0, len(in))
	for _, m := range in {
		out = append(out, RequestedModelView{
			Name:      PlainText(m.Name),
			SizeBytes: m.SizeBytes,
			SourceURL: PlainText(m.SourceURL),
			Licence:   PlainText(m.Licence),
			Hash:      PlainText(m.Hash),
		})
	}
	return out
}

// ModelDownloadNotice is shown on the install screen: model downloads do
// not happen here; they are handed to the model download request flow
// (modeldl) and need an admin approval made with a passkey.
const ModelDownloadNotice = "Model downloads are handed to the model download request and need an admin approval signed with a passkey."

// InstallScreen is what the admin is approving before an app installs.
type InstallScreen struct {
	AppID         string               `json:"app_id"`
	AppName       string               `json:"app_name"`
	Blocked       bool                 `json:"blocked"`
	CanInstall    bool                 `json:"can_install"`
	Permissions   []PermissionView     `json:"permissions"`
	Models        []RequestedModelView `json:"models"`
	ModelDownload string               `json:"model_download"`
}

// InstallInput is the untrusted shape a store page hands to
// BuildInstallScreen.
type InstallInput struct {
	AppID       string
	AppName     string
	Blocked     bool
	Permissions []string
	Models      []RequestedModelInput
}

// BuildInstallScreen builds the approval screen. A blocked app gets no
// install action.
func BuildInstallScreen(in InstallInput) InstallScreen {
	return InstallScreen{
		AppID:         PlainText(in.AppID),
		AppName:       PlainText(in.AppName),
		Blocked:       in.Blocked,
		CanInstall:    !in.Blocked,
		Permissions:   permissionViews(in.Permissions),
		Models:        requestedModelViews(in.Models),
		ModelDownload: ModelDownloadNotice,
	}
}
