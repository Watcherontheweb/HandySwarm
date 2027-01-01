// appstore_g9.go registers the Gate 9 app store fold kinds (G9-04).
//
// The kinds are admin-signed only: an owner or a co-owner with an active
// passkey credential. Nothing here is approved by a timer, by an agent or by
// the server, and nothing here reads a clock. Fold state lives only in
// State.AppStore and is written copy-on-write, never through a package-level
// table.
package fold

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/entry"
)

// App store fold kinds (docs/specs/gate9-app-store.md sections 3-5).
const (
	KindAppInstall  = "app.install"
	KindAppEnable   = "app.enable"
	KindAppDisable  = "app.disable"
	KindAppRemove   = "app.remove"
	KindAppGrantSet = "app.grant_set"
)

// App store price kinds. A price is free or paid; nothing else is a price.
const (
	AppPriceFree = "free"
	AppPricePaid = "paid"
)

// App store lifecycle states, as recorded on an AppRecord.
const (
	AppStateInstalled = "installed"
	AppStateEnabled   = "enabled"
	AppStateDisabled  = "disabled"
)

// Refusals. Every refusal rule has its own sentinel so a negative test can
// name the rule it covers.
var (
	// ErrAppStoreBody is a malformed or over-specified entry body.
	ErrAppStoreBody = errors.New("fold: app store entry body is malformed")
	// ErrAppStoreSigner is an entry whose signer is not a principal of this
	// household (a node key, an unknown id or no signer at all).
	ErrAppStoreSigner = fmt.Errorf("%w: app store entry has no household signer", ErrNotAuthorized)
	// ErrAppStoreNoCredential is a signer without an active passkey credential.
	ErrAppStoreNoCredential = fmt.Errorf("%w: app store signer has no active credential", ErrNotAuthorized)
	// ErrAppStoreNotAdmin is a signer below owner or co-owner rank.
	ErrAppStoreNotAdmin = fmt.Errorf("%w: only an owner or a co-owner may sign app store actions", ErrNotAuthorized)
	// ErrAppStoreField is a missing or malformed field.
	ErrAppStoreField = fmt.Errorf("%w: app store field is missing or malformed", ErrNotAuthorized)
	// ErrAppStorePrice is a price that is not free or paid.
	ErrAppStorePrice = fmt.Errorf("%w: app store price is not free or paid", ErrNotAuthorized)
	// ErrAppStorePermission is a permission the appstore model does not know.
	ErrAppStorePermission = fmt.Errorf("%w: app store permission is not known", ErrNotAuthorized)
	// ErrAppStoreUnknown is an app that is not installed.
	ErrAppStoreUnknown = fmt.Errorf("%w: app is not installed", ErrConflict)
	// ErrAppStoreDuplicate is a second install of an installed app.
	ErrAppStoreDuplicate = fmt.Errorf("%w: app is already installed", ErrConflict)
	// ErrAppStoreNotEnabled is an action that needs an enabled app.
	ErrAppStoreNotEnabled = fmt.Errorf("%w: app is not enabled", ErrConflict)
	// ErrAppStoreAlreadyEnabled is an enable of an already enabled app.
	ErrAppStoreAlreadyEnabled = fmt.Errorf("%w: app is already enabled", ErrConflict)
)

// AppInstallBody is the body of app.install. Installing records what was
// installed; it never enables anything.
type AppInstallBody struct {
	AppID         string   `json:"app_id"`
	Version       string   `json:"version"`
	PackageSHA256 string   `json:"package_sha256"`
	PublisherKey  string   `json:"publisher_key_id"`
	Price         string   `json:"price"`
	Models        []string `json:"models"`
}

// AppEnableBody is the body of app.enable.
type AppEnableBody struct {
	AppID string `json:"app_id"`
}

// AppDisableBody is the body of app.disable.
type AppDisableBody struct {
	AppID string `json:"app_id"`
}

// AppRemoveBody is the body of app.remove.
type AppRemoveBody struct {
	AppID string `json:"app_id"`
}

// AppGrantSetBody is the body of app.grant_set: the whole new permission set,
// replacing whatever the app held before.
type AppGrantSetBody struct {
	AppID       string   `json:"app_id"`
	Permissions []string `json:"permissions"`
}

// AppStoreKinds lists the kinds this file registers, sorted.
func AppStoreKinds() []string {
	return []string{KindAppDisable, KindAppEnable, KindAppGrantSet, KindAppInstall, KindAppRemove}
}

// AppStorePrices lists the known price kinds, sorted.
func AppStorePrices() []string {
	return []string{AppPriceFree, AppPricePaid}
}

// AppStorePermissions returns a sorted copy of the permission names the
// appstore permission model knows. The names are read from
// internal/node/appstore so the two lists cannot drift; appstore is a pure
// helper package and does not import fold, so this import does not cycle.
func AppStorePermissions() []string {
	out := append([]string(nil), appstore.Permissions...)
	sort.Strings(out)
	return out
}

// AppStoreKnownPermission reports whether name is a permission the appstore
// permission model knows. The name is accepted when either the appstore
// permission model or the appstore permission table knows it, so a name that
// is on the table is never refused here.
func AppStoreKnownPermission(name string) bool {
	if name == "" {
		return false
	}
	if appstore.KnownPermission(name) {
		return true
	}
	for _, n := range appstore.Permissions {
		if n == name {
			return true
		}
	}
	return false
}

// AppStoreApp returns the record of an installed app.
func AppStoreApp(st *State, appID string) (AppRecord, bool) {
	rec, ok := st.AppStore[appID]
	return rec, ok
}

// AppStoreApps returns every installed app record, sorted by app id.
func AppStoreApps(st *State) []AppRecord {
	out := make([]AppRecord, 0, len(st.AppStore))
	for _, rec := range st.AppStore {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out
}

// AppStoreEnabled reports whether an installed app is enabled.
func AppStoreEnabled(st *State, appID string) bool {
	rec, ok := st.AppStore[appID]
	return ok && rec.Enabled
}

// AppStoreGrants returns the sorted permission names granted to an installed
// app. An app that is not installed has no grants.
func AppStoreGrants(st *State, appID string) []string {
	rec, ok := st.AppStore[appID]
	if !ok {
		return []string{}
	}
	return append([]string(nil), rec.Permissions...)
}

// AppStoreStateOf reports the lifecycle state of an installed app.
func AppStoreStateOf(st *State, appID string) (string, bool) {
	rec, ok := st.AppStore[appID]
	if !ok {
		return "", false
	}
	if rec.Enabled {
		return AppStateEnabled, true
	}
	return AppStateDisabled, true
}

func init() {
	registerKind(KindAppInstall, applyAppInstall)
	registerKind(KindAppEnable, applyAppEnable)
	registerKind(KindAppDisable, applyAppDisable)
	registerKind(KindAppRemove, applyAppRemove)
	registerKind(KindAppGrantSet, applyAppGrantSet)
}

// appStorePut writes one record copy-on-write: the map is cloned before it is
// touched, so a scratch state that shares the old map never sees the change.
func appStorePut(st *State, appID string, rec AppRecord) {
	next := make(map[string]AppRecord, len(st.AppStore)+1)
	for k, v := range st.AppStore {
		next[k] = v
	}
	next[appID] = rec
	st.AppStore = next
}

// appStoreDrop removes one record copy-on-write.
func appStoreDrop(st *State, appID string) {
	if _, ok := st.AppStore[appID]; !ok {
		return
	}
	next := make(map[string]AppRecord, len(st.AppStore))
	for k, v := range st.AppStore {
		if k == appID {
			continue
		}
		next[k] = v
	}
	st.AppStore = next
}

// decodeAppStoreBody decodes an entry body strictly: a field the kind does not
// know is a refusal, not an ignored extra.
func decodeAppStoreBody(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%w: %v", ErrAppStoreBody, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return fmt.Errorf("%w: trailing data after the body", ErrAppStoreBody)
	}
	return nil
}

// validAppStoreSHA reports whether s is a lower case hex SHA-256.
func validAppStoreSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	return s == strings.ToLower(s)
}

// validAppStoreID reports whether s is usable as an app id: non-empty, no
// whitespace, no control characters and no leading or trailing dot.
func validAppStoreID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// appStoreSignerPrincipal resolves the principal behind an entry's signer.
// The signer id is a principal id, or the id of one of that principal's
// passkey credentials; anything else (a node key, an unknown id, no id at all)
// does not resolve and is refused by the caller.
func appStoreSignerPrincipal(st *State, e entry.Entry) (string, bool) {
	id := e.Signer.ID
	if id == "" {
		return "", false
	}
	if _, ok := st.Principals[id]; ok {
		return id, true
	}
	if c, ok := st.Credentials[id]; ok && c != nil && c.Principal != "" {
		return c.Principal, true
	}
	return "", false
}

// appStoreRank reports the rank a principal holds. The rank is read through
// the current view first, as the catalog kinds do; the rank tables the fold
// keeps in State are read next, so a rank recorded there is never lost.
func appStoreRank(st *State, principal string) (string, bool) {
	if v := CurrentView(st); v != nil {
		if r, ok := v.Rank(principal); ok && r != "" {
			return r, true
		}
	}
	if r, ok := st.Ranks[principal]; ok && r != "" {
		return r, true
	}
	if p := st.Principals[principal]; p != nil && p.Rank != "" {
		return p.Rank, true
	}
	return "", false
}

// appStoreAdmin resolves the signer of an app store entry and refuses anyone
// who is not an owner or a co-owner with an active passkey credential.
func appStoreAdmin(st *State, e entry.Entry) (string, error) {
	principal, ok := appStoreSignerPrincipal(st, e)
	if !ok {
		return "", ErrAppStoreSigner
	}
	if !st.activeCredential(principal) {
		return "", ErrAppStoreNoCredential
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != AccountHuman {
		return "", ErrAppStoreNotAdmin
	}
	rank, ok := appStoreRank(st, principal)
	if !ok || !RankAtLeast(rank, RankCoOwner) {
		return "", ErrAppStoreNotAdmin
	}
	return principal, nil
}

// validateAppInstall checks every field of an install entry.
func validateAppInstall(b AppInstallBody) error {
	if !validAppStoreID(b.AppID) {
		return fmt.Errorf("%w: app id", ErrAppStoreField)
	}
	if b.Version == "" || len(b.Version) > 64 {
		return fmt.Errorf("%w: version", ErrAppStoreField)
	}
	if !validAppStoreSHA(b.PackageSHA256) {
		return fmt.Errorf("%w: package sha-256", ErrAppStoreField)
	}
	if b.PublisherKey == "" || len(b.PublisherKey) > 128 {
		return fmt.Errorf("%w: publisher key id", ErrAppStoreField)
	}
	if b.Price != AppPriceFree && b.Price != AppPricePaid {
		return ErrAppStorePrice
	}
	seen := map[string]bool{}
	for _, m := range b.Models {
		if m == "" || len(m) > 128 {
			return fmt.Errorf("%w: requested model", ErrAppStoreField)
		}
		if seen[m] {
			return fmt.Errorf("%w: requested model listed twice", ErrAppStoreField)
		}
		seen[m] = true
	}
	return nil
}

// validateAppGrantSet checks the requested permission set.
func validateAppGrantSet(names []string) error {
	seen := map[string]bool{}
	for _, n := range names {
		if !AppStoreKnownPermission(n) {
			return fmt.Errorf("%w: %s", ErrAppStorePermission, n)
		}
		if seen[n] {
			return fmt.Errorf("%w: permission listed twice", ErrAppStoreField)
		}
		seen[n] = true
	}
	return nil
}

func applyAppInstall(st *State, e entry.Entry, hash string) ([]Event, error) {
	if _, err := appStoreAdmin(st, e); err != nil {
		return nil, err
	}
	var b AppInstallBody
	if err := decodeAppStoreBody(e.Body, &b); err != nil {
		return nil, err
	}
	if err := validateAppInstall(b); err != nil {
		return nil, err
	}
	if _, ok := st.AppStore[b.AppID]; ok {
		return nil, ErrAppStoreDuplicate
	}
	models := append([]string(nil), b.Models...)
	sort.Strings(models)
	appStorePut(st, b.AppID, AppRecord{
		AppID:         b.AppID,
		Version:       b.Version,
		PackageSHA256: b.PackageSHA256,
		PublisherKey:  b.PublisherKey,
		Price:         b.Price,
		Models:        models,
		// Installing never enables: a freshly installed app is disabled.
		Enabled:     false,
		Status:      AppStateDisabled,
		InstalledIn: hash,
	})
	return nil, nil
}

func applyAppEnable(st *State, e entry.Entry, hash string) ([]Event, error) {
	if _, err := appStoreAdmin(st, e); err != nil {
		return nil, err
	}
	var b AppEnableBody
	if err := decodeAppStoreBody(e.Body, &b); err != nil {
		return nil, err
	}
	if !validAppStoreID(b.AppID) {
		return nil, fmt.Errorf("%w: app id", ErrAppStoreField)
	}
	rec, ok := st.AppStore[b.AppID]
	if !ok {
		return nil, ErrAppStoreUnknown
	}
	if rec.Enabled {
		return nil, ErrAppStoreAlreadyEnabled
	}
	rec.Enabled = true
	rec.Status = AppStateEnabled
	rec.EnabledIn = hash
	appStorePut(st, b.AppID, rec)
	return nil, nil
}

func applyAppDisable(st *State, e entry.Entry, hash string) ([]Event, error) {
	if _, err := appStoreAdmin(st, e); err != nil {
		return nil, err
	}
	var b AppDisableBody
	if err := decodeAppStoreBody(e.Body, &b); err != nil {
		return nil, err
	}
	if !validAppStoreID(b.AppID) {
		return nil, fmt.Errorf("%w: app id", ErrAppStoreField)
	}
	rec, ok := st.AppStore[b.AppID]
	if !ok {
		return nil, ErrAppStoreUnknown
	}
	if !rec.Enabled {
		return nil, ErrAppStoreNotEnabled
	}
	rec.Enabled = false
	rec.Status = AppStateDisabled
	rec.DisabledIn = hash
	appStorePut(st, b.AppID, rec)
	return nil, nil
}

func applyAppRemove(st *State, e entry.Entry, hash string) ([]Event, error) {
	if _, err := appStoreAdmin(st, e); err != nil {
		return nil, err
	}
	var b AppRemoveBody
	if err := decodeAppStoreBody(e.Body, &b); err != nil {
		return nil, err
	}
	if !validAppStoreID(b.AppID) {
		return nil, fmt.Errorf("%w: app id", ErrAppStoreField)
	}
	if _, ok := st.AppStore[b.AppID]; !ok {
		return nil, ErrAppStoreUnknown
	}
	// Removing drops the app's grants with it: the record, and with it the
	// permission set, is gone from the fold state.
	appStoreDrop(st, b.AppID)
	return nil, nil
}

func applyAppGrantSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	if _, err := appStoreAdmin(st, e); err != nil {
		return nil, err
	}
	var b AppGrantSetBody
	if err := decodeAppStoreBody(e.Body, &b); err != nil {
		return nil, err
	}
	if !validAppStoreID(b.AppID) {
		return nil, fmt.Errorf("%w: app id", ErrAppStoreField)
	}
	rec, ok := st.AppStore[b.AppID]
	if !ok {
		return nil, ErrAppStoreUnknown
	}
	if err := validateAppGrantSet(b.Permissions); err != nil {
		return nil, err
	}
	next := append([]string(nil), b.Permissions...)
	sort.Strings(next)
	rec.Permissions = next
	rec.GrantSetIn = hash
	appStorePut(st, b.AppID, rec)
	return nil, nil
}
