package fold

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/entry"
)

// Synthetic fixtures only: ids like owner-1, coowner-1, adult-1, minor-1 and
// app ids like app-a.example. No real names, hosts or addresses.

const (
	appStoreTestSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func appStoreTestState(t *testing.T) *State {
	t.Helper()
	st := NewState()
	st.Household = "household-a"
	st.Owner = "owner-1"
	st.Principals["owner-1"] = &Principal{ID: "owner-1", AccountType: AccountHuman, Rank: RankOwner}
	st.Principals["coowner-1"] = &Principal{ID: "coowner-1", AccountType: AccountHuman, Rank: RankCoOwner}
	st.Principals["adult-1"] = &Principal{ID: "adult-1", AccountType: AccountHuman, Rank: RankAdult}
	st.Principals["minor-1"] = &Principal{ID: "minor-1", AccountType: AccountHuman, Rank: RankMinor}
	st.Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAgent}
	for _, id := range []string{"owner-1", "coowner-1", "adult-1", "minor-1", "agent-1"} {
		st.Credentials["cred-"+id] = &Credential{ID: "cred-" + id, Principal: id, Status: CredActive}
	}
	st.Ranks["owner-1"] = RankOwner
	st.Ranks["coowner-1"] = RankCoOwner
	st.Ranks["adult-1"] = RankAdult
	st.Ranks["minor-1"] = RankMinor
	st.Ranks["agent-1"] = RankAgent
	return st
}

// appStoreTestSigner builds the signer of a household entry for a principal id.
func appStoreTestSigner(id string) entry.Signer {
	return entry.Signer{Kind: "principal", ID: id}
}

func appStoreTestEntry(t *testing.T, kind, signer string, body any) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return entry.Entry{Kind: kind, Signer: appStoreTestSigner(signer), Body: raw}
}

func appStoreTestInstallBody(appID string) AppInstallBody {
	return AppInstallBody{
		AppID:         appID,
		Version:       "1.0.0",
		PackageSHA256: appStoreTestSHA,
		PublisherKey:  "publisher-a",
		Price:         AppPriceFree,
		Models:        []string{"model-a", "model-b"},
	}
}

func appStoreApply(t *testing.T, st *State, e entry.Entry, hash string) error {
	t.Helper()
	var fn func(*State, entry.Entry, string) ([]Event, error)
	switch e.Kind {
	case KindAppInstall:
		fn = applyAppInstall
	case KindAppEnable:
		fn = applyAppEnable
	case KindAppDisable:
		fn = applyAppDisable
	case KindAppRemove:
		fn = applyAppRemove
	case KindAppGrantSet:
		fn = applyAppGrantSet
	default:
		t.Fatalf("unknown kind %q", e.Kind)
	}
	_, err := fn(st, e, hash)
	return err
}

func appStoreInstall(t *testing.T, st *State, appID string) {
	t.Helper()
	e := appStoreTestEntry(t, KindAppInstall, "owner-1", appStoreTestInstallBody(appID))
	if err := appStoreApply(t, st, e, "entry-install-"+appID); err != nil {
		t.Fatalf("install %s: %v", appID, err)
	}
}

func TestG9AppStore_FullLifecycle(t *testing.T) {
	st := appStoreTestState(t)

	appStoreInstall(t, st, "app-a.example")
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppEnable, "owner-1", AppEnableBody{AppID: "app-a.example"}),
		"entry-enable-a"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !AppStoreEnabled(st, "app-a.example") {
		t.Fatal("app is not enabled after app.enable")
	}
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppGrantSet, "coowner-1", AppGrantSetBody{
			AppID: "app-a.example", Permissions: AppStorePermissions(),
		}),
		"entry-grants-a"); err != nil {
		t.Fatalf("grant_set: %v", err)
	}
	if got := AppStoreGrants(st, "app-a.example"); len(got) != len(AppStorePermissions()) {
		t.Fatalf("grants = %v, want every known permission", got)
	}
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppDisable, "owner-1", AppDisableBody{AppID: "app-a.example"}),
		"entry-disable-a"); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if AppStoreEnabled(st, "app-a.example") {
		t.Fatal("app is still enabled after app.disable")
	}
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppRemove, "owner-1", AppRemoveBody{AppID: "app-a.example"}),
		"entry-remove-a"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := AppStoreApp(st, "app-a.example"); ok {
		t.Fatal("app is still installed after app.remove")
	}
	if len(AppStoreApps(st)) != 0 {
		t.Fatal("app store is not empty after app.remove")
	}
	if got := AppStoreGrants(st, "app-a.example"); len(got) != 0 {
		t.Fatalf("grants survived the whole lifecycle: %v", got)
	}
}

func TestG9AppStore_InstallLeavesDisabled(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-b.example")

	rec, ok := AppStoreApp(st, "app-b.example")
	if !ok {
		t.Fatal("app is not installed")
	}
	if rec.Enabled {
		t.Fatal("a freshly installed app is enabled; installing must never enable")
	}
	if rec.Status != AppStateDisabled {
		t.Fatalf("status = %q, want %q", rec.Status, AppStateDisabled)
	}
	if rec.Version != "1.0.0" || rec.PackageSHA256 != appStoreTestSHA {
		t.Fatalf("record does not carry the install facts: %+v", rec)
	}
	if rec.PublisherKey != "publisher-a" || rec.Price != AppPriceFree {
		t.Fatalf("record does not carry the publisher or price: %+v", rec)
	}
	if len(rec.Models) != 2 || rec.Models[0] != "model-a" || rec.Models[1] != "model-b" {
		t.Fatalf("models = %v", rec.Models)
	}
	if rec.InstalledIn != "entry-install-app-b.example" {
		t.Fatalf("installed_in = %q", rec.InstalledIn)
	}
	if len(rec.Permissions) != 0 {
		t.Fatalf("a fresh install carries grants: %v", rec.Permissions)
	}
}

func TestG9AppStore_RemoveDropsGrants(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-c.example")
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppEnable, "owner-1", AppEnableBody{AppID: "app-c.example"}),
		"entry-enable-c"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppGrantSet, "owner-1", AppGrantSetBody{
			AppID: "app-c.example", Permissions: []string{AppStorePermissions()[0]},
		}),
		"entry-grants-c"); err != nil {
		t.Fatalf("grant_set: %v", err)
	}
	if len(AppStoreGrants(st, "app-c.example")) == 0 {
		t.Fatal("test setup: the app has no grants to drop")
	}

	// Removing an enabled app is allowed and drops its grants with it.
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppRemove, "owner-1", AppRemoveBody{AppID: "app-c.example"}),
		"entry-remove-c"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := AppStoreApp(st, "app-c.example"); ok {
		t.Fatal("app is still installed")
	}
	if got := AppStoreGrants(st, "app-c.example"); len(got) != 0 {
		t.Fatalf("grants survived removal: %v", got)
	}
}

func TestG9AppStore_RefusesNonAdminSigner(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-d.example")

	for _, signer := range []string{"adult-1", "agent-1"} {
		err := appStoreApply(t, st,
			appStoreTestEntry(t, KindAppEnable, signer, AppEnableBody{AppID: "app-d.example"}),
			"entry-bad-signer-"+signer)
		if !errors.Is(err, ErrAppStoreNotAdmin) {
			t.Fatalf("signer %q: err = %v, want ErrAppStoreNotAdmin", signer, err)
		}
	}
	if AppStoreEnabled(st, "app-d.example") {
		t.Fatal("a refused entry changed the app")
	}
}

func TestG9AppStore_RefusesMinorSigner(t *testing.T) {
	st := appStoreTestState(t)
	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "minor-1", appStoreTestInstallBody("app-e.example")),
		"entry-minor-install")
	if !errors.Is(err, ErrAppStoreNotAdmin) {
		t.Fatalf("err = %v, want ErrAppStoreNotAdmin", err)
	}
	if _, ok := AppStoreApp(st, "app-e.example"); ok {
		t.Fatal("a minor installed an app")
	}
}

func TestG9AppStore_RefusesSignerWithoutActiveCredential(t *testing.T) {
	st := appStoreTestState(t)
	st.Credentials["cred-owner-1"].Status = CredRevoked

	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "owner-1", appStoreTestInstallBody("app-f.example")),
		"entry-no-cred")
	if !errors.Is(err, ErrAppStoreNoCredential) {
		t.Fatalf("err = %v, want ErrAppStoreNoCredential", err)
	}
	if _, ok := AppStoreApp(st, "app-f.example"); ok {
		t.Fatal("an app was installed by a signer with no active credential")
	}
}

func TestG9AppStore_RefusesUnknownSigner(t *testing.T) {
	st := appStoreTestState(t)
	e := appStoreTestEntry(t, KindAppInstall, "owner-1", appStoreTestInstallBody("app-s.example"))
	e.Signer = entry.Signer{Kind: "node", ID: "node-unknown-key"}
	err := appStoreApply(t, st, e, "entry-unknown-signer")
	if !errors.Is(err, ErrAppStoreSigner) {
		t.Fatalf("err = %v, want ErrAppStoreSigner", err)
	}
	if _, ok := AppStoreApp(st, "app-s.example"); ok {
		t.Fatal("an unknown signer installed an app")
	}

	e = appStoreTestEntry(t, KindAppInstall, "owner-1", appStoreTestInstallBody("app-s.example"))
	e.Signer = entry.Signer{}
	err = appStoreApply(t, st, e, "entry-empty-signer")
	if !errors.Is(err, ErrAppStoreSigner) {
		t.Fatalf("err = %v, want ErrAppStoreSigner", err)
	}
}

func TestG9AppStore_RefusesMalformedHash(t *testing.T) {
	st := appStoreTestState(t)
	bad := []string{
		"",
		"deadbeef",
		strings.Repeat("A", 64),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
		"0123456789abcdef0123456789abcdef0123456789abcde+0123456789abcdef",
	}
	for i, sha := range bad {
		b := appStoreTestInstallBody("app-g.example")
		b.PackageSHA256 = sha
		err := appStoreApply(t, st,
			appStoreTestEntry(t, KindAppInstall, "owner-1", b),
			"entry-bad-sha")
		if !errors.Is(err, ErrAppStoreField) {
			t.Fatalf("case %d: err = %v, want ErrAppStoreField", i, err)
		}
	}
	if _, ok := AppStoreApp(st, "app-g.example"); ok {
		t.Fatal("an app was installed with a malformed package hash")
	}
}

func TestG9AppStore_RefusesDuplicateInstall(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-h.example")

	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "owner-1", appStoreTestInstallBody("app-h.example")),
		"entry-dup-install")
	if !errors.Is(err, ErrAppStoreDuplicate) {
		t.Fatalf("err = %v, want ErrAppStoreDuplicate", err)
	}
	rec, _ := AppStoreApp(st, "app-h.example")
	if rec.InstalledIn != "entry-install-app-h.example" {
		t.Fatalf("the duplicate install overwrote the record: %+v", rec)
	}
}

func TestG9AppStore_RefusesUnknownApp(t *testing.T) {
	st := appStoreTestState(t)
	cases := []struct {
		kind string
		body any
	}{
		{KindAppEnable, AppEnableBody{AppID: "app-missing.example"}},
		{KindAppDisable, AppDisableBody{AppID: "app-missing.example"}},
		{KindAppRemove, AppRemoveBody{AppID: "app-missing.example"}},
		{KindAppGrantSet, AppGrantSetBody{AppID: "app-missing.example", Permissions: []string{}}},
	}
	for _, c := range cases {
		err := appStoreApply(t, st,
			appStoreTestEntry(t, c.kind, "owner-1", c.body),
			"entry-unknown-app")
		if !errors.Is(err, ErrAppStoreUnknown) {
			t.Fatalf("%s: err = %v, want ErrAppStoreUnknown", c.kind, err)
		}
	}
}

func TestG9AppStore_RefusesUnknownFields(t *testing.T) {
	st := appStoreTestState(t)
	raw := json.RawMessage(`{"app_id":"app-i.example","version":"1.0.0","package_sha256":"` +
		appStoreTestSHA + `","publisher_key_id":"publisher-a","price":"free","models":[],"extra":1}`)
	err := appStoreApply(t, st,
		entry.Entry{Kind: KindAppInstall, Signer: appStoreTestSigner("owner-1"), Body: raw},
		"entry-unknown-field")
	if !errors.Is(err, ErrAppStoreBody) {
		t.Fatalf("err = %v, want ErrAppStoreBody", err)
	}

	raw2 := json.RawMessage(`{"app_id":"app-i.example","note":"hello"}`)
	err = appStoreApply(t, st,
		entry.Entry{Kind: KindAppEnable, Signer: appStoreTestSigner("owner-1"), Body: raw2},
		"entry-unknown-field-enable")
	if !errors.Is(err, ErrAppStoreBody) {
		t.Fatalf("err = %v, want ErrAppStoreBody", err)
	}
	if _, ok := AppStoreApp(st, "app-i.example"); ok {
		t.Fatal("an entry with an unknown field was applied")
	}
}

func TestG9AppStore_RefusesEnableUnlessInstalledAndDisabled(t *testing.T) {
	st := appStoreTestState(t)

	// Not installed at all.
	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppEnable, "owner-1", AppEnableBody{AppID: "app-j.example"}),
		"entry-enable-j")
	if !errors.Is(err, ErrAppStoreUnknown) {
		t.Fatalf("err = %v, want ErrAppStoreUnknown", err)
	}

	appStoreInstall(t, st, "app-j.example")
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppEnable, "owner-1", AppEnableBody{AppID: "app-j.example"}),
		"entry-enable-j2"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	// Already enabled.
	err = appStoreApply(t, st,
		appStoreTestEntry(t, KindAppEnable, "owner-1", AppEnableBody{AppID: "app-j.example"}),
		"entry-enable-j3")
	if !errors.Is(err, ErrAppStoreAlreadyEnabled) {
		t.Fatalf("err = %v, want ErrAppStoreAlreadyEnabled", err)
	}
}

func TestG9AppStore_RefusesDisableUnlessEnabled(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-k.example")

	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppDisable, "owner-1", AppDisableBody{AppID: "app-k.example"}),
		"entry-disable-k")
	if !errors.Is(err, ErrAppStoreNotEnabled) {
		t.Fatalf("err = %v, want ErrAppStoreNotEnabled", err)
	}
	if AppStoreEnabled(st, "app-k.example") {
		t.Fatal("a refused disable changed the app")
	}
}

func TestG9AppStore_RefusesUnknownPermission(t *testing.T) {
	st := appStoreTestState(t)
	appStoreInstall(t, st, "app-l.example")

	err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppGrantSet, "owner-1", AppGrantSetBody{
			AppID: "app-l.example", Permissions: []string{"appstore.not_a_permission"},
		}),
		"entry-bad-perm")
	if !errors.Is(err, ErrAppStorePermission) {
		t.Fatalf("err = %v, want ErrAppStorePermission", err)
	}
	if got := AppStoreGrants(st, "app-l.example"); len(got) != 0 {
		t.Fatalf("a refused grant_set changed the grants: %v", got)
	}
}

func TestG9AppStore_RefusesBadPriceAndEmptyFields(t *testing.T) {
	st := appStoreTestState(t)

	b := appStoreTestInstallBody("app-m.example")
	b.Price = "rent"
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "owner-1", b), "entry-bad-price"); !errors.Is(err, ErrAppStorePrice) {
		t.Fatalf("err = %v, want ErrAppStorePrice", err)
	}

	b = appStoreTestInstallBody("app-m.example")
	b.AppID = ""
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "owner-1", b), "entry-empty-id"); !errors.Is(err, ErrAppStoreField) {
		t.Fatalf("err = %v, want ErrAppStoreField", err)
	}

	b = appStoreTestInstallBody("app-m.example")
	b.Models = []string{"model-a", "model-a"}
	if err := appStoreApply(t, st,
		appStoreTestEntry(t, KindAppInstall, "owner-1", b), "entry-dup-model"); !errors.Is(err, ErrAppStoreField) {
		t.Fatalf("err = %v, want ErrAppStoreField", err)
	}

	if _, ok := AppStoreApp(st, "app-m.example"); ok {
		t.Fatal("a malformed install was applied")
	}
}

func TestG9AppStore_ReplayDeterminism(t *testing.T) {
	build := func() []entry.Entry {
		mk := func(kind, signer string, body any) entry.Entry {
			return appStoreTestEntry(t, kind, signer, body)
		}
		return []entry.Entry{
			mk(KindAppInstall, "owner-1", appStoreTestInstallBody("app-n.example")),
			mk(KindAppEnable, "owner-1", AppEnableBody{AppID: "app-n.example"}),
			mk(KindAppGrantSet, "coowner-1", AppGrantSetBody{
				AppID: "app-n.example", Permissions: AppStorePermissions(),
			}),
			mk(KindAppDisable, "owner-1", AppDisableBody{AppID: "app-n.example"}),
			mk(KindAppRemove, "owner-1", AppRemoveBody{AppID: "app-n.example"}),
		}
	}

	var first string
	for run := 0; run < 3; run++ {
		st := appStoreTestState(t)
		for i, e := range build() {
			if err := appStoreApply(t, st, e, "entry-replay-"+e.Kind); err != nil {
				t.Fatalf("run %d entry %d: %v", run, i, err)
			}
		}
		h, err := st.Hash()
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		if run == 0 {
			first = h
			continue
		}
		if h != first {
			t.Fatalf("run %d hash %s != %s", run, h, first)
		}
	}
}

func TestG9AppStore_PermissionListMatchesAppstore(t *testing.T) {
	want := map[string]bool{}
	for _, n := range appstore.Permissions {
		want[n] = true
	}
	got := AppStorePermissions()
	if len(got) != len(want) {
		t.Fatalf("fold list %v does not match appstore list %v", got, appstore.Permissions)
	}
	for _, n := range got {
		if !want[n] {
			t.Fatalf("fold list %v does not match appstore list %v", got, appstore.Permissions)
		}
		if !AppStoreKnownPermission(n) {
			t.Fatalf("permission %q is not known", n)
		}
	}
	if AppStoreKnownPermission("appstore.not_a_permission") {
		t.Fatal("an unknown permission is reported as known")
	}
}

func TestG9AppStore_KindsAreListed(t *testing.T) {
	want := []string{KindAppDisable, KindAppEnable, KindAppGrantSet, KindAppInstall, KindAppRemove}
	got := AppStoreKinds()
	if len(got) != len(want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("kinds = %v, want %v", got, want)
		}
		if i > 0 && got[i-1] >= got[i] {
			t.Fatalf("kinds not sorted: %v", got)
		}
	}
}
