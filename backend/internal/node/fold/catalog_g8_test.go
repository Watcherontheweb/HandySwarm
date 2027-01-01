package fold

import (
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// catalogTestEntry builds a fold entry for one of the catalog kinds. The
// signer's principal is set by name because entry.Signer is owned by
// internal/node/entry and is not part of this slice's contract.
func catalogTestEntry(kind, principal string, body json.RawMessage) entry.Entry {
	e := entry.Entry{Kind: kind, Body: body}
	catalogTestSetSigner(&e, principal)
	return e
}

func catalogTestSetSigner(e *entry.Entry, principal string) {
	e.Signer = entry.Signer{Kind: entry.SignerCredential, ID: principal}
}

const testHashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const testHashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func testOwner() CatalogActor {
	return CatalogActor{Principal: "owner-1", Rank: CatalogRankOwner, Known: true}
}

func testCoowner() CatalogActor {
	return CatalogActor{Principal: "coowner-1", Rank: CatalogRankCoowner, Known: true}
}

func testEntry(id, hash string) CatalogEntry {
	return CatalogEntry{
		ModelID:       id,
		WeightSHA256:  hash,
		Family:        "family-a",
		Quantization:  "q4",
		MinVRAMBytes:  4 << 30,
		MinRAMBytes:   8 << 30,
		ContextWindow: 8192,
		Licence:       "example-licence-1",
		Categories:    []string{"chat"},
		Subtypes:      []string{"chat:small"},
		CheatAudit:    CatalogAuditClear,
		Settings:      CatalogSettings{"temperature": "0.7"},
		SourceURL:     "https://node-a.example/models/example-1",
		Status:        CatalogStatusApproved,
	}
}

func TestG8Catalog_KindsRegistered(t *testing.T) {
	got := CatalogKinds()
	want := []string{KindCatalogModelAdd, KindCatalogModelSettingsSet, KindCatalogModelRetire}
	if len(got) != len(want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("kinds[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestG8Catalog_Add(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatalf("add refused: %v", err)
	}
	rec, ok := c.Model("model-1")
	if !ok {
		t.Fatal("model missing after add")
	}
	if rec.Entry.WeightSHA256 != testHashA || rec.Entry.Status != CatalogStatusApproved {
		t.Fatalf("record = %+v", rec.Entry)
	}
	if rec.AddedBy != "owner-1" {
		t.Fatalf("added_by = %q", rec.AddedBy)
	}
	if rec.HasPrevious {
		t.Fatal("a fresh add must not carry a previous value")
	}
}

func TestG8Catalog_AddByCoowner(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testCoowner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatalf("co-owner add refused: %v", err)
	}
}

func TestG8Catalog_SettingsChangeKeepsPrevious(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	next := CatalogSettings{"temperature": "0.2", "top_p": "0.9"}
	if err := c.SetSettings(testOwner(), "model-1", next, CatalogSourceUser); err != nil {
		t.Fatalf("settings change refused: %v", err)
	}
	rec, _ := c.Model("model-1")
	if rec.Entry.Settings["temperature"] != "0.2" {
		t.Fatalf("settings = %v", rec.Entry.Settings)
	}
	if !rec.HasPrevious || rec.Previous["temperature"] != "0.7" {
		t.Fatalf("previous not kept: %+v", rec)
	}
	if rec.PreviousSource != CatalogSourceUser {
		t.Fatalf("previous source = %q", rec.PreviousSource)
	}
}

func TestG8Catalog_SettingsSourcesAccepted(t *testing.T) {
	for _, src := range []string{CatalogSourceUser, CatalogSourceOptimization, CatalogSourceMaximumAuto} {
		c := NewCatalog()
		if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
			t.Fatal(err)
		}
		if err := c.SetSettings(testOwner(), "model-1", CatalogSettings{"temperature": "0.1"}, src); err != nil {
			t.Fatalf("source %q refused: %v", src, err)
		}
	}
}

func TestG8Catalog_Retire(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	if err := c.Retire(testCoowner(), "model-1"); err != nil {
		t.Fatalf("retire refused: %v", err)
	}
	rec, _ := c.Model("model-1")
	if rec.Entry.Status != CatalogStatusRetired {
		t.Fatalf("status = %q", rec.Entry.Status)
	}
}

func TestG8Catalog_RevertRestoresPrevious(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSettings(testOwner(), "model-1", CatalogSettings{"temperature": "0.1"}, CatalogSourceOptimization); err != nil {
		t.Fatal(err)
	}
	prev, ok := c.Revert(testOwner(), "model-1")
	if !ok {
		t.Fatal("revert refused")
	}
	if prev["temperature"] != "0.7" {
		t.Fatalf("reverted to %v", prev)
	}
	rec, _ := c.Model("model-1")
	if rec.Entry.Settings["temperature"] != "0.7" || rec.HasPrevious {
		t.Fatalf("record after revert = %+v", rec)
	}
	if _, ok := c.Revert(testOwner(), "model-1"); ok {
		t.Fatal("a second revert must not restore anything")
	}
}

func TestG8Catalog_ReplaySameState(t *testing.T) {
	build := func() *Catalog {
		c := NewCatalog()
		if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
			t.Fatal(err)
		}
		if err := c.Add(testOwner(), testEntry("model-2", testHashB)); err != nil {
			t.Fatal(err)
		}
		if err := c.SetSettings(testCoowner(), "model-1", CatalogSettings{"temperature": "0.3"}, CatalogSourceUser); err != nil {
			t.Fatal(err)
		}
		if err := c.Retire(testOwner(), "model-2"); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, err := build().Hash()
	if err != nil {
		t.Fatal(err)
	}
	b, err := build().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("replay differs: %s != %s", a, b)
	}
}

func TestG8Catalog_RefusesUnknownSigner(t *testing.T) {
	c := NewCatalog()
	unknown := CatalogActor{Principal: "stranger-1"}
	if err := c.Add(unknown, testEntry("model-1", testHashA)); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
	if err := c.SetSettings(unknown, "model-1", nil, CatalogSourceUser); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
	if err := c.Retire(unknown, "model-1"); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesMinor(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	minor := CatalogActor{Principal: "minor-1", Rank: CatalogRankMinor, Known: true}
	if err := c.Add(minor, testEntry("model-2", testHashB)); !errors.Is(err, ErrCatalogMinor) {
		t.Fatalf("add err = %v", err)
	}
	if err := c.SetSettings(minor, "model-1", CatalogSettings{"temperature": "0.1"}, CatalogSourceUser); !errors.Is(err, ErrCatalogMinor) {
		t.Fatalf("settings err = %v", err)
	}
	if err := c.Retire(minor, "model-1"); !errors.Is(err, ErrCatalogMinor) {
		t.Fatalf("retire err = %v", err)
	}
}

func TestG8Catalog_RefusesNonAdmin(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	adult := CatalogActor{Principal: "adult-1", Rank: "adult", Known: true}
	if err := c.Add(adult, testEntry("model-2", testHashB)); !errors.Is(err, ErrCatalogNotAdmin) {
		t.Fatalf("add err = %v", err)
	}
	if err := c.SetSettings(adult, "model-1", nil, CatalogSourceUser); !errors.Is(err, ErrCatalogNotAdmin) {
		t.Fatalf("settings err = %v", err)
	}
	if err := c.Retire(adult, "model-1"); !errors.Is(err, ErrCatalogNotAdmin) {
		t.Fatalf("retire err = %v", err)
	}
}

func TestG8Catalog_RefusesMalformedHash(t *testing.T) {
	bad := []string{
		"",
		"abc123",
		testHashA[:63],
		testHashA + "0",
		"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		"zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, h := range bad {
		c := NewCatalog()
		if err := c.Add(testOwner(), testEntry("model-1", h)); !errors.Is(err, ErrCatalogBadHash) {
			t.Fatalf("hash %q accepted: %v", h, err)
		}
	}
}

func TestG8Catalog_RefusesEmptyModelID(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.ModelID = "   "
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogEmptyModelID) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesEmptyFamily(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.Family = ""
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogEmptyFamily) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesDuplicateAdd(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	again := testEntry("model-1", testHashB)
	if err := c.Add(testOwner(), again); !errors.Is(err, ErrCatalogDuplicate) {
		t.Fatalf("err = %v", err)
	}
	if len(c.Models()) != 1 {
		t.Fatalf("models = %d", len(c.Models()))
	}
}

func TestG8Catalog_RefusesSettingsOfUnknownModel(t *testing.T) {
	c := NewCatalog()
	err := c.SetSettings(testOwner(), "model-missing", CatalogSettings{"temperature": "0.1"}, CatalogSourceUser)
	if !errors.Is(err, ErrCatalogUnknownModel) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesSettingsOfRetiredModel(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	if err := c.Retire(testOwner(), "model-1"); err != nil {
		t.Fatal(err)
	}
	err := c.SetSettings(testOwner(), "model-1", CatalogSettings{"temperature": "0.1"}, CatalogSourceUser)
	if !errors.Is(err, ErrCatalogRetired) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesRetireOfUnknownModel(t *testing.T) {
	c := NewCatalog()
	if err := c.Retire(testOwner(), "model-missing"); !errors.Is(err, ErrCatalogUnknownModel) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesRetireOfRetiredModel(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	if err := c.Retire(testOwner(), "model-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Retire(testOwner(), "model-1"); !errors.Is(err, ErrCatalogRetired) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesUnknownSource(t *testing.T) {
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"", "auto", "server", "timer", "agent"} {
		err := c.SetSettings(testOwner(), "model-1", CatalogSettings{"temperature": "0.1"}, src)
		if !errors.Is(err, ErrCatalogBadSource) {
			t.Fatalf("source %q accepted: %v", src, err)
		}
	}
}

func TestG8Catalog_RefusesUnknownFields(t *testing.T) {
	raw := []byte(`{"model":{"model_id":"model-1","weight_sha256":"` + testHashA +
		`","family":"family-a","quantization":"q4","min_vram_bytes":1,"min_ram_bytes":1,` +
		`"context_window":1,"licence":"l","cheat_audit":"clear","status":"approved","extra":true}}`)
	var b CatalogModelAddBody
	if err := decodeCatalogBody(raw, &b); !errors.Is(err, ErrCatalogBadField) {
		t.Fatalf("err = %v", err)
	}
	raw2 := []byte(`{"model_id":"model-1","settings":{"a":"b"},"source":"user","note":"x"}`)
	var s CatalogModelSettingsSetBody
	if err := decodeCatalogBody(raw2, &s); !errors.Is(err, ErrCatalogBadField) {
		t.Fatalf("err = %v", err)
	}
	raw3 := []byte(`{"model_id":"model-1"} {"model_id":"model-2"}`)
	var r CatalogModelRetireBody
	if err := decodeCatalogBody(raw3, &r); !errors.Is(err, ErrCatalogBadField) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesBadStatusAndAudit(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.Status = "pending"
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadStatus) {
		t.Fatalf("status err = %v", err)
	}
	e = testEntry("model-1", testHashA)
	e.CheatAudit = "maybe"
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadAudit) {
		t.Fatalf("audit err = %v", err)
	}
}

func TestG8Catalog_RefusesBadSizes(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.ContextWindow = 0
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadSize) {
		t.Fatalf("err = %v", err)
	}
	e = testEntry("model-1", testHashA)
	e.MinRAMBytes = 0
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadSize) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesBadSourceURL(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.SourceURL = "node-a.example/models"
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadSourceURL) {
		t.Fatalf("err = %v", err)
	}
	e = testEntry("model-1", testHashA)
	e.SourceURL = "ftp://node-a.example/models"
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadSourceURL) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_RefusesMalformedLists(t *testing.T) {
	c := NewCatalog()
	e := testEntry("model-1", testHashA)
	e.Categories = []string{"chat", "chat"}
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadList) {
		t.Fatalf("err = %v", err)
	}
	e = testEntry("model-1", testHashA)
	e.Subtypes = []string{""}
	if err := c.Add(testOwner(), e); !errors.Is(err, ErrCatalogBadList) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_FoldRefusesUnknownSigner(t *testing.T) {
	st := NewState()
	body, err := json.Marshal(CatalogModelAddBody{Model: testEntry("model-1", testHashA)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalogAddRule(st, catalogTestEntry(KindCatalogModelAdd, "stranger-1", body), ""); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
	if _, err := catalogSettingsSetRule(st, catalogTestEntry(KindCatalogModelSettingsSet, "stranger-1", json.RawMessage(`{"model_id":"model-1","source":"user"}`)), ""); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
	if _, err := catalogRetireRule(st, catalogTestEntry(KindCatalogModelRetire, "stranger-1", json.RawMessage(`{"model_id":"model-1"}`)), ""); !errors.Is(err, ErrCatalogUnknownSigner) {
		t.Fatalf("err = %v", err)
	}
}

func TestG8Catalog_StateTableIsCopyOnWrite(t *testing.T) {
	st := NewState()
	if n := len(CatalogTable(st).Models()); n != 0 {
		t.Fatalf("empty state has %d models", n)
	}
	c := NewCatalog()
	if err := c.Add(testOwner(), testEntry("model-1", testHashA)); err != nil {
		t.Fatal(err)
	}
	st.storeCatalog(c)
	shared := st.CatalogModels
	view := CatalogTable(st)
	if err := view.Add(testOwner(), testEntry("model-2", testHashB)); err != nil {
		t.Fatal(err)
	}
	if len(st.CatalogModels) != 1 {
		t.Fatal("changing the table copy changed the state")
	}
	st.storeCatalog(view)
	if len(shared) != 1 || len(st.CatalogModels) != 2 {
		t.Fatal("storeCatalog must replace the map, not change the shared one")
	}
	if got := CatalogTable(st).Models(); got[0].Entry.ModelID != "model-1" || got[1].Entry.ModelID != "model-2" {
		t.Fatalf("models not in id order: %v", got)
	}
	if CatalogTable(nil) == nil {
		t.Fatal("nil state must give an empty table")
	}
}

func TestG8Catalog_SignerMustBeActiveCredential(t *testing.T) {
	st := NewState()
	st.Credentials["cred-1"] = &Credential{ID: "cred-1", Principal: "owner-1", Status: CredActive}
	st.Credentials["cred-2"] = &Credential{ID: "cred-2", Principal: "owner-1", Status: CredSuspended}
	if got := catalogSignerPrincipal(st, entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"}); got != "owner-1" {
		t.Fatalf("active credential resolved to %q", got)
	}
	for _, s := range []entry.Signer{
		{Kind: entry.SignerCredential, ID: "cred-2"},
		{Kind: entry.SignerCredential, ID: "missing"},
		{Kind: entry.SignerNode, ID: "cred-1"},
	} {
		if got := catalogSignerPrincipal(st, s); got != "" {
			t.Fatalf("signer %+v resolved to %q", s, got)
		}
	}
	if catalogSignerPrincipal(nil, entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"}) != "" {
		t.Fatal("nil state resolved a principal")
	}
}
