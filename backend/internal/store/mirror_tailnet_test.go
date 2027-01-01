package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// G2-54c: the mirror's devices table carries the tailnet stable node id of each device, filled from the node's feed,
// and a caller is resolved to a device through it.

func tnClock() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }

func tnOpen(t *testing.T, path string) *SQLite {
	t.Helper()
	s, err := OpenSQLite(path, tnClock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func tnBatch(devs ...MirrorDevice) FeedBatch { return FeedBatch{Devices: devs} }

func TestMirrorTailnet_ApplyStoresTheIdAndItResolves(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	m := NewMirror(s)
	if err := m.Apply(tnBatch(
		MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"},
		MirrorDevice{NodeID: "node-u", Tier: "shared", Status: "active"},
	), 1); err != nil {
		t.Fatal(err)
	}
	got, err := s.DevicesByTailnetID("nTESTA1CNTRL")
	if err != nil || len(got) != 1 || got[0] != (MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"}) {
		t.Fatalf("resolved %+v %v", got, err)
	}
	for _, id := range []string{"", "nTESTB2CNTRL", "ntesta1cntrl"} {
		if got, err := s.DevicesByTailnetID(id); err != nil || len(got) != 0 {
			t.Fatalf("%q must resolve nothing: %+v %v", id, got, err)
		}
	}
}

func TestMirrorTailnet_ReEnrolmentMovesTheBindingAndTheOldIdStopsResolving(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	m := NewMirror(s)
	d := MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"}
	if err := m.Apply(tnBatch(d), 1); err != nil {
		t.Fatal(err)
	}
	d.TailnetID = "nTESTB2CNTRL"
	if err := m.Apply(tnBatch(d), 2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DevicesByTailnetID("nTESTA1CNTRL"); len(got) != 0 {
		t.Fatalf("the old id still resolves: %+v", got)
	}
	if got, _ := s.DevicesByTailnetID("nTESTB2CNTRL"); len(got) != 1 || got[0].NodeID != "node-a" {
		t.Fatalf("the new id: %+v", got)
	}
	// The node's feed is the truth: a device it now reports without an id is unbound here too.
	d.TailnetID = ""
	if err := m.Apply(tnBatch(d), 3); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DevicesByTailnetID("nTESTB2CNTRL"); len(got) != 0 {
		t.Fatalf("an unbound device still resolves: %+v", got)
	}
}

func TestMirrorTailnet_RevokedStatusFollowsTheFeed(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	m := NewMirror(s)
	d := MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"}
	if err := m.Apply(tnBatch(d), 1); err != nil {
		t.Fatal(err)
	}
	d.Status = "revoked"
	if err := m.Apply(tnBatch(d), 2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DevicesByTailnetID("nTESTA1CNTRL"); len(got) != 1 || got[0].Status != "revoked" {
		t.Fatalf("the row must say revoked so the caller can refuse it: %+v", got)
	}
}

func TestMirrorTailnet_AnIdOnTwoDevicesIsVisibleToTheCaller(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	if err := NewMirror(s).Apply(tnBatch(
		MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"},
		MirrorDevice{NodeID: "node-b", Tier: "personal", Status: "active", TailnetID: "nTESTA1CNTRL"},
	), 1); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DevicesByTailnetID("nTESTA1CNTRL"); err != nil || len(got) != 2 {
		t.Fatalf("both rows must be returned so the resolver can refuse the ambiguity: %+v %v", got, err)
	}
}

func TestMirrorTailnet_MalformedIdRefusedAndNothingApplied(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	m := NewMirror(s)
	for _, bad := range []string{"n A", " nA", "n\nA", strings.Repeat("x", 129)} {
		err := m.Apply(tnBatch(
			MirrorDevice{NodeID: "node-ok", Tier: "personal", Status: "active"},
			MirrorDevice{NodeID: "node-a", Tier: "personal", Status: "active", TailnetID: bad},
		), 1)
		if !errors.Is(err, ErrMirrorBatch) {
			t.Fatalf("%q: want ErrMirrorBatch, got %v", bad, err)
		}
	}
	var n int
	if err := s.View(func(db *DB) error { return db.tx.QueryRow("SELECT count(*) FROM devices").Scan(&n) }); err != nil || n != 0 {
		t.Fatalf("a refused batch applied %d devices (%v)", n, err)
	}
}

// ---------------------------------------------------------------- migration 7

func dropV7(t *testing.T, s *SQLite, versions ...int) {
	t.Helper()
	for _, q := range []string{
		"DROP INDEX IF EXISTS idx_devices_tailnet_id",
		"ALTER TABLE devices DROP COLUMN tailnet_id",
		"DROP TRIGGER IF EXISTS trg_schema_migrations_no_delete",
	} {
		if err := s.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, v := range versions {
		if err := s.Exec("DELETE FROM schema_migrations WHERE version = ?", v); err != nil {
			t.Fatal(err)
		}
	}
}

func hasTailnetColumn(t *testing.T, s *SQLite) bool {
	t.Helper()
	_, ok := columnNames(t, s.w, "devices")["tailnet_id"]
	return ok
}

func TestMigrateV7_FreshDatabaseHasTheColumn(t *testing.T) {
	if SchemaVersion != 7 || len(migrations) != 7 || migrations[6].version != 7 {
		t.Fatalf("migration 7 is not registered: SchemaVersion %d, %d migrations", SchemaVersion, len(migrations))
	}
	for name, s := range map[string]*SQLite{"file": tnOpen(t, filepath.Join(t.TempDir(), "fresh.db")), "memory": NewMemory(nil)} {
		if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
			t.Errorf("%s: schema_migrations = %v", name, v)
		}
		if !hasTailnetColumn(t, s) {
			t.Errorf("%s: devices has no tailnet_id", name)
		}
		if err := s.IntegrityCheck(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMigrateV7_AnImportedDatabaseUpgradesOnOpenAndKeepsItsRows(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v6.db")
	s := tnOpen(t, p)
	if err := s.Exec("INSERT INTO devices(node_id, tier, status) VALUES ('node-a','trusted','active')"); err != nil {
		t.Fatal(err)
	}
	dropV7(t, s, 7)
	s.Close()
	if v, _ := func() ([]int, error) {
		r := tnOpen(t, p)
		defer r.Close()
		return r.SchemaVersions()
	}(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("a version-6 database must upgrade to 7 on open: %v", v)
	}
	r := tnOpen(t, p)
	if !hasTailnetColumn(t, r) {
		t.Fatal("no tailnet_id after the upgrade")
	}
	var id, tailnet string
	if err := r.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT node_id, tailnet_id FROM devices").Scan(&id, &tailnet)
	}); err != nil || id != "node-a" || tailnet != "" {
		t.Fatalf("row after the upgrade: %q %q %v", id, tailnet, err)
	}
	if got, _ := r.DevicesByTailnetID(""); len(got) != 0 {
		t.Fatalf("the empty id must never match unbound rows: %+v", got)
	}
}

func TestMigrateV7_ADatabaseBeforeTheImportStaysAtV5ThenTheImportAddsBoth(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v5.db")
	s := setAFixture(t, p)
	dropV7(t, s, 6, 7)
	s.Close()
	s = tnOpen(t, p)
	if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5]" {
		t.Fatalf("a version-5 database must stay at 5 until the import: %v", v)
	}
	if hasTailnetColumn(t, s) {
		t.Fatal("the column must wait for the import")
	}
	snap, err := s.ExportSetA(filepath.Join(dir, "snap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportSetADone(snap.DigestSHA256); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("after the import: %v", v)
	}
	if !hasTailnetColumn(t, s) {
		t.Fatal("the import left the mirror without tailnet_id")
	}
	if err := NewMirror(s).Apply(tnBatch(MirrorDevice{NodeID: "node-a", Tier: "trusted", Status: "active", TailnetID: "nTESTA1CNTRL"}), 1); err != nil {
		t.Fatalf("the mirror must accept a bound device right after the import: %v", err)
	}
}

// Before the set A import the database has no tailnet column: the mirror still writes devices (without the id) and a
// lookup by id matches nothing, so nobody resolves there.
func TestMirrorTailnet_BeforeTheImportTheIdIsDroppedAndNothingResolves(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v5.db")
	s := setAFixture(t, p)
	dropV7(t, s, 6, 7)
	s.Close()
	s = tnOpen(t, p)
	if err := NewMirror(s).Apply(tnBatch(MirrorDevice{NodeID: "node-a", Tier: "trusted", Status: "active", TailnetID: "nTESTA1CNTRL"}), 1); err != nil {
		t.Fatalf("a mirror batch on a pre-import database: %v", err)
	}
	if got, err := s.DevicesByTailnetID("nTESTA1CNTRL"); err != nil || len(got) != 0 {
		t.Fatalf("lookup on a pre-import database: %+v %v", got, err)
	}
}

func TestMigrateV7_TextPinnedAndEditedHashRefused(t *testing.T) {
	m := migrations[6]
	if m.name != "mirror devices: tailnet id" {
		t.Fatalf("migration 7: %q", m.name)
	}
	const pinned = "4e6201685f704c2c72b240f0a39d312cd1449540bfeb5513a20575b981c85631"
	if got := m.sha(); got != pinned {
		t.Errorf("migration 7 text: sha256 %s, pinned %s (never edit a shipped migration)", got, pinned)
	}
	p := filepath.Join(t.TempDir(), "s.db")
	s := tnOpen(t, p)
	if err := s.Exec("DROP TRIGGER trg_schema_migrations_no_update"); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec("UPDATE schema_migrations SET sql_sha256 = ? WHERE version = 7", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, tnClock); !errors.Is(err, ErrMigrationTampered) || !strings.Contains(err.Error(), "version 7") {
		t.Fatalf("opened a database whose migration 7 hash was edited: %v", err)
	}
}
