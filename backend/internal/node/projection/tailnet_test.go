package projection

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// G2-54c: the devices table carries the tailnet stable node id of each device and a status that says whether the
// device may act.

func deviceRows(t *testing.T, db *DB) map[string][2]string {
	t.Helper()
	rows, err := db.Reader().Query("SELECT principal, tailnet_id, status FROM devices")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][2]string{}
	for rows.Next() {
		var p, tn, st string
		if err := rows.Scan(&p, &tn, &st); err != nil {
			t.Fatal(err)
		}
		out[p] = [2]string{tn, st}
	}
	return out
}

func TestG2Projection_DeviceCarriesTailnetIDAndAStatusThatSaysIfItMayAct(t *testing.T) {
	st := testState()
	st.Devices = map[string]*fold.Device{
		"d-bound":   {ID: "d-bound", Node: "node-a", Principal: "p-bound", Tier: "personal", RegisteredIn: "h1", TailnetID: "nTESTA1CNTRL"},
		"d-unbound": {ID: "d-unbound", Node: "node-b", Principal: "p-unbound", Tier: "personal", RegisteredIn: "h1"},
		"d-revoked": {ID: "d-revoked", Node: "node-c", Principal: "p-revoked", Tier: "personal", RegisteredIn: "h1", TailnetID: "nTESTC3CNTRL", Status: "revoked"},
		"d-pending": {ID: "d-pending", Node: "node-d", Principal: "p-pending", Tier: "personal", TailnetID: "nTESTD4CNTRL"},
		"d-quar":    {ID: "d-quar", Node: "node-q", Principal: "p-quar", Tier: "personal", RegisteredIn: "h1", TailnetID: "nTESTQ5CNTRL"},
	}
	st.Nodes = map[string]*fold.Node{"node-q": {Tier: "personal", Status: fold.NodeQuarantined}}
	db := openTestDB(t)
	if err := db.Apply(st, 4); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"p-bound":   {"nTESTA1CNTRL", "active"},
		"p-unbound": {"", "active"},
		"p-revoked": {"nTESTC3CNTRL", "revoked"},
		"p-pending": {"nTESTD4CNTRL", "pending"},
		"p-quar":    {"nTESTQ5CNTRL", "quarantined"},
	}
	got := deviceRows(t, db)
	if len(got) != len(want) {
		t.Fatalf("rows %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v, want %v", k, got[k], v)
		}
	}
}

func TestG2Projection_TailnetIDIsPartOfTheProjectionHash(t *testing.T) {
	hashOf := func(tn string) string {
		st := testState()
		st.Devices["device-1"].TailnetID = tn
		db := openTestDB(t)
		if err := db.Apply(st, 4); err != nil {
			t.Fatal(err)
		}
		var h string
		if err := db.Reader().QueryRow("SELECT value FROM meta WHERE key='projection_hash'").Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	a, b, c := hashOf("nTESTA1CNTRL"), hashOf("nTESTB2CNTRL"), hashOf("")
	if a == b || a == c || b == c {
		t.Fatalf("tailnet id does not change the hash: %s %s %s", a, b, c)
	}
	if a != hashOf("nTESTA1CNTRL") {
		t.Fatal("the hash is not deterministic")
	}
}

// A projection.db written before this change has no tailnet_id column: Open adds it (the file is derived and the next
// Apply refills it) instead of failing.
func TestG2Projection_OpenUpgradesAnOlderDevicesTable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, dbName)
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec("CREATE TABLE devices (node_id TEXT NOT NULL, principal TEXT NOT NULL, tier TEXT NOT NULL, tag TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY (node_id, principal))"); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec("INSERT INTO devices VALUES ('node-a','p1','personal','','active')"); err != nil {
		t.Fatal(err)
	}
	old.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()
	if got := deviceRows(t, db); got["p1"] != [2]string{"", "active"} {
		t.Fatalf("after the upgrade: %v", got)
	}
	st := testState()
	st.Devices["device-1"].TailnetID = "nTESTA1CNTRL"
	if err := db.Apply(st, 4); err != nil {
		t.Fatal(err)
	}
	if got := deviceRows(t, db); got["owner-1"][0] != "nTESTA1CNTRL" {
		t.Fatalf("after Apply: %v", got)
	}
	// and opening again does not try to add it twice
	db.Close()
	db2, err := Open(dir)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	db2.Close()
}
