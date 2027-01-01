package projection

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// testState is a synthetic fold state with one row in every derived table.
func testState() *fold.State {
	return &fold.State{
		Owner:   "owner-1",
		Genesis: "genesis",
		Applied: 4,
		Principals: map[string]*fold.Principal{
			"owner-1": {ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankAdult},
		},
		Credentials: map[string]*fold.Credential{
			"cred-1": {ID: "cred-1", Principal: "owner-1", Alg: 1, PubCOSE: []byte{1, 2, 3}, Device: "device-1", Status: fold.CredActive, ActivatedBy: "genesis"},
		},
		Devices: map[string]*fold.Device{
			"device-1": {ID: "device-1", Node: "node-a", Principal: "owner-1", Tier: "personal", RegisteredIn: "h1"},
		},
		Nodes: map[string]*fold.Node{
			"node-a": {Tier: "personal"},
		},
		Offers: map[string]*fold.Offer{
			"offer-1": {ID: "offer-1", Account: "owner-1", Status: fold.OfferOpen, OfferSeq: 1, ExpiresAtMs: 100},
		},
		SheetHistory: map[string]*fold.SheetGeneration{
			"1": {Generation: 1, SignPub: []byte{9, 9}, AgeRecipient: []byte{8, 8}, Status: fold.SheetActive},
		},
		RecoveryKeys: map[string][]string{
			"1/genesis": {"h2"},
		},
		DuplicatePairs: map[string]*fold.DuplicatePair{
			"pair-1": {SignerKind: "credential", SignerID: "cred-1", SignerSeq: 2, Hashes: []string{"h3", "h4"}, Anchored: "h3", RecordedIn: "h5"},
		},
		CheckpointFaults: map[string]*fold.CheckpointFault{
			"node-a/gap/7": {Node: "node-a", Reason: "gap", Seq: 7, RecordedIn: "h6"},
		},
		RevokedSessions: map[string]string{
			"sess-1": "h7",
		},
	}
}

// rotatedState builds the same records as testState but inserts them into the
// state maps in an order rotated by rot, standing in for a different arrival
// order. The projection sorts every table, so the hash must not depend on it.
func rotatedState(rot int) *fold.State {
	st := testState()
	creds := []string{"cred-1"}
	offers := []string{"offer-1"}
	for i := 0; i < rot; i++ {
		creds = append(creds[1:], creds[0])
		offers = append(offers[1:], offers[0])
	}
	st.Credentials = map[string]*fold.Credential{}
	for _, id := range creds {
		st.Credentials[id] = &fold.Credential{ID: id, Principal: "owner-1", Alg: 1, PubCOSE: []byte{1, 2, 3}, Device: "device-1", Status: fold.CredActive, ActivatedBy: "genesis"}
	}
	st.Offers = map[string]*fold.Offer{}
	for _, id := range offers {
		st.Offers[id] = &fold.Offer{ID: id, Account: "owner-1", Status: fold.OfferOpen, OfferSeq: 1, ExpiresAtMs: 100}
	}
	return st
}

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestG2Projection_ApplyThenRead(t *testing.T) {
	db := openTestDB(t)
	if err := db.Apply(testState(), 4); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var pos, hash string
	if err := db.Reader().QueryRow("SELECT value FROM meta WHERE key='fold_pos'").Scan(&pos); err != nil {
		t.Fatalf("fold_pos: %v", err)
	}
	if pos != "4" {
		t.Fatalf("fold_pos = %q, want 4", pos)
	}
	if err := db.Reader().QueryRow("SELECT value FROM meta WHERE key='projection_hash'").Scan(&hash); err != nil {
		t.Fatalf("projection_hash: %v", err)
	}
	if len(hash) != 64 {
		t.Fatalf("projection_hash = %q, want 64 hex chars", hash)
	}
	var n int
	if err := db.Reader().QueryRow("SELECT COUNT(*) FROM principals").Scan(&n); err != nil {
		t.Fatalf("principals: %v", err)
	}
	if n != 1 {
		t.Fatalf("principals = %d, want 1", n)
	}
}

func TestG2Projection_ReaderWriteFails(t *testing.T) {
	db := openTestDB(t)
	if err := db.Apply(testState(), 4); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := db.Reader().Exec("DELETE FROM principals"); err == nil {
		t.Fatal("write through Reader succeeded, want refusal")
	}
	if _, err := db.Reader().Exec("INSERT INTO meta(key,value) VALUES ('x','y')"); err == nil {
		t.Fatal("write through Reader succeeded, want refusal")
	}
}

func TestG2Projection_RebuildEmptyLogRefused(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Rebuild(nil, nil); !errors.Is(err, ErrNoEntries) {
		t.Fatalf("Rebuild(nil): err = %v, want ErrNoEntries", err)
	}
}

func TestG2Projection_RebuildSameStateSameHash(t *testing.T) {
	db := openTestDB(t)
	if err := db.Apply(testState(), 4); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	h, err := db.rebuild(testState())
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	stored, err := db.meta("projection_hash")
	if err != nil {
		t.Fatalf("meta: %v", err)
	}
	if h != stored {
		t.Fatalf("rebuild hash %q != stored %q", h, stored)
	}
}

func TestG2Projection_RebuildMismatchNamesTable(t *testing.T) {
	db := openTestDB(t)
	if err := db.Apply(testState(), 4); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	other := testState()
	other.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: fold.AccountHuman, Rank: "child"}
	_, err := db.rebuild(other)
	if !errors.Is(err, ErrRebuildMismatch) {
		t.Fatalf("rebuild mismatch: err = %v, want ErrRebuildMismatch", err)
	}
	if !strings.Contains(err.Error(), "principals") {
		t.Fatalf("mismatch error %q does not name the differing table", err.Error())
	}
}

func TestG2Projection_ShuffledOrdersSameHash(t *testing.T) {
	var hashes []string
	for i := 0; i < 3; i++ {
		db := openTestDB(t)
		if err := db.Apply(rotatedState(i), 4); err != nil {
			t.Fatalf("Apply(rot %d): %v", i, err)
		}
		h, err := db.meta("projection_hash")
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		hashes = append(hashes, h)
	}
	if hashes[0] != hashes[1] || hashes[1] != hashes[2] {
		t.Fatalf("projection hashes differ across shuffled orders: %v", hashes)
	}
}

func TestG2Projection_FileMode0644Refused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, dbName)
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	f.Close()
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrInsecureMode) {
		t.Fatalf("Open with 0644 file: err = %v, want ErrInsecureMode", err)
	}
}

func TestG2Projection_RatchetRefusesLedgerToLocal(t *testing.T) {
	db := openTestDB(t)
	if err := db.SetAuthorityMode("A", "ledger"); err != nil {
		t.Fatalf("local->ledger: %v", err)
	}
	if err := db.SetAuthorityMode("A", "local"); !errors.Is(err, ErrAuthorityRatchet) {
		t.Fatalf("ledger->local: err = %v, want ErrAuthorityRatchet", err)
	}
	if err := db.SetAuthorityMode("A", "ledger"); err != nil {
		t.Fatalf("ledger->ledger: %v", err)
	}
	if err := db.SetAuthorityMode("B", "ledger"); !errors.Is(err, ErrUnknownAuthoritySet) {
		t.Fatalf("set B: err = %v, want ErrUnknownAuthoritySet", err)
	}
}

func TestG2Projection_NoSecretColumns(t *testing.T) {
	db := openTestDB(t)
	bad := []string{"secret", "seed", "private"}
	rows, err := db.Reader().Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		t.Fatalf("tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		tables = append(tables, name)
	}
	for _, table := range tables {
		cols, err := db.Reader().Query("PRAGMA table_info(" + table + ")")
		if err != nil {
			t.Fatalf("table_info %s: %v", table, err)
		}
		for cols.Next() {
			var cid int
			var name, ctype string
			var notnull int
			var dflt any
			var pk int
			if err := cols.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan: %v", err)
			}
			low := strings.ToLower(name)
			for _, b := range bad {
				if strings.Contains(low, b) {
					cols.Close()
					t.Fatalf("table %s has column %q matching %q", table, name, b)
				}
			}
		}
		cols.Close()
	}
}

func TestG2Projection_APISurface(t *testing.T) {
	allowed := map[string]bool{
		"Apply":            true,
		"Rebuild":          true,
		"Close":            true,
		"Reader":           true,
		"SetAuthorityMode": true,
	}
	dbType := reflect.TypeOf(&DB{})
	for i := 0; i < dbType.NumMethod(); i++ {
		m := dbType.Method(i)
		if !allowed[m.Name] {
			t.Fatalf("exported method %q is not in the allowed surface", m.Name)
		}
	}
	if reflect.ValueOf(Open).Kind() != reflect.Func {
		t.Fatal("Open is not a function")
	}
}
