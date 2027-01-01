package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// setAFixture is a small Gate 1 database: two users, the server owner, one webauthn credential, one device, one
// invite and one passphrase credential. The passphrase hash is synthetic and never a real secret.
func setAFixture(t *testing.T, path string) *SQLite {
	t.Helper()
	st, err := OpenSQLite(path, func() time.Time { return time.Unix(1700000000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(func(db *DB) error {
		mustExecImportA(t, db, `INSERT INTO users(id, username, display_name, account_type, avatar_color, status, is_minor, owner_id) VALUES
			('owner-1','owner','Owner','human','#111111','active',0,NULL),
			('agent-1','agent','Agent','agent','#222222','active',0,'owner-1')`)
		mustExecImportA(t, db, `INSERT INTO server_owner(singleton, user_id) VALUES (1, 'owner-1')`)
		mustExecImportA(t, db, `INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, sign_count, created_at) VALUES ('wa-synthetic-0000001','owner-1','node.example',x'01020304',0,1700000000)`)
		mustExecImportA(t, db, `INSERT INTO devices(node_id, tier, status) VALUES ('node-a','trusted','active')`)
		mustExecImportA(t, db, `INSERT INTO workspaces(id, name, icon_color, owner_id) VALUES ('w1','Home','#000000','owner-1')`)
		mustExecImportA(t, db, `INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, created_at, expires_at) VALUES ('inv-1','`+strings.Repeat("a", 64)+`','w1','owner-1',0,1700000000,1700003600)`)
		mustExecImportA(t, db, `INSERT INTO credentials(user_id, hash, updated_at) VALUES ('owner-1','$argon2id$synthetic$fixture',1700000000)`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func mustExecImportA(t *testing.T, db *DB, q string, args ...any) {
	t.Helper()
	if _, err := db.tx.Exec(q, args...); err != nil {
		t.Fatalf("fixture: %v (%s)", err, q)
	}
}

func importATableExists(t *testing.T, st *SQLite, name string) bool {
	t.Helper()
	var n int
	err := st.View(func(db *DB) error {
		return db.tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func importAAuthorityMode(t *testing.T, st *SQLite, set string) string {
	t.Helper()
	var mode string
	err := st.View(func(db *DB) error {
		return db.tx.QueryRow(`SELECT mode FROM authority_mode WHERE set_name = ?`, set).Scan(&mode)
	})
	if err != nil {
		t.Fatalf("authority mode of set %s: %v", set, err)
	}
	return mode
}

// TestG2ImportA_ExportDigestStable: the same fixture exported twice gives the same digest, and the digest is 64
// lowercase hex characters.
func TestG2ImportA_ExportDigestStable(t *testing.T) {
	dir := t.TempDir()
	st := setAFixture(t, filepath.Join(dir, "skein.db"))
	defer st.Close()
	a, err := st.ExportSetA(filepath.Join(dir, "snap-a.db"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.ExportSetA(filepath.Join(dir, "snap-b.db"))
	if err != nil {
		t.Fatal(err)
	}
	if a.DigestSHA256 != b.DigestSHA256 {
		t.Fatalf("digest not stable: %s vs %s", a.DigestSHA256, b.DigestSHA256)
	}
	if len(a.DigestSHA256) != 64 {
		t.Fatalf("digest length: %d", len(a.DigestSHA256))
	}
	if _, err := hex.DecodeString(a.DigestSHA256); err != nil {
		t.Fatalf("digest not hex: %v", err)
	}
	for _, tb := range setAImportTables {
		if _, ok := a.RowCounts[tb]; !ok {
			t.Fatalf("missing row count for %s", tb)
		}
	}
	if a.RowCounts["users"] != 2 || a.RowCounts["server_owner"] != 1 || a.RowCounts["webauthn_credentials"] != 1 ||
		a.RowCounts["devices"] != 1 || a.RowCounts["invites"] != 1 {
		t.Fatalf("unexpected counts: %v", a.RowCounts)
	}
}

// TestG2ImportA_WrongDigestRefused: a finish with a digest that does not match the current rows is refused and
// changes nothing.
func TestG2ImportA_WrongDigestRefused(t *testing.T) {
	dir := t.TempDir()
	st := setAFixture(t, filepath.Join(dir, "skein.db"))
	defer st.Close()
	before, err := st.SchemaVersions()
	if err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("ab", 32)
	err = st.ImportSetADone(wrong)
	if !errors.Is(err, ErrSetADigestMismatch) {
		t.Fatalf("wrong digest: %v", err)
	}
	if got := importAAuthorityMode(t, st, "A"); got != "local" {
		t.Fatalf("authority mode changed: %s", got)
	}
	if !importATableExists(t, st, "credentials") || !importATableExists(t, st, "webauthn_credentials") ||
		!importATableExists(t, st, "invites") {
		t.Fatal("a table was dropped by a refused import")
	}
	versions, err := st.SchemaVersions()
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(versions) != fmt.Sprint(before) {
		t.Fatalf("schema_migrations changed by a refused import: %v -> %v", before, versions)
	}
}

// TestG2ImportA_FinishRatchetAndMirror: after a correct finish set A is on the ledger, the credential, webauthn and
// invite tables are gone, the mirror tables remain, direct user inserts are refused, set B writes still work and the
// argon2 hashes are gone from the file.
func TestG2ImportA_FinishRatchetAndMirror(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "skein.db")
	st := setAFixture(t, dbPath)
	snap, err := st.ExportSetA(filepath.Join(dir, "snap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ImportSetADone(snap.DigestSHA256); err != nil {
		t.Fatal(err)
	}
	if got := importAAuthorityMode(t, st, "A"); got != "ledger" {
		t.Fatalf("authority mode: %s", got)
	}
	for _, tb := range []string{"credentials", "webauthn_credentials", "invites"} {
		if importATableExists(t, st, tb) {
			t.Fatalf("table %s survived the import", tb)
		}
	}
	for _, tb := range setAKeepTables {
		if !importATableExists(t, st, tb) {
			t.Fatalf("mirror table %s was dropped", tb)
		}
	}
	// A direct user insert is refused once set A is on the ledger.
	err = st.Update(func(db *DB) error {
		_, e := db.tx.Exec(`INSERT INTO users(id, username, display_name, account_type, avatar_color, status, is_minor) VALUES
			('user-9','user9','User 9','human','#333333','active',0)`)
		return e
	})
	if err == nil {
		t.Fatal("direct user insert accepted after the import")
	}
	// Set B writes still work.
	err = st.Update(func(db *DB) error {
		_, e := db.tx.Exec(`INSERT INTO meta(key, value) VALUES('set-b-probe','1') ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
		return e
	})
	if err != nil {
		t.Fatalf("set B write refused after the import: %v", err)
	}
	// The argon2 hash is gone from the database file.
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("argon2id$synthetic$fixture")) {
		t.Fatal("the argon2 hash is still in the database file")
	}
	versions, err := st.SchemaVersions()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range versions {
		if v == 6 {
			found = true
		}
	}
	if !found {
		t.Fatal("version 6 not recorded after the import")
	}
}

// TestG2ImportA_SecondFinishRefused: the import is a one-way ratchet and runs once.
func TestG2ImportA_SecondFinishRefused(t *testing.T) {
	dir := t.TempDir()
	st := setAFixture(t, filepath.Join(dir, "skein.db"))
	defer st.Close()
	snap, err := st.ExportSetA(filepath.Join(dir, "snap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ImportSetADone(snap.DigestSHA256); err != nil {
		t.Fatal(err)
	}
	err = st.ImportSetADone(snap.DigestSHA256)
	if !errors.Is(err, ErrSetAAlreadyLedger) {
		t.Fatalf("second finish: %v", err)
	}
}

// TestG2ImportA_OlderBinaryRefusesV6: a binary whose maximum schema version is 5 refuses a database that records
// version 6 through the existing "database newer than the binary" check.
func TestG2ImportA_OlderBinaryRefusesV6(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "skein.db")
	st := setAFixture(t, dbPath)
	snap, err := st.ExportSetA(filepath.Join(dir, "snap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ImportSetADone(snap.DigestSHA256); err != nil {
		t.Fatal(err)
	}
	st.Close()
	old := maxSchemaVersion
	maxSchemaVersion = 5
	defer func() { maxSchemaVersion = old }()
	_, err = OpenSQLite(dbPath, nil)
	if !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("v5 binary against a v6 database: %v", err)
	}
}

// TestG2ImportA_InvalidDigestRefused: a digest that is not 64 lowercase hex characters is refused before anything
// else happens.
func TestG2ImportA_InvalidDigestRefused(t *testing.T) {
	dir := t.TempDir()
	st := setAFixture(t, filepath.Join(dir, "skein.db"))
	defer st.Close()
	for _, bad := range []string{"", "ZZ", strings.Repeat("AB", 32), "abc"} {
		if err := st.ImportSetADone(bad); !errors.Is(err, ErrSetAInvalidDigest) {
			t.Fatalf("digest %q: %v", bad, err)
		}
	}
}
