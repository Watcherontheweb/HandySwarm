package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// sampleRows is one row (or a few) in every table migration 4 rebuilds, in an order that satisfies the foreign keys
// when each statement runs on its own. Synthetic data only.
func sampleRows() []string {
	return []string{
		"INSERT INTO users(id, username, display_name, account_type, avatar_color, status, is_minor, guardian_id, owner_id) VALUES " +
			"('owner-1','owner1','Owner One','human','#6d5dfc','offline',0,NULL,NULL)," +
			"('minor-1','minor1','Minor One','human','#e91e63','offline',1,'owner-1',NULL)," +
			"('agent-1','agent1','Agent One','agent','#00bcd4','offline',0,NULL,'owner-1')",
		"INSERT INTO agent_profiles(user_id, title, model, host, context_window, output_reservation, context_used) VALUES ('agent-1','helper','model-a','node-a.example',8192,1024,10)",
		"INSERT INTO credentials(user_id, hash, updated_at) VALUES ('owner-1','$argon2id$v=19$m=65536,t=3,p=4$c$e',1800000000000)",
		"INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, created_at) VALUES ('cred-0123456789abcdef','owner-1','node-a.example',x'0102030405',1800000000000)",
		"INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES ('" + strings.Repeat("a", 64) + "','owner-1',1800000000000,1800003000000)",
		"INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at, failed_attempts) VALUES ('hs-1','bootstrap','" + strings.Repeat("b", 64) + "',1800000000000,1800000000000,1800000900000,2)",
		"INSERT INTO server_owner(singleton, user_id) VALUES (1,'owner-1')",
		"INSERT INTO workspaces(id, name, icon_color, owner_id, template) VALUES ('ws-1','Workspace One','#112233','owner-1',NULL)",
		"INSERT INTO roles(id, workspace_id, name, color, position, hoist, scope) VALUES ('role-1','ws-1','Admin',NULL,0,1,'any'),('role-2','ws-1','Guest','#abcdef',1,0,'human')",
		"INSERT INTO role_permissions(role_id, bit) VALUES ('role-1',0),('role-1',3),('role-2',1)",
		"INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('ws-1','owner-1',1800000000123),('ws-1','agent-1',1800000000456)",
		"INSERT INTO member_roles(workspace_id, user_id, role_id, ord) VALUES ('ws-1','owner-1','role-1',0),('ws-1','agent-1','role-2',0)",
		"INSERT INTO channels(id, workspace_id, name, kind, parent_id, position, topic) VALUES " +
			"('chan-cat','ws-1','Rooms','category',NULL,0,'')," +
			"('chan-1','ws-1','general','text','chan-cat',1,'topic one')," +
			"('chan-dm',NULL,'dm','dm',NULL,0,'')",
		"INSERT INTO channel_recipients(channel_id, user_id, ord) VALUES ('chan-dm','owner-1',0),('chan-dm','minor-1',1)",
		"INSERT INTO channel_agents(channel_id, user_id, ord) VALUES ('chan-1','agent-1',0)",
		"INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at) VALUES " +
			"('appr-1','ws-1','chan-1','agent-1','owner-1','run a tool','needs it','pending',1800000001000,NULL)",
		"INSERT INTO jobs(id, title, project, status, requested_by, phase, created_at, updated_at, workspace_id, channel_id, agent_id, approval_id) VALUES " +
			"('job-1','a job','proj','queued','owner-1','plan',1800000002000,1800000003000,'ws-1','chan-1','agent-1','appr-1')",
		"INSERT INTO messages(id, channel_id, seq, author_id, content, created_at, approval_id, job_id) VALUES " +
			"('msg-1','chan-1',1,'owner-1','hello',1800000004000,NULL,NULL)," +
			"('msg-2','chan-1',2,'agent-1','needs approval',1800000005000,'appr-1','job-1')",
		"INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, guardian_id, created_at, expires_at) VALUES ('inv-1','" + strings.Repeat("c", 64) + "','ws-1','owner-1',0,NULL,1800000000000,1800086400000)",
		"INSERT INTO layout(ord, kind, item_id, name, color, guilds) VALUES (0,'guild','ws-1','',NULL,'[]'),(1,'folder','folder-1','Folder','#ffffff','[\"ws-1\"]')",
		"INSERT INTO audit_log(id, workspace_id, actor_id, action, target, detail, outcome, created_at) VALUES ('au-1','ws-1','owner-1','test.sample','ws-1','sample row','allowed',1800000006000)",
		"INSERT INTO audit_journal_refs(audit_seq, journal_id, journal_seq, entry_hash, acked_at) SELECT seq, '" + strings.Repeat("e", 32) + "', 1, '" + strings.Repeat("f", 64) + "', 1800000006500 FROM audit_log WHERE id = 'au-1'",
	}
}

// v3Schema is exactly what a database written by the previous binary (schema version 3) looks like.
func v3Schema() []string {
	out := append(append(append([]string{}, schemaMigrationsDDL...), schemaV2...), migrateV3...)
	for _, m := range migrations[:3] {
		out = append(out, fmt.Sprintf("INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(%d,'%s','%s','%s',0)",
			m.version, m.name, m.sha(), AppVersion))
	}
	return out
}

// buildV3 creates a version-3 database file with sample rows in every table migration 4 rebuilds.
func buildV3(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=trusted_schema(0)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range v3Schema() {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("building the v3 schema: %v (%s)", err, firstLine(q))
		}
	}
	for _, q := range sampleRows() {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("sample rows: %v (%s)", err, firstLine(q))
		}
	}
	return db
}

type rawQ interface {
	Query(q string, args ...any) (*sql.Rows, error)
}

// rawDigests is an independent digest of every table in tables: row count plus SHA-256 over the sorted canonical rows.
func rawDigests(t *testing.T, db rawQ, tables []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tb := range tables {
		rows, err := db.Query("SELECT * FROM " + tb)
		if err != nil {
			t.Fatalf("%s: %v", tb, err)
		}
		cols, _ := rows.Columns()
		var lines []string
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			var parts []string
			for _, v := range vals {
				parts = append(parts, fmt.Sprintf("%T=%v", v, v))
			}
			lines = append(lines, strings.Join(parts, "|"))
		}
		rows.Close()
		sort.Strings(lines)
		h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
		out[tb] = fmt.Sprintf("%d:%s", len(lines), hex.EncodeToString(h[:]))
	}
	return out
}

// dataTables are the tables whose rows must come through migration 4 untouched (the ledger and the audit log
// legitimately gain a row when the migration records itself).
func dataTables() []string {
	var out []string
	for _, tb := range Tables {
		if tb != "schema_migrations" && tb != "audit_log" {
			out = append(out, tb)
		}
	}
	return out
}

func schemaObjects(t *testing.T, db rawQ) map[string]string {
	t.Helper()
	rows, err := db.Query("SELECT type || ' ' || name, sql FROM sqlite_master WHERE type IN ('index','trigger') AND sql IS NOT NULL")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, s string
		if err := rows.Scan(&k, &s); err != nil {
			t.Fatal(err)
		}
		out[k] = s
	}
	return out
}

// fkActions lists every foreign key in the database as "table.from -> parent: on_delete/on_update".
func fkActions(t *testing.T, db rawQ) map[string]string {
	t.Helper()
	rows, err := db.Query("SELECT m.name, f.\"from\", f.\"table\", f.on_delete, f.on_update FROM sqlite_master m, pragma_foreign_key_list(m.name) f WHERE m.type = 'table'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var tb, from, parent, del, upd string
		if err := rows.Scan(&tb, &from, &parent, &del, &upd); err != nil {
			t.Fatal(err)
		}
		out[tb+"."+from+" -> "+parent] = del + "/" + upd
	}
	return out
}

// Foreign keys migration 4 deliberately leaves alone: users' own owner/guardian links (users is not rebuilt) and the
// append-only audit journal pointer.
var notRebuiltFKs = map[string]bool{
	"users.guardian_id -> users": true, "users.owner_id -> users": true, "audit_journal_refs.audit_seq -> audit_log": true,
}

func wantAllRestrict(t *testing.T, db rawQ) {
	t.Helper()
	fks := fkActions(t, db)
	if len(fks) < 30 {
		t.Fatalf("only %d foreign keys found: %v", len(fks), fks)
	}
	for k, v := range fks {
		if notRebuiltFKs[k] {
			continue
		}
		if v != "RESTRICT/RESTRICT" {
			t.Errorf("foreign key %s is ON DELETE/UPDATE %s, want RESTRICT/RESTRICT", k, v)
		}
	}
}

func ledger(t *testing.T, s *SQLite) string {
	t.Helper()
	v, err := s.SchemaVersions()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint(v)
}

// A version-3 database with rows in every rebuilt table upgrades inside one transaction after a backup: row counts
// and per-table digests are identical, every foreign key is RESTRICT, and the indexes and triggers are the same text.
func TestMigrateV4_V3DatabaseUpgradesWithIdenticalRows(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v3.db")
	raw := buildV3(t, p)
	before := rawDigests(t, raw, dataTables())
	objsBefore := schemaObjects(t, raw)
	var auditBefore int
	_ = raw.QueryRow("SELECT count(*) FROM audit_log").Scan(&auditBefore)
	raw.Close()
	for tb, d := range before {
		if strings.HasPrefix(d, "0:") {
			t.Fatalf("fixture table %s is empty, so its digest proves nothing", tb) // every rebuilt table needs sample rows
		}
	}

	s := open(t, p)
	if SchemaVersion < 4 {
		t.Errorf("SchemaVersion = %d, want at least 4", SchemaVersion)
	}
	if got := ledger(t, s); got != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations = %s, want [1 2 3 4 5]", got)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-v5-*.db"))
	if len(backups) != 1 {
		t.Fatalf("pre-migration backups: %v", backups)
	}
	if st, _ := os.Stat(backups[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v, want 0600", st.Mode().Perm())
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	after := rawDigests(t, s.w, dataTables())
	for _, tb := range dataTables() {
		if before[tb] != after[tb] {
			t.Errorf("table %s changed by migration 4: %s -> %s", tb, before[tb], after[tb])
		}
	}
	var auditAfter int
	_ = s.w.QueryRow("SELECT count(*) FROM audit_log WHERE id = 'au-1'").Scan(&auditAfter)
	if auditAfter != 1 {
		t.Error("the sample audit row was lost")
	}
	wantAllRestrict(t, s.w)
	objsAfter := schemaObjects(t, s.w)
	for k, v := range objsBefore {
		if objsAfter[k] != v {
			t.Errorf("%s changed or went missing in the rebuild:\nbefore: %s\nafter:  %s", k, v, objsAfter[k])
		}
	}
	for k := range objsAfter {
		if _, ok := objsBefore[k]; !ok && !strings.HasPrefix(k, "trigger trg_autha_") && !strings.HasPrefix(k, "trigger trg_authority_mode_") {
			// (migration 5 runs after migration 4 on the same open and adds the authority guards; nothing else is new)
			t.Errorf("unexpected new schema object %s", k)
		}
	}
	var leftovers int
	_ = s.w.QueryRow("SELECT count(*) FROM sqlite_master WHERE name LIKE 'v4_keep_%'").Scan(&leftovers)
	if leftovers != 0 {
		t.Errorf("%d scratch tables left behind", leftovers)
	}
	if v, _ := s.Pragma("foreign_keys"); v != "1" {
		t.Errorf("foreign_keys = %q after the upgrade, want 1 (it is only off while tables are rebuilt)", v)
	}

	// the rebuilt tables still enforce what they enforced before
	if err := s.Exec("DELETE FROM host_secrets"); err == nil || !strings.Contains(err.Error(), "retained") {
		t.Errorf("DELETE FROM host_secrets: %v, want the no-delete trigger", err)
	}
	if err := s.Exec("DELETE FROM server_owner"); err == nil || !strings.Contains(err.Error(), "permanent") {
		t.Errorf("DELETE FROM server_owner: %v, want the permanent-row trigger", err)
	}
	if err := s.Exec("UPDATE invites SET minor = 1"); err != nil {
		// an unconsumed invite may change; the single-use trigger only guards consumed ones
		t.Logf("invite update: %v", err)
	}

	// reopening runs nothing further and takes no second backup
	s.Close()
	s2 := open(t, p)
	if got := ledger(t, s2); got != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations after reopen = %s", got)
	}
	if b2, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-v5-*.db")); len(b2) != 1 {
		t.Fatalf("backups after reopen: %v", b2)
	}
}

// A fresh database lands on version 4 in one go.
func TestMigrateV4_FreshDatabaseIsAtV4(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "fresh.db"))
	if got := ledger(t, s); got != "[1 2 3 4 5 6 7]" {
		t.Fatalf("schema_migrations = %s, want [1 2 3 4 5 6 7]", got)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	wantAllRestrict(t, s.w)
	if v, _ := s.Pragma("foreign_keys"); v != "1" {
		t.Errorf("foreign_keys = %q, want 1", v)
	}
	m := NewMemory(nil)
	defer m.Close()
	if got := ledger(t, m); got != "[1 2 3 4 5 6 7]" {
		t.Fatalf("in-memory schema_migrations = %s", got)
	}
	wantAllRestrict(t, m.w)
}

// The migration text is hashed into the ledger. Pinning the hash makes an edit to it a test failure; a database whose
// recorded hash for migration 4 differs from the embedded text refuses to start.
func TestMigrateV4_TextPinnedAndEditedHashRefused(t *testing.T) {
	if len(migrations) < 4 || migrations[3].version != 4 || migrations[3].name != "gate 2 prep: restrict" {
		t.Fatalf("migration 4 is not registered: %+v", migrations)
	}
	const pinned = "7330c769166a23528eb1e27dd43f3b8a71833e6358560167c56229e877506820"
	if got := migrations[3].sha(); got != pinned {
		t.Errorf("migration 4 text changed: sha256 %s, pinned %s (never edit a shipped migration)", got, pinned)
	}
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Exec("DROP TRIGGER trg_schema_migrations_no_update"); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec("UPDATE schema_migrations SET sql_sha256 = ? WHERE version = 4", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, nil); !errors.Is(err, ErrMigrationTampered) || !strings.Contains(err.Error(), "version 4") {
		t.Fatalf("opened a database whose migration 4 hash was edited: %v", err)
	}
}

// A database that holds an orphan row (a foreign key violation) aborts the whole upgrade: nothing is half-applied.
func TestMigrateV4_OrphanRowAbortsAndRollsBack(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v3.db")
	raw := buildV3(t, p)
	if _, err := raw.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("INSERT INTO messages(id, channel_id, seq, author_id, content, created_at) VALUES ('msg-orphan','chan-missing',1,'owner-1','x',1800000007000)"); err != nil {
		t.Fatal(err)
	}
	before := rawDigests(t, raw, dataTables())
	raw.Close()
	if s, err := OpenSQLite(p, nil); err == nil {
		s.Close()
		t.Fatal("a database with an orphan row was upgraded")
	}
	raw2, err := sql.Open("sqlite3", "file:"+p+"?_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	var maxV int
	_ = raw2.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&maxV)
	if maxV != 3 {
		t.Errorf("ledger reached version %d after a refused upgrade, want 3", maxV)
	}
	var scratch int
	_ = raw2.QueryRow("SELECT count(*) FROM sqlite_master WHERE name LIKE 'v4_keep_%'").Scan(&scratch)
	if scratch != 0 {
		t.Errorf("%d scratch tables survived the rollback", scratch)
	}
	after := rawDigests(t, raw2, dataTables())
	for tb := range before {
		if before[tb] != after[tb] {
			t.Errorf("table %s changed although the upgrade was refused", tb)
		}
	}
	for k, v := range fkActions(t, raw2) {
		if strings.Contains(k, "messages.channel_id") && v != "CASCADE/NO ACTION" {
			t.Errorf("messages.channel_id foreign key = %s after a refused upgrade, want the version-3 CASCADE/NO ACTION", v)
		}
	}
}

// The digest helper the migration uses: equal rows give equal snapshots, and any change to a row, a count or a table
// is a mismatch that names the table.
func TestMigrateV4_SnapshotCompareDetectsChange(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatalf("%v (%s)", err, firstLine(q))
		}
	}
	a, err := snapshotTables(s.w, migrateV4Tables)
	if err != nil {
		t.Fatal(err)
	}
	b, err := snapshotTables(s.w, migrateV4Tables)
	if err != nil {
		t.Fatal(err)
	}
	if err := compareSnapshots(a, b); err != nil {
		t.Fatalf("identical snapshots differ: %v", err)
	}
	if a["messages"].Rows != 2 || a["messages"].Digest == "" {
		t.Errorf("messages snapshot = %+v", a["messages"])
	}
	if err := s.Exec("UPDATE messages SET content = 'changed' WHERE id = 'msg-1'"); err != nil {
		t.Fatal(err)
	}
	c, _ := snapshotTables(s.w, migrateV4Tables)
	if err := compareSnapshots(a, c); err == nil || !strings.Contains(err.Error(), "messages") {
		t.Errorf("a changed row went unnoticed: %v", err)
	}
	if err := s.Exec("DELETE FROM layout WHERE ord = 1"); err != nil {
		t.Fatal(err)
	}
	d, _ := snapshotTables(s.w, migrateV4Tables)
	if err := compareSnapshots(c, d); err == nil || !strings.Contains(err.Error(), "layout") {
		t.Errorf("a lost row went unnoticed: %v", err)
	}
	delete(d, "layout")
	if err := compareSnapshots(c, d); err == nil {
		t.Error("a missing table went unnoticed")
	}
}

// Tiny insert helpers for the isolated delete cases below.
func uIns(id string) string {
	return "INSERT INTO users(id, username, display_name, account_type, avatar_color, status) VALUES ('" + id + "','" + id + "','Name','human','#000000','offline')"
}
func aIns(id, owner string) string {
	return "INSERT INTO users(id, username, display_name, account_type, avatar_color, status, owner_id) VALUES ('" + id + "','" + id + "','Name','agent','#000000','offline','" + owner + "')"
}
func wsIns(id, owner string) string {
	return "INSERT INTO workspaces(id, name, icon_color, owner_id) VALUES ('" + id + "','Name','#000000','" + owner + "')"
}
func chIns(id, ws string) string { // ws "" makes a direct chat
	if ws == "" {
		return "INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('" + id + "',NULL,'dm','dm',0)"
	}
	return "INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('" + id + "','" + ws + "','room','text',0)"
}
func roleIns(id, ws string) string {
	return "INSERT INTO roles(id, workspace_id, name, position, scope) VALUES ('" + id + "','" + ws + "','Role',0,'any')"
}
func apprIns(id, ws, ch, requester, approver string) string {
	return "INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at) VALUES ('" +
		id + "','" + ws + "','" + ch + "','" + requester + "','" + approver + "','s','r','pending',1800000000000)"
}
func msgIns(id, ch, author, extraCols, extraVals string) string {
	return "INSERT INTO messages(id, channel_id, seq, author_id, content, created_at" + extraCols + ") VALUES ('" + id + "','" + ch + "',1,'" + author + "','hi',1800000000000" + extraVals + ")"
}
func jobIns(id, extraCols, extraVals string) string {
	return "INSERT INTO jobs(id, title, project, status, requested_by, phase, created_at, updated_at" + extraCols + ") VALUES ('" + id + "','t','p','queued','x','plan',1,1" + extraVals + ")"
}

// Deleting a parent row that other rows reference now fails at once, whatever the child table, and nothing is
// deleted or nulled behind it. Each case builds the smallest world in which exactly one child row references the
// parent, so a refusal can only come from that one foreign key. (Before migration 4, several of these cascaded
// silently or nulled a column.)
func TestMigrateV4_DeletingReferencedParentFails(t *testing.T) {
	type tc struct {
		name  string
		setup []string
		del   string
		still string // a count that must not change
	}
	cases := []tc{
		{"agent_profiles.user_id", []string{uIns("o"), aIns("a", "o"), "INSERT INTO agent_profiles(user_id, title, model, host, context_window, output_reservation, context_used) VALUES ('a','t','m','h',10,1,0)"},
			"DELETE FROM users WHERE id = 'a'", "SELECT count(*) FROM agent_profiles"},
		{"credentials.user_id", []string{uIns("h"), "INSERT INTO credentials(user_id, hash, updated_at) VALUES ('h','$argon2id$v=19$x',1)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM credentials"},
		{"webauthn_credentials.user_id", []string{uIns("h"), "INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, created_at) VALUES ('cred-0123456789abcdef','h','node-a.example',x'01',1)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM webauthn_credentials"},
		{"sessions.user_id", []string{uIns("h"), "INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES ('" + strings.Repeat("a", 64) + "','h',1,2)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM sessions"},
		{"server_owner.user_id", []string{uIns("h"), "INSERT INTO server_owner(singleton, user_id) VALUES (1,'h')"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM users"},
		{"host_secrets.target_user_id", []string{uIns("h"), "INSERT INTO host_secrets(id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at) VALUES ('hs-2','recovery','" + strings.Repeat("d", 64) + "','h',1,1,2)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM users"},
		{"workspaces.owner_id", []string{uIns("o"), wsIns("w", "o")},
			"DELETE FROM users WHERE id = 'o'", "SELECT count(*) FROM workspaces"},
		{"members.user_id", []string{uIns("o"), wsIns("w", "o"), uIns("h"), "INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('w','h',1)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM members"},
		{"members.workspace_id", []string{uIns("o"), wsIns("w", "o"), "INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('w','o',1)"},
			"DELETE FROM workspaces WHERE id = 'w'", "SELECT count(*) FROM members"},
		{"roles.workspace_id", []string{uIns("o"), wsIns("w", "o"), roleIns("r", "w")},
			"DELETE FROM workspaces WHERE id = 'w'", "SELECT count(*) FROM roles"},
		{"channels.workspace_id", []string{uIns("o"), wsIns("w", "o"), chIns("c", "w")},
			"DELETE FROM workspaces WHERE id = 'w'", "SELECT count(*) FROM channels"},
		{"approvals.workspace_id", []string{uIns("o"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "o", "o")},
			"DELETE FROM workspaces WHERE id = 'w'", "SELECT count(*) FROM approvals"},
		{"invites.workspace_id", []string{uIns("o"), wsIns("w", "o"), "INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, created_at, expires_at) VALUES ('i','" + strings.Repeat("c", 64) + "','w','o',0,1,2)"},
			"DELETE FROM workspaces WHERE id = 'w'", "SELECT count(*) FROM invites"},
		{"invites.created_by", []string{uIns("o"), uIns("c"), wsIns("w", "o"), "INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, created_at, expires_at) VALUES ('i','" + strings.Repeat("c", 64) + "','w','c',0,1,2)"},
			"DELETE FROM users WHERE id = 'c'", "SELECT count(*) FROM invites"},
		{"role_permissions.role_id", []string{uIns("o"), wsIns("w", "o"), roleIns("r", "w"), "INSERT INTO role_permissions(role_id, bit) VALUES ('r',1)"},
			"DELETE FROM roles WHERE id = 'r'", "SELECT count(*) FROM role_permissions"},
		{"member_roles.role_id", []string{uIns("o"), wsIns("w", "o"), roleIns("r", "w"), "INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('w','o',1)",
			"INSERT INTO member_roles(workspace_id, user_id, role_id, ord) VALUES ('w','o','r',0)"},
			"DELETE FROM roles WHERE id = 'r'", "SELECT count(*) FROM member_roles"},
		{"member_roles.(workspace_id,user_id)", []string{uIns("o"), wsIns("w", "o"), roleIns("r", "w"), "INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('w','o',1)",
			"INSERT INTO member_roles(workspace_id, user_id, role_id, ord) VALUES ('w','o','r',0)"},
			"DELETE FROM members WHERE workspace_id = 'w' AND user_id = 'o'", "SELECT count(*) FROM member_roles"},
		{"channels.parent_id", []string{uIns("o"), wsIns("w", "o"), "INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('cat','w','Cat','category',0)",
			"INSERT INTO channels(id, workspace_id, name, kind, parent_id, position) VALUES ('c','w','room','text','cat',1)"},
			"DELETE FROM channels WHERE id = 'cat'", "SELECT count(*) FROM channels WHERE parent_id IS NOT NULL"},
		{"channel_recipients.channel_id", []string{uIns("h"), chIns("dm", ""), "INSERT INTO channel_recipients(channel_id, user_id, ord) VALUES ('dm','h',0)"},
			"DELETE FROM channels WHERE id = 'dm'", "SELECT count(*) FROM channel_recipients"},
		{"channel_recipients.user_id", []string{uIns("h"), chIns("dm", ""), "INSERT INTO channel_recipients(channel_id, user_id, ord) VALUES ('dm','h',0)"},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM channel_recipients"},
		{"channel_agents.channel_id", []string{uIns("o"), aIns("a", "o"), chIns("dm", ""), "INSERT INTO channel_agents(channel_id, user_id, ord) VALUES ('dm','a',0)"},
			"DELETE FROM channels WHERE id = 'dm'", "SELECT count(*) FROM channel_agents"},
		{"channel_agents.user_id", []string{uIns("o"), aIns("a", "o"), chIns("dm", ""), "INSERT INTO channel_agents(channel_id, user_id, ord) VALUES ('dm','a',0)"},
			"DELETE FROM users WHERE id = 'a'", "SELECT count(*) FROM channel_agents"},
		{"messages.channel_id", []string{uIns("h"), chIns("dm", ""), msgIns("m", "dm", "h", "", "")},
			"DELETE FROM channels WHERE id = 'dm'", "SELECT count(*) FROM messages"},
		{"messages.author_id", []string{uIns("h"), chIns("dm", ""), msgIns("m", "dm", "h", "", "")},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM messages"},
		{"messages.approval_id", []string{uIns("o"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "o", "o"), msgIns("m", "dm", "o", ", approval_id", ",'ap'")},
			"DELETE FROM approvals WHERE id = 'ap'", "SELECT count(*) FROM messages WHERE approval_id IS NOT NULL"},
		{"messages.job_id", []string{uIns("h"), chIns("dm", ""), jobIns("j", "", ""), msgIns("m", "dm", "h", ", job_id", ",'j'")},
			"DELETE FROM jobs WHERE id = 'j'", "SELECT count(*) FROM messages WHERE job_id IS NOT NULL"},
		{"approvals.channel_id", []string{uIns("o"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "o", "o")},
			"DELETE FROM channels WHERE id = 'dm'", "SELECT count(*) FROM approvals"},
		{"approvals.requester_id", []string{uIns("o"), uIns("h"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "h", "o")},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM approvals"},
		{"approvals.approver_id", []string{uIns("o"), uIns("h"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "o", "h")},
			"DELETE FROM users WHERE id = 'h'", "SELECT count(*) FROM approvals"},
		{"jobs.approval_id", []string{uIns("o"), wsIns("w", "o"), chIns("dm", ""), apprIns("ap", "w", "dm", "o", "o"), jobIns("j", ", approval_id", ",'ap'")},
			"DELETE FROM approvals WHERE id = 'ap'", "SELECT count(*) FROM jobs"},
		{"jobs.channel_id", []string{chIns("dm", ""), jobIns("j", ", channel_id", ",'dm'")},
			"DELETE FROM channels WHERE id = 'dm'", "SELECT count(*) FROM jobs"},
		{"jobs.agent_id", []string{uIns("o"), aIns("a", "o"), jobIns("j", ", agent_id", ",'a'")},
			"DELETE FROM users WHERE id = 'a'", "SELECT count(*) FROM jobs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := NewMemory(nil)
			defer s.Close()
			for _, q := range c.setup {
				if err := s.Exec(q); err != nil {
					t.Fatalf("setup: %v (%s)", err, firstLine(q))
				}
			}
			var rowsBefore int
			if err := s.w.QueryRow(c.still).Scan(&rowsBefore); err != nil || rowsBefore == 0 {
				t.Fatalf("fixture has no rows for %q (%d, %v)", c.still, rowsBefore, err)
			}
			err := s.Exec(c.del)
			if err == nil {
				t.Fatalf("%s succeeded; the rows that reference the parent were silently changed", c.del)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "foreign key") {
				t.Fatalf("%s failed for another reason: %v", c.del, err)
			}
			var rowsAfter int
			if err := s.w.QueryRow(c.still).Scan(&rowsAfter); err != nil || rowsAfter != rowsBefore {
				t.Errorf("%q = %d after the refused delete, want %d (%v)", c.still, rowsAfter, rowsBefore, err)
			}
		})
	}
}

// RESTRICT is immediate, not deferred: even inside a transaction that would fix it up before COMMIT, deleting a
// referenced parent is refused on the statement.
func TestMigrateV4_RestrictIsImmediateInsideATransaction(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	err := s.Update(func(db *DB) error {
		if _, e := db.tx.Exec("DELETE FROM sessions"); e != nil {
			return e
		}
		if _, e := db.tx.Exec("DELETE FROM credentials"); e != nil {
			return e
		}
		_, e := db.tx.Exec("DELETE FROM users WHERE id = 'agent-1'")
		return e
	})
	if err == nil {
		t.Fatal("deleting agent-1 (a member, an agent profile owner, a message author) was allowed")
	}
}

// The store API still deletes what it always could, but now by deleting the children itself first.
func TestMigrateV4_StoreAPIRemovesChildrenExplicitly(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// a raw workspace delete is refused; the store API removes the workspace and everything under it
	if err := s.Exec("DELETE FROM workspaces WHERE id = 'ws-1'"); err == nil {
		t.Fatal("raw DELETE of a workspace with members was allowed")
	}
	if err := s.Update(func(db *DB) error { db.RemoveGuild("ws-1"); return nil }); err != nil {
		t.Fatalf("RemoveGuild: %v", err)
	}
	for _, q := range []string{
		"SELECT count(*) FROM workspaces", "SELECT count(*) FROM members", "SELECT count(*) FROM member_roles", "SELECT count(*) FROM roles",
		"SELECT count(*) FROM role_permissions", "SELECT count(*) FROM approvals", "SELECT count(*) FROM jobs", "SELECT count(*) FROM invites",
		"SELECT count(*) FROM channels WHERE workspace_id IS NOT NULL", "SELECT count(*) FROM channel_agents",
		"SELECT count(*) FROM messages",
	} {
		var c int
		if err := s.w.QueryRow(q).Scan(&c); err != nil || c != 0 {
			t.Errorf("%s = %d after RemoveGuild (%v), want 0", q, c, err)
		}
	}
	// what belongs to no workspace stays: users, the DM and its recipients, the server owner
	for q, want := range map[string]int{"SELECT count(*) FROM users": 3, "SELECT count(*) FROM channels": 1,
		"SELECT count(*) FROM channel_recipients": 2, "SELECT count(*) FROM server_owner": 1} {
		var c int
		if err := s.w.QueryRow(q).Scan(&c); err != nil || c != want {
			t.Errorf("%s = %d after RemoveGuild (%v), want %d", q, c, err, want)
		}
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
}

// Re-applying a template replaces the workspace's roles. The old roles are held by members, so their member_roles
// and role_permissions rows now have to be deleted first (they used to cascade away); the members end up holding the
// new roles, and nothing else changes.
func TestMigrateV4_ApplyTemplateRemovesOldRoleRowsExplicitly(t *testing.T) {
	s := NewDemoMemory(nil)
	defer s.Close()
	var gid string
	var oldRoles []string
	err := s.Update(func(db *DB) error {
		ids := db.GuildIDs()
		if len(ids) == 0 {
			t.Fatal("the demo store has no workspace")
		}
		gid = ids[0]
		for _, r := range db.rolePtrsOf(gid) {
			oldRoles = append(oldRoles, r.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var held int
	_ = s.w.QueryRow("SELECT count(*) FROM member_roles WHERE workspace_id = ?", gid).Scan(&held)
	if held == 0 || len(oldRoles) == 0 {
		t.Fatalf("the demo workspace has %d member_roles rows and %d roles; the test needs both", held, len(oldRoles))
	}
	tpl := s.seed.Templates[0]
	err = s.Update(func(db *DB) error { db.ApplyTemplate(gid, &tpl); return nil })
	if err != nil {
		t.Fatalf("ApplyTemplate on a workspace whose members hold roles: %v", err)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	var orphanRows int
	_ = s.w.QueryRow("SELECT (SELECT count(*) FROM member_roles WHERE role_id NOT IN (SELECT id FROM roles)) + (SELECT count(*) FROM role_permissions WHERE role_id NOT IN (SELECT id FROM roles))").Scan(&orphanRows)
	if orphanRows != 0 {
		t.Errorf("%d rows still point at removed roles", orphanRows)
	}
	var withRoles, members int
	_ = s.w.QueryRow("SELECT count(*) FROM members WHERE workspace_id = ?", gid).Scan(&members)
	_ = s.w.QueryRow("SELECT count(DISTINCT user_id) FROM member_roles WHERE workspace_id = ?", gid).Scan(&withRoles)
	if members == 0 || withRoles != members {
		t.Errorf("%d of %d members hold a role after ApplyTemplate, want all", withRoles, members)
	}
}

// RemoveGuild goes through the same transaction as everything else: a store handle that already cached the
// workspace's rows does not write them back at flush.
func TestMigrateV4_RemoveGuildClearsTheTransactionCache(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	err := s.Update(func(db *DB) error {
		_ = db.ChannelsOf("ws-1")
		_ = db.MemberRowsOf("ws-1")
		_ = db.rolePtrsOf("ws-1")
		if m := db.Member("ws-1", "owner-1"); m != nil {
			m.JoinedAt = "2027-01-01T00:00:00.000Z" // a pending change to a row about to be removed
		}
		db.RemoveGuild("ws-1")
		return nil
	})
	if err != nil {
		t.Fatalf("RemoveGuild after reads and a pending edit: %v", err)
	}
	var n int
	_ = s.w.QueryRow("SELECT count(*) FROM members").Scan(&n)
	if n != 0 {
		t.Errorf("%d member rows were written back after RemoveGuild", n)
	}
}

// PRAGMA recursive_triggers is on for every connection of every pool, and the start-up check refuses a handle where
// it is off.
func TestMigrateV4_RecursiveTriggersOnEveryConnection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if v, err := s.Pragma("recursive_triggers"); err != nil || v != "1" {
		t.Fatalf("write handle recursive_triggers = %q (%v), want 1", v, err)
	}
	// hold several read connections at once so the pool really opens more than one
	var conns []*sql.Conn
	for i := 0; i < 3; i++ {
		c, err := s.r.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var v string
			if err := c.QueryRowContext(t.Context(), "PRAGMA recursive_triggers").Scan(&v); err != nil || v != "1" {
				t.Errorf("read connection %d: recursive_triggers = %q (%v), want 1", i, v, err)
			}
		}()
	}
	wg.Wait()
	for _, c := range conns {
		c.Close()
	}
	// the in-memory store (one shared connection) too
	m := NewMemory(nil)
	defer m.Close()
	if v, _ := m.Pragma("recursive_triggers"); v != "1" {
		t.Errorf("in-memory recursive_triggers = %q, want 1", v)
	}
	// and it works: a trigger that inserts into its own table fires again for the row it inserted
	for _, q := range []string{
		"CREATE TABLE zz_rec(n INTEGER)",
		"CREATE TRIGGER zz_rec_t AFTER INSERT ON zz_rec WHEN NEW.n < 3 BEGIN INSERT INTO zz_rec(n) VALUES (NEW.n + 1); END",
		"INSERT INTO zz_rec(n) VALUES (1)",
	} {
		if err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var c int
	_ = s.w.QueryRow("SELECT count(*) FROM zz_rec").Scan(&c)
	if c != 3 {
		t.Errorf("a self-inserting trigger produced %d rows, want 3 (recursion on)", c)
	}
	// the start-up check refuses a handle that has it off
	if err := s.Exec("PRAGMA recursive_triggers = 0"); err != nil {
		t.Fatal(err)
	}
	if err := s.assertPragmas(); err == nil || !strings.Contains(err.Error(), "recursive_triggers") {
		t.Errorf("assertPragmas with recursive_triggers off: %v, want a refusal naming it", err)
	}
}

// v1 -> v4 in one go: the legacy household database migrates through every step with the foreign keys clean.
func TestMigrateV4_V1ChainReachesV4(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "household.db")
	copyFile(t, "testdata/v1-household.db", p)
	s, err := OpenSQLite(p, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := ledger(t, s); got != "[1 2 3 4 5 6 7]" {
		t.Fatalf("schema_migrations = %s, want [1 2 3 4 5 6 7]", got)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	wantAllRestrict(t, s.w)
	counts, err := s.RowCounts()
	if err != nil {
		t.Fatal(err)
	}
	if counts["users"] == 0 || counts["workspaces"] == 0 || counts["messages"] == 0 {
		t.Errorf("the v1 household lost its data in the chain: %v", counts)
	}
	if v, _ := s.Pragma("foreign_keys"); v != "1" {
		t.Errorf("foreign_keys = %q, want 1", v)
	}
}
