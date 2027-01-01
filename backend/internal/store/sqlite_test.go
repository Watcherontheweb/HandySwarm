package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
)

func hashTok(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

var fixedNow = func() time.Time { return time.Unix(1_800_000_000, 0) }

func open(t *testing.T, p string) *SQLite {
	t.Helper()
	s, err := OpenSQLite(p, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	out.Close()
}

func readyJSON(t *testing.T, s *SQLite, users ...string) map[string]json.RawMessage {
	t.Helper()
	out := map[string]json.RawMessage{}
	if err := s.View(func(db *DB) error {
		for _, u := range users {
			b, _ := json.Marshal(db.Ready(u))
			out[u] = b
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func sameJSON(t *testing.T, name string, a, b []byte) {
	t.Helper()
	var x, y any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	if string(xa) != string(ya) {
		t.Errorf("%s differs:\n v1 %.300s\n v2 %.300s", name, xa, ya)
	}
}

// The relational store must show exactly what the v1 JSON-blob store showed: READY payloads are compared byte for
// byte (after JSON normalisation) against a golden file produced by the v1 code with the same seed and clock.
func TestReady_MatchesV1Golden(t *testing.T) {
	golden := map[string]json.RawMessage{}
	b, err := os.ReadFile("testdata/ready-v1-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	s := NewDemoMemory(fixedNow)
	defer s.Close()
	users := []string{"u-owner", "u-madam", "u-miss", "a-homework"}
	got := readyJSON(t, s, users...)
	for _, u := range users {
		sameJSON(t, "READY "+u, golden[u], got[u])
	}
}

// A real v1 database (written by the v1 code: the demo household, three passwords, a live session, a pending and a
// consumed invite, an extra audit row) migrates to the current schema with a backup, matching row counts, a clean
// integrity check, working passwords and identical READY payloads.
func TestMigrate_V1DatabaseToV2(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "household.db")
	copyFile(t, "testdata/v1-household.db", p)
	s, err := OpenSQLite(p, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	backups, _ := filepath.Glob(filepath.Join(dir, "backups", fmt.Sprintf("pre-v%d-*.db", SchemaVersion)))
	if len(backups) != 1 {
		t.Fatalf("pre-migration backups: %v", backups)
	}
	if st, _ := os.Stat(backups[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v, want 0600", st.Mode().Perm())
	}
	if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("schema_migrations = %v", v)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	counts, err := s.RowCounts()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"users": 11, "workspaces": 3, "roles": 21, "members": 19, "channels": 25, "messages": 24, "approvals": 1,
		"jobs": 9, "layout": 2, "audit_log": 5 /* 4 + store.migrated */, "credentials": 3, "sessions": 1, "invites": 2, "server_owner": 1, "host_secrets": 0}
	for tbl, n := range want {
		if counts[tbl] != n {
			t.Errorf("%s: %d rows, want %d", tbl, counts[tbl], n)
		}
	}
	// the legacy blob tables are gone
	for _, legacy := range []string{"guilds"} {
		if err := s.Exec(`SELECT 1 FROM ` + legacy); err == nil {
			t.Errorf("legacy table %s survived", legacy)
		}
	}

	golden := map[string]json.RawMessage{}
	b, _ := os.ReadFile("testdata/ready-v1-golden.json")
	_ = json.Unmarshal(b, &golden)
	for u, got := range readyJSON(t, s, "u-owner", "u-madam", "u-miss", "a-homework") {
		sameJSON(t, "migrated READY "+u, golden[u], got)
	}
	_ = s.View(func(db *DB) error {
		if c := db.Credential("u-madam"); c == nil || !strings.HasPrefix(c.Hash, "$argon2id$") {
			t.Error("migrated credential missing") // (verified against the password in migrate_ext_test.go)
		}
		if se := db.Session(hashTok("fixture-session")); se == nil || se.UserID != "u-madam" {
			t.Errorf("session lost: %+v", se)
		}
		if in := db.InviteByHash(hashTok("fixture-invite")); in == nil || !in.Minor || in.GuardianID != "u-madam" || in.ConsumedAt != nil {
			t.Errorf("pending invite: %+v", in)
		}
		if in := db.InviteByHash(hashTok("fixture-invite-2")); in == nil || in.ConsumedAt == nil || in.ConsumedBy != "u-madam" {
			t.Errorf("consumed invite: %+v", in)
		}
		if a := db.AuditOf("g-home", 10); len(a) != 3 || a[0].Action != "invite.create" {
			t.Errorf("audit order: %+v", a)
		}
		if a := db.AuditOf("", 10); len(a) != 1 || a[0].Action != "store.migrated" || !strings.Contains(a[0].Detail, fmt.Sprintf("from v1 to v%d", SchemaVersion)) {
			t.Errorf("migration not audited: %+v", a)
		}
		if db.ServerOwner() != "u-owner" {
			t.Errorf("server owner = %q", db.ServerOwner())
		}
		return nil
	})
	// ids keep counting from the v1 counter
	_ = s.Update(func(db *DB) error {
		if id := db.ID("m"); db.Message(db.FindRoom("g-skein", "m6-gui-spike").ID, id) != nil {
			t.Errorf("id %s collides", id)
		}
		return nil
	})
	s.Close()

	// Reopening runs no migration and takes no second backup.
	s2 := open(t, p)
	if v, _ := s2.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("schema_migrations after reopen = %v", v)
	}
	if b2, _ := filepath.Glob(filepath.Join(dir, "backups", fmt.Sprintf("pre-v%d-*.db", SchemaVersion))); len(b2) != 1 {
		t.Fatalf("backups after reopen: %v", b2)
	}

	// The backup is the untouched v1 file: restoring it and opening migrates again to the same result.
	r := filepath.Join(dir, "restored.db")
	copyFile(t, backups[0], r)
	s3 := open(t, r)
	c3, _ := s3.RowCounts()
	for tbl, n := range want {
		if c3[tbl] != n {
			t.Errorf("re-migrated %s: %d rows, want %d", tbl, c3[tbl], n)
		}
	}
}

func TestMigrate_RefusesNewerSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Exec(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES (?, 'future', ?, 'x', 0)`,
		SchemaVersion+1, strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, nil); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("opened a newer schema: %v", err)
	}
}

// The ledger is append-only, and a recorded migration whose hash differs from the embedded text refuses to start.
func TestMigrate_LedgerAppendOnlyAndTamperRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	for _, q := range []string{`UPDATE schema_migrations SET sql_sha256 = sql_sha256`, `DELETE FROM schema_migrations`} {
		if err := s.Exec(q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", q, err)
		}
	}
	var n int
	_ = s.w.QueryRow(`SELECT count(*) FROM meta WHERE key = 'schema_version'`).Scan(&n)
	if n != 0 {
		t.Error("meta.schema_version is still written")
	}
	// Simulate an edited migration: drop the guard triggers (as a file-level editor could) and change a hash.
	if err := s.Exec(`DROP TRIGGER trg_schema_migrations_no_update`); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`UPDATE schema_migrations SET sql_sha256 = ? WHERE version = 2`, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, nil); !errors.Is(err, ErrMigrationTampered) {
		t.Fatalf("tampered ledger accepted: %v", err)
	}
}

// Backup → restore: the restored copy has the same row counts as at backup time, passes integrity checks and
// does not see writes made after the backup.
func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s.db")
	s := open(t, p)
	if err := s.Update(func(db *DB) error {
		db.SeedDemo()
		db.PutSession(&Session{IDHash: strings.Repeat("a", 64), UserID: "u-owner", CreatedAt: db.Now(), ExpiresAt: db.Now().Add(time.Hour)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := s.RowCounts()
	bak := filepath.Join(dir, "s.bak")
	if err := s.Backup(bak); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(bak); err == nil {
		t.Fatal("backup overwrote an existing file")
	}
	if st, _ := os.Stat(bak); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v, want 0600", st.Mode().Perm())
	}
	_ = s.Update(func(db *DB) error {
		db.AddMessage(&model.Message{ID: db.ID("m"), ChannelID: "c-m6-spike", AuthorID: "u-owner", Content: "after backup", CreatedAt: db.NowISO()})
		return nil
	})
	s.Close()

	restored := filepath.Join(dir, "restored.db")
	copyFile(t, bak, restored)
	r := open(t, restored)
	if err := r.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	after, _ := r.RowCounts()
	for _, tbl := range Tables {
		if before[tbl] != after[tbl] {
			t.Errorf("%s: %d rows at backup, %d restored", tbl, before[tbl], after[tbl])
		}
	}
	_ = r.View(func(db *DB) error {
		for _, m := range db.Messages("c-m6-spike") {
			if m.Content == "after backup" {
				t.Error("restored copy has a post-backup write")
			}
		}
		if db.Session(strings.Repeat("a", 64)) == nil {
			t.Error("session missing from restore")
		}
		return nil
	})
}

func TestSQLite_PersistsAcrossRestartAndPragmas(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Update(func(db *DB) error { db.SeedDemo(); return nil }); err != nil {
		t.Fatal(err)
	}
	var n0 int
	err := s.Update(func(db *DB) error {
		db.AddMessage(&model.Message{ID: db.ID("m"), ChannelID: "c-m6-spike", AuthorID: "u-owner", Content: "persist me", CreatedAt: db.NowISO()})
		ap := db.Approval("ap-1")
		ap.Status, ap.DecidedAt = "approved", ptr(db.NowISO())
		db.PutSession(&Session{IDHash: strings.Repeat("a", 64), UserID: "u-owner", CreatedAt: db.Now(), ExpiresAt: db.Now().Add(time.Hour)})
		n0 = db.UserCount()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"journal_mode": "wal", "foreign_keys": "1", "busy_timeout": "5000", "synchronous": "2", "trusted_schema": "0", "recursive_triggers": "1"} {
		if got, _ := s.Pragma(name); got != want {
			t.Errorf("PRAGMA %s = %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{"journal_mode": "wal", "foreign_keys": "1", "busy_timeout": "5000", "trusted_schema": "0", "query_only": "1", "recursive_triggers": "1"} {
		var got string
		if err := s.r.QueryRow("PRAGMA " + name).Scan(&got); err != nil || got != want {
			t.Errorf("read handle PRAGMA %s = %q, want %q (%v)", name, got, want, err)
		}
	}
	if s.w.Stats().MaxOpenConnections != 1 {
		t.Errorf("write handle allows %d connections", s.w.Stats().MaxOpenConnections)
	}
	s.Close()
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		if st, err := os.Stat(f); err == nil && st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", f, st.Mode().Perm())
		}
	}
	s = open(t, p)
	_ = s.View(func(db *DB) error {
		msgs := db.Messages("c-m6-spike")
		if db.UserCount() != n0 || msgs[len(msgs)-1].Content != "persist me" || db.Approval("ap-1").Status != "approved" || db.Session(strings.Repeat("a", 64)) == nil {
			t.Fatalf("state lost across restart")
		}
		return nil
	})
	var a, b string
	_ = s.Update(func(db *DB) error { a = db.ID("m"); return nil })
	s.Close()
	s = open(t, p)
	_ = s.Update(func(db *DB) error { b = db.ID("m"); return nil })
	if a == b {
		t.Fatalf("id reused after restart: %s", a)
	}
}

// Many concurrent writers and readers: no SQLITE_BUSY, every write lands, ids never collide, readers always see a
// consistent snapshot.
func TestSQLite_ConcurrentWritersAndReaders(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	if err := s.Update(func(db *DB) error { db.SeedDemo(); return nil }); err != nil {
		t.Fatal(err)
	}
	const writers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers*each*2)
	ids := sync.Map{}
	for w := 0; w < writers; w++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				errs <- s.Update(func(db *DB) error {
					id := db.ID("m")
					if _, dup := ids.LoadOrStore(id, true); dup {
						return fmt.Errorf("duplicate id %s", id)
					}
					db.AddMessage(&model.Message{ID: id, ChannelID: "c-m6-spike", AuthorID: "u-owner", Content: "x", CreatedAt: db.NowISO()})
					db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: "g-skein", ActorID: "u-owner", Action: "test", Target: id, Outcome: "allowed", CreatedAt: db.NowISO()})
					return nil
				})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				errs <- s.View(func(db *DB) error {
					msgs := len(db.Messages("c-m6-spike"))
					audits := len(db.AuditOf("g-skein", 10_000))
					if msgs != audits { // both written in the same transaction (the seed adds 0 messages / 1 audit row)
						if msgs+1 != audits {
							return fmt.Errorf("torn read: %d messages, %d audit rows", msgs, audits)
						}
					}
					return nil
				})
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = s.View(func(db *DB) error {
		if n := len(db.Messages("c-m6-spike")); n != writers*each {
			t.Fatalf("%d messages, want %d", n, writers*each)
		}
		return nil
	})
}

func TestSQLite_AuditLogIsAppendOnly(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	_ = s.Update(func(db *DB) error { db.SeedDemo(); return nil })
	for _, q := range []string{"UPDATE audit_log SET detail = 'rewritten'", "DELETE FROM audit_log", "DELETE FROM audit_log WHERE seq = (SELECT MIN(seq) FROM audit_log)"} {
		if err := s.Exec(q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: err = %v, want append-only refusal", q, err)
		}
	}
}

func TestSQLite_SchemaGuards(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	_ = s.Update(func(db *DB) error { db.SeedDemo(); return nil })
	cases := map[string]string{
		"agent credential":       `INSERT INTO credentials(user_id, hash, updated_at) VALUES ('a-aide', '$argon2id$v=19$x', 0)`,
		"plaintext credential":   `INSERT INTO credentials(user_id, hash, updated_at) VALUES ('u-miss', 'hunter2hunter2', 0)`,
		"agent becomes human":    `UPDATE users SET account_type = 'human' WHERE id = 'a-aide'`,
		"minor w/o guardian":     `UPDATE users SET guardian_id = NULL WHERE id = 'u-ym'`,
		"minor as guardian":      `UPDATE users SET guardian_id = 'u-miss' WHERE id = 'u-ym'`,
		"agent as owner":         `UPDATE users SET owner_id = 'a-aide' WHERE id = 'a-coordinator'`,
		"owner becomes minor":    `UPDATE users SET is_minor = 1, guardian_id = 'u-madam' WHERE id = 'u-owner'`,
		"raw session token":      `INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES ('short', 'u-miss', 0, 1)`,
		"agent session":          `INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES ('` + strings.Repeat("c", 64) + `', 'a-aide', 0, 1)`,
		"minor workspace owner":  `UPDATE workspaces SET owner_id = 'u-miss' WHERE id = 'g-home'`,
		"agent server owner":     `UPDATE server_owner SET user_id = 'a-aide'`,
		"minor server owner":     `UPDATE server_owner SET user_id = 'u-miss'`,
		"permission bit 63":      `INSERT INTO role_permissions(role_id, bit) VALUES ('g-home', 63)`,
		"room without workspace": `INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('c-x', NULL, 'x', 'text', 0)`,
		"unowned agent":          `UPDATE users SET owner_id = NULL WHERE id = 'a-aide'`,
		"guardian becomes minor": `UPDATE users SET is_minor = 1, guardian_id = 'u-owner' WHERE id = 'u-madam'`,
		"reservation > window":   `UPDATE agent_profiles SET output_reservation = context_window + 1 WHERE user_id = 'a-aide'`,
		"delete server owner":    `DELETE FROM server_owner`,
		"agent passkey":          `INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, created_at) VALUES ('cred-agent-000001', 'a-aide', 'localhost', x'00', 0)`,
		"audit ref update":       `UPDATE audit_journal_refs SET acked_at = 1`,
		"audit ref delete":       `DELETE FROM audit_journal_refs`,
		"bootstrap after owner":  `INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at) VALUES ('hs-x','bootstrap','` + strings.Repeat("9", 64) + `',1,1,2)`,
		"recovery for a minor":   `INSERT INTO host_secrets(id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at) VALUES ('hs-y','recovery','` + strings.Repeat("8", 64) + `','u-miss',1,1,2)`,
	}
	// seed one passkey and one journal ref so the update/delete guards have rows to refuse
	if err := s.Exec(`INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, sign_count, created_at) VALUES ('cred-madam-000001', 'u-madam', 'localhost', x'00', 10, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`INSERT INTO audit_journal_refs(audit_seq, journal_id, journal_seq, entry_hash, acked_at) VALUES ((SELECT min(seq) FROM audit_log), ?, 1, ?, 0)`, strings.Repeat("j", 32), strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	cases["passkey counter backwards"] = `UPDATE webauthn_credentials SET sign_count = 5 WHERE credential_id = 'cred-madam-000001'`
	cases["passkey moved to agent"] = `UPDATE webauthn_credentials SET user_id = 'a-aide' WHERE credential_id = 'cred-madam-000001'`
	if trusted, _ := s.Pragma("trusted_schema"); trusted != "0" {
		t.Fatalf("trusted_schema = %s: the guards below must hold with trusted_schema off", trusted)
	}
	for name, q := range cases {
		if err := s.Exec(q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a counter reset to 0 (authenticators without counters) is allowed; a revoked passkey is final
	if err := s.Exec(`UPDATE webauthn_credentials SET sign_count = 0, revoked_at = 1 WHERE credential_id = 'cred-madam-000001'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`UPDATE webauthn_credentials SET revoked_at = NULL WHERE credential_id = 'cred-madam-000001'`); err == nil {
		t.Error("revoked passkey revived")
	}
}

// A SQL error (here a trigger refusing a write) rolls back the whole transaction; a closure error commits (a
// refused request must keep its "blocked" audit row); a View cannot write.
func TestSQLite_TransactionSemantics(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	_ = s.Update(func(db *DB) error { db.SeedDemo(); return nil })
	err := s.Update(func(db *DB) error {
		db.User("u-madam").DisplayName = "Changed"
		db.PutCredential(&Credential{UserID: "a-aide", Hash: "$argon2id$v=19$x", UpdatedAt: db.Now()})
		t.Fatal("unreachable: the refused write aborts the closure")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "human accounts only") {
		t.Fatalf("err = %v", err)
	}
	refused := errors.New("refused")
	err = s.Update(func(db *DB) error {
		db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: "g-home", ActorID: "u-miss", Action: "x", Target: "y", Outcome: "blocked", CreatedAt: db.NowISO()})
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("closure error not returned: %v", err)
	}
	err = s.View(func(db *DB) error {
		db.User("u-madam").DisplayName = "View"
		db.flush()
		db.AddAudit(&model.AuditEntry{})
		return nil
	})
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("view write: %v", err)
	}
	_ = s.View(func(db *DB) error {
		if db.User("u-madam").DisplayName == "Changed" {
			t.Error("rolled-back change persisted")
		}
		if a := db.AuditOf("g-home", 1); len(a) == 0 || a[0].Outcome != "blocked" {
			t.Error("blocked audit row was not committed")
		}
		if db.User("u-madam") != db.User("u-madam") {
			t.Error("identity map returned two copies of one row")
		}
		return nil
	})
}

func TestSQLite_PruneExpiredSessions(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	now := time.Now()
	_ = s.Update(func(db *DB) error {
		db.SeedDemo()
		db.PutSession(&Session{IDHash: strings.Repeat("a", 64), UserID: "u-miss", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
		db.PutSession(&Session{IDHash: strings.Repeat("b", 64), UserID: "u-miss", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
		return nil
	})
	var n int
	_ = s.Update(func(db *DB) error { n = db.PruneSessions(now); return nil })
	var left int
	if err := s.w.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if n != 1 || left != 1 {
		t.Fatalf("pruned %d, %d left in the database", n, left)
	}
}

func TestHostSecrets_SingleUseSupersedeBurn(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	now := time.Now()
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	_ = s.Update(func(db *DB) error {
		db.IssueHostSecret(PurposeBootstrap, h1, "", now, now.Add(15*time.Minute))
		db.IssueHostSecret(PurposeBootstrap, h2, "", now, now.Add(15*time.Minute)) // supersedes h1
		return nil
	})
	_ = s.Update(func(db *DB) error {
		if live := db.LiveHostSecret(PurposeBootstrap); live == nil || live.SecretHash != h2 {
			t.Fatalf("live = %+v", live)
		}
		// wrong codes never burn the live secret: the counter only counts
		for i := 0; i < 7; i++ {
			db.RecordHostSecretFailure(PurposeBootstrap)
		}
		if live := db.LiveHostSecret(PurposeBootstrap); live == nil || live.SecretHash != h2 || live.FailedAttempts != 7 {
			t.Fatalf("live after 7 wrong codes = %+v", live)
		}
		db.ConsumeHostSecret(db.LiveHostSecret(PurposeBootstrap).ID)
		if db.LiveHostSecret(PurposeBootstrap) != nil {
			t.Fatal("used secret still live")
		}
		return nil
	})
	if err := s.Exec(`UPDATE host_secrets SET consumed_at = NULL, outcome = NULL`); err == nil {
		t.Fatal("a consumed host secret was revived")
	}
	var attempts int
	var outcome string
	_ = s.w.QueryRow(`SELECT failed_attempts, outcome FROM host_secrets WHERE secret_hash = ?`, h2).Scan(&attempts, &outcome)
	if attempts != 7 || outcome != "used" {
		t.Fatalf("used secret: attempts=%d outcome=%s", attempts, outcome)
	}
	if err := s.Exec(`DELETE FROM host_secrets`); err == nil {
		t.Fatal("host secrets deleted")
	}
	// (migration 3 lifted the counter cap; that is covered in migrate_v3_test.go, because every secret here is consumed and so final)
	// one live secret per purpose, enforced by the schema too
	h3, h4 := strings.Repeat("4", 64), strings.Repeat("5", 64)
	if err := s.Exec(`INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at) VALUES ('a','bootstrap',?,1,1,9999999999)`, h3); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at) VALUES ('b','bootstrap',?,1,1,9999999999)`, h4); err == nil {
		t.Fatal("two live bootstrap secrets")
	}
	if err := s.Exec(`INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at) VALUES ('x','recovery',?,1,1,2)`, strings.Repeat("3", 64)); err == nil {
		t.Fatal("recovery secret without a target accepted")
	}
}

// An approval can end as 'expired': only a pending row changes and decided_at is stamped; a decided approval —
// approved, denied, canceled or expired — stays final and can never be approved or denied afterwards.
func TestApproval_ExpiredIsFinal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	_ = s.Update(func(db *DB) error { db.SeedDemo(); return nil })
	err := s.Update(func(db *DB) error {
		// pending -> expired works and sets decided_at
		if !db.ExpireApproval("ap-1") {
			t.Fatal("pending approval was not expired")
		}
		a := db.Approval("ap-1")
		if a.Status != model.ApprovalExpired {
			t.Fatalf("status = %q, want expired", a.Status)
		}
		if a.DecidedAt == nil || *a.DecidedAt == "" {
			t.Fatal("expired approval has no decided_at")
		}
		if !model.ApprovalDecided(a.Status) {
			t.Error("expired is not treated as decided")
		}
		// a decided approval stays final: expiring or deciding it again is refused and changes nothing
		if db.ExpireApproval("ap-1") {
			t.Error("expired approval expired again")
		}
		if db.DecideApproval("ap-1", model.ApprovalApproved) {
			t.Error("expired approval approved")
		}
		if db.DecideApproval("ap-1", model.ApprovalDenied) {
			t.Error("expired approval denied")
		}
		if a := db.Approval("ap-1"); a.Status != model.ApprovalExpired || a.DecidedAt == nil {
			t.Errorf("expired approval changed after refusal: %+v", a)
		}
		// approved -> expired refused
		homework := db.FindRoom("g-home", "homework")
		db.AddApproval(&model.Approval{ID: "ap-2", GuildID: "g-home", ChannelID: homework.ID, RequesterID: "a-homework", ApproverID: "u-madam",
			Summary: "second request", Reason: "test", Status: model.ApprovalPending, CreatedAt: db.NowISO()})
		if !db.DecideApproval("ap-2", model.ApprovalApproved) {
			t.Fatal("pending approval was not approved")
		}
		if db.ExpireApproval("ap-2") {
			t.Error("approved approval expired")
		}
		if a := db.Approval("ap-2"); a.Status != model.ApprovalApproved || a.DecidedAt == nil {
			t.Errorf("approved approval changed after refusal: %+v", a)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	// the final statuses survive a restart
	s = open(t, p)
	_ = s.View(func(db *DB) error {
		if a := db.Approval("ap-1"); a == nil || a.Status != model.ApprovalExpired || a.DecidedAt == nil {
			t.Errorf("expired approval lost across restart: %+v", a)
		}
		if a := db.Approval("ap-2"); a == nil || a.Status != model.ApprovalApproved || a.DecidedAt == nil {
			t.Errorf("approved approval lost across restart: %+v", a)
		}
		return nil
	})
}
