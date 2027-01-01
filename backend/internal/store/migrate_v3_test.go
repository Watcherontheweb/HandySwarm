package store

import "skeinworks/shim/internal/model"

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v2Schema is the version-2 schema this binary migrates from: the embedded v2 statements plus the version-2 ledger
// rows, i.e. exactly what a database written by the previous binary looks like.
func v2Schema() []string {
	out := append(append([]string{}, schemaMigrationsDDL...), schemaV2...)
	for _, m := range migrations[:2] {
		out = append(out, fmt.Sprintf(`INSERT INTO schema_migrations(version, name, sql_sha256, app_version, applied_at) VALUES(%d,'%s','%s','%s',0)`,
			m.version, m.name, m.sha(), AppVersion))
	}
	return out
}

// buildV2 creates a version-2 database with sample rows in every table migration 3 touches (and a few it does not).
func buildV2(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=trusted_schema(0)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range v2Schema() {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("building the v2 schema: %v (%s)", err, firstLine(q))
		}
	}
	sample := []string{
		`INSERT INTO users(id, username, display_name, account_type, status, is_minor, guardian_id, avatar_color) VALUES
			('u-madam','adult1','Adult One','human','offline',0,NULL,'#6d5dfc'),
			('u-miss','minor1','Minor One','human','offline',1,'u-madam','#e91e63')`,
		`INSERT INTO credentials(user_id, hash, updated_at) VALUES ('u-madam','$argon2id$v=19$m=65536,t=3,p=4$c$e',1800000000)`,
		`INSERT INTO sessions(id_hash, user_id, created_at, expires_at) VALUES (?, 'u-madam', 1799999000, 1800003000)`,
		`INSERT INTO host_secrets(id, purpose, secret_hash, created_at, not_before, expires_at, failed_attempts)
			VALUES ('hs-old','bootstrap',?,1799999000,1799999000,1800000900,3)`,
	}
	if _, err := db.Exec(sample[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(sample[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(sample[2], strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(sample[3], strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	return db
}

func columnNames(t *testing.T, db *sql.DB, table string) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT name, type FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, ty string
		if err := rows.Scan(&n, &ty); err != nil {
			t.Fatal(err)
		}
		out[n] = ty
	}
	return out
}

// A version-2 database is upgraded to version 3 inside one transaction, after a backup: every row survives, the
// new columns exist with their defaults, and reopening runs nothing further.
func TestMigrateV3_V2DatabaseUpgrades(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v2.db")
	raw := buildV2(t, p)
	raw.Close()

	s := open(t, p)
	if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations = %v, want [1 2 3 4 5]", v)
	}
	if SchemaVersion != 7 {
		t.Errorf("SchemaVersion = %d, want 7", SchemaVersion)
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

	_ = s.View(func(db *DB) error {
		se := db.Session(strings.Repeat("a", 64))
		if se == nil {
			t.Fatal("the version-2 session was lost")
		}
		if se.UserID != "u-madam" || se.CreatedAt.Unix() != 1799999000 || se.ExpiresAt.Unix() != 1800003000 {
			t.Errorf("session changed by the migration: %+v", se)
		}
		if se.AuthMethod != "password" || !se.SharedDevice || se.DeviceID != "" || se.SessionPubKey != "" || se.ClientPeerID != "" {
			t.Errorf("existing session did not take the migration-3 defaults: %+v", se)
		}
		if !se.LastSeenAt.IsZero() || !se.IdleExpiresAt.IsZero() {
			t.Errorf("existing session got a timestamp it never had: %+v", se)
		}
		if c := db.Credential("u-madam"); c == nil || !strings.HasPrefix(c.Hash, "$argon2id$") {
			t.Error("credential lost")
		}
		if db.User("u-miss") == nil || !db.User("u-miss").IsMinor {
			t.Error("user lost")
		}
		hs := db.LiveHostSecret(PurposeBootstrap)
		if hs == nil || hs.FailedAttempts != 3 || hs.SecretHash != strings.Repeat("b", 64) {
			t.Errorf("host secret lost or altered by the rebuild: %+v", hs)
		}
		return nil
	})

	// the rebuilt table kept its guards
	if err := s.Exec(`DELETE FROM host_secrets`); err == nil || !strings.Contains(err.Error(), "retained") {
		t.Errorf("DELETE FROM host_secrets: %v, want the no-delete trigger", err)
	}
	// the failure counter still works on the rebuilt table (the sample secret sits at 3), and never burns the code
	_ = s.Update(func(db *DB) error {
		db.RecordHostSecretFailure(PurposeBootstrap)
		return nil
	})
	_ = s.View(func(db *DB) error {
		if hs := db.LiveHostSecret(PurposeBootstrap); hs == nil || hs.FailedAttempts != 4 {
			t.Errorf("counter did not advance after the rebuild: %+v", hs)
		}
		return nil
	})
	// migration 3 lifted the upper cap: the counter only has to be >= 0 now
	if err := s.Exec(`UPDATE host_secrets SET failed_attempts = 6`); err != nil {
		t.Errorf("failed_attempts = 6 refused after the rebuild: %v", err)
	}
	if err := s.Exec(`UPDATE host_secrets SET failed_attempts = -1`); err == nil {
		t.Error("a negative failed_attempts was accepted after the rebuild")
	}
	// a consumed secret stays consumed: the no-revive trigger survived the rebuild
	if err := s.Exec(`UPDATE host_secrets SET consumed_at = 1800000000, outcome = 'used'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`UPDATE host_secrets SET consumed_at = NULL, outcome = NULL`); err == nil {
		t.Error("a consumed host secret was revived after the rebuild")
	}
	_ = s.View(func(db *DB) error {
		if hs := db.LiveHostSecret(PurposeBootstrap); hs != nil {
			t.Errorf("consumed secret still live: %+v", hs)
		}
		return nil
	})

	s.Close()
	// Reopening runs no migration and takes no second backup.
	s2 := open(t, p)
	if v, _ := s2.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations after reopen = %v", v)
	}
	if b2, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-v5-*.db")); len(b2) != 1 {
		t.Fatalf("backups after reopen: %v", b2)
	}
}

// A fresh database lands on version 3 in one go: the version-2 tables are created and migration 3 applied on top.
func TestMigrateV3_FreshDatabaseIsAtV3(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "fresh.db"))
	if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5 6 7]" {
		t.Fatalf("schema_migrations = %v, want [1 2 3 4 5 6 7]", v)
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
	cols := columnNames(t, s.w, "sessions")
	for name, want := range map[string]string{
		"auth_method": "TEXT", "device_id": "TEXT", "shared_device": "INTEGER",
		"last_seen_at": "INTEGER", "idle_expires_at": "INTEGER", "session_pubkey": "TEXT", "client_peer_id": "TEXT",
	} {
		if cols[name] != want {
			t.Errorf("sessions.%s = %q, want %q", name, cols[name], want)
		}
	}
	// a session written without the new fields takes the store defaults: password auth, shared device
	_ = s.Update(func(db *DB) error {
		db.SeedDemo()
		db.PutSession(&Session{IDHash: strings.Repeat("c", 64), UserID: "u-owner", CreatedAt: db.Now(), ExpiresAt: db.Now().Add(time.Hour), SharedDevice: true})
		return nil
	})
	_ = s.View(func(db *DB) error {
		se := db.Session(strings.Repeat("c", 64))
		if se == nil || se.AuthMethod != "password" || !se.SharedDevice {
			t.Fatalf("defaults on a fresh database: %+v", se)
		}
		return nil
	})
}

// The new session columns round-trip through the store, and the shared_device CHECK still holds.
func TestMigrateV3_SessionColumnsRoundTrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	now := time.Unix(1_800_000_000, 0)
	id := strings.Repeat("d", 64)
	_ = s.Update(func(db *DB) error {
		db.SeedDemo()
		db.PutSession(&Session{
			IDHash: id, UserID: "u-madam", CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
			AuthMethod: "device", DeviceID: "dev-1", SharedDevice: false,
			LastSeenAt: now.Add(time.Minute), IdleExpiresAt: now.Add(2 * time.Hour),
			SessionPubKey: "pub-abc", ClientPeerID: "peer-1",
		})
		return nil
	})
	_ = s.View(func(db *DB) error {
		se := db.Session(id)
		if se == nil {
			t.Fatal("session missing")
		}
		if se.AuthMethod != "device" || se.DeviceID != "dev-1" || se.SharedDevice {
			t.Errorf("round-trip: %+v", se)
		}
		if !se.LastSeenAt.Equal(now.Add(time.Minute)) || !se.IdleExpiresAt.Equal(now.Add(2*time.Hour)) {
			t.Errorf("timestamps: %+v", se)
		}
		if se.SessionPubKey != "pub-abc" || se.ClientPeerID != "peer-1" {
			t.Errorf("keys: %+v", se)
		}
		return nil
	})
	// an empty auth method falls back to the default, and a bad shared_device value is refused
	if err := s.Exec(`INSERT INTO sessions(id_hash, user_id, created_at, expires_at, shared_device) VALUES (?, 'u-madam', 0, 1, 2)`, strings.Repeat("e", 64)); err == nil {
		t.Error("shared_device = 2 accepted")
	}
	var method string
	_ = s.w.QueryRow(`SELECT auth_method FROM sessions WHERE id_hash = ?`, strings.Repeat("f", 64)).Scan(&method)
	if method != "" {
		t.Errorf("unexpected session: %q", method)
	}
	_ = s.Update(func(db *DB) error {
		db.PutSession(&Session{IDHash: strings.Repeat("f", 64), UserID: "u-madam", CreatedAt: now, ExpiresAt: now.Add(time.Hour), SharedDevice: true})
		return nil
	})
	_ = s.View(func(db *DB) error {
		if se := db.Session(strings.Repeat("f", 64)); se == nil || se.AuthMethod != "password" || !se.SharedDevice {
			t.Errorf("defaults not written: %+v", se)
		}
		return nil
	})
}

// An edited migration 3 (its recorded hash differs from the embedded text) refuses to start, as for versions 1 and 2.
func TestMigrateV3_TamperedHashRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.db")
	s := open(t, p)
	if err := s.Exec(`DROP TRIGGER trg_schema_migrations_no_update`); err != nil {
		t.Fatal(err)
	}
	if err := s.Exec(`UPDATE schema_migrations SET sql_sha256 = ? WHERE version = 3`, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenSQLite(p, nil); !errors.Is(err, ErrMigrationTampered) {
		t.Fatalf("tampered migration 3 accepted: %v", err)
	}
}

// A ledger holding only versions 1 and 2 is an upgrade, not corruption: it is upgraded, audited and never refused.
func TestMigrateV3_PartialLedgerIsAnUpgrade(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s.db")
	raw := buildV2(t, p)
	raw.Close()
	s := open(t, p)
	_ = s.View(func(db *DB) error {
		a := db.AuditOf("", 10)
		if len(a) == 0 || a[0].Action != "store.migrated" || !strings.Contains(a[0].Detail, "v5") {
			t.Errorf("upgrade not audited: %+v", a)
		}
		return nil
	})
}

// 1F-01b: a version-2 database whose TEXT columns hold ISO strings with milliseconds, and whose INTEGER columns hold
// Unix seconds, upgrades with every value converted exactly to Unix milliseconds and every row kept.
func TestMigrateV3_TimestampsBecomeMilliseconds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v2.db")
	raw := buildV2(t, p)
	iso := "2026-03-04T05:06:07.089Z"
	want, err := time.Parse("2006-01-02T15:04:05.000Z", iso)
	if err != nil {
		t.Fatal(err)
	}
	wantMS := want.UnixMilli()
	stmts := []string{
		`INSERT INTO workspaces(id, name, icon_color, owner_id) VALUES ('w1','Home','#000000','u-madam')`,
		`INSERT INTO members(workspace_id, user_id, joined_at) VALUES ('w1','u-madam','` + iso + `')`,
		`INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('c1','w1','general','text',0)`,
		`INSERT INTO messages(id, channel_id, seq, author_id, content, created_at) VALUES ('m1','c1',1,'u-madam','hello','` + iso + `')`,
		`INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at)
			VALUES ('ap1','w1','c1','u-miss','u-madam','s','r','approved','` + iso + `','2026-03-04T05:06:08.001Z'),
			       ('ap2','w1','c1','u-miss','u-madam','s','r','pending','` + iso + `',NULL)`,
		`INSERT INTO jobs(id, title, project, status, requested_by, phase, created_at, updated_at)
			VALUES ('j1','t','p','done','u-madam','done','` + iso + `','2026-03-04T05:06:09.999Z')`,
		`INSERT INTO audit_log(id, workspace_id, actor_id, action, target, detail, outcome, created_at)
			VALUES ('au1','w1','u-madam','x','y','z','allowed','` + iso + `')`,
		`INSERT INTO audit_journal_refs(audit_seq, journal_id, journal_seq, entry_hash, acked_at)
			VALUES ((SELECT seq FROM audit_log WHERE id='au1'), '` + strings.Repeat("j", 32) + `', 1, '` + strings.Repeat("e", 64) + `', 1800000001)`,
		`INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, created_at, expires_at)
			VALUES ('in1','` + strings.Repeat("7", 64) + `','w1','u-madam',0,1800000000,1800086400)`,
	}
	for _, q := range stmts {
		if _, err := raw.Exec(q); err != nil {
			raw.Close()
			t.Fatalf("seeding v2: %v (%s)", err, firstLine(q))
		}
	}
	raw.Close()

	s := open(t, p)
	defer s.Close()
	one := func(q string) (int64, bool) {
		var v sql.NullInt64
		if err := s.w.QueryRow(q).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v.Int64, v.Valid
	}
	check := func(what, q string, want int64) {
		if got, ok := one(q); !ok || got != want {
			t.Errorf("%s = %d (present %v), want %d", what, got, ok, want)
		}
	}
	check("members.joined_at", `SELECT joined_at FROM members WHERE user_id='u-madam'`, wantMS)
	check("messages.created_at", `SELECT created_at FROM messages WHERE id='m1'`, wantMS)
	check("approvals.created_at", `SELECT created_at FROM approvals WHERE id='ap1'`, wantMS)
	check("approvals.decided_at", `SELECT decided_at FROM approvals WHERE id='ap1'`, wantMS+912)
	if _, ok := one(`SELECT decided_at FROM approvals WHERE id='ap2'`); ok {
		t.Error("a NULL decided_at did not stay NULL")
	}
	check("jobs.created_at", `SELECT created_at FROM jobs WHERE id='j1'`, wantMS)
	check("jobs.updated_at", `SELECT updated_at FROM jobs WHERE id='j1'`, wantMS+2910)
	check("audit_log.created_at", `SELECT created_at FROM audit_log WHERE id='au1'`, wantMS)
	check("sessions.created_at", `SELECT created_at FROM sessions`, 1799999000*1000)
	check("sessions.expires_at", `SELECT expires_at FROM sessions`, 1800003000*1000)
	check("credentials.updated_at", `SELECT updated_at FROM credentials`, 1800000000*1000)
	check("host_secrets.created_at", `SELECT created_at FROM host_secrets`, 1799999000*1000)
	check("host_secrets.expires_at", `SELECT expires_at FROM host_secrets`, 1800000900*1000)
	check("invites.expires_at", `SELECT expires_at FROM invites WHERE id='in1'`, 1800086400*1000)
	check("audit_journal_refs.acked_at", `SELECT acked_at FROM audit_journal_refs`, 1800000001*1000)
	check("schema_migrations v2 applied_at", `SELECT applied_at FROM schema_migrations WHERE version=2`, 0)
	var typ string
	if err := s.w.QueryRow(`SELECT typeof(applied_at) FROM schema_migrations WHERE version=3`).Scan(&typ); err != nil || typ != "integer" {
		t.Errorf("schema_migrations.applied_at typeof %q %v", typ, err)
	}
	if v, _ := one(`SELECT applied_at FROM schema_migrations WHERE version=3`); v < 1_000_000_000_000 {
		t.Errorf("migration 3 applied_at = %d, not milliseconds", v)
	}
	// every stored time is an integer now, and the migration's own audit row too
	for _, c := range [][2]string{{"members", "joined_at"}, {"messages", "created_at"}, {"approvals", "created_at"}, {"jobs", "created_at"}, {"audit_log", "created_at"}} {
		var n int
		if err := s.w.QueryRow(`SELECT count(*) FROM ` + c[0] + ` WHERE typeof(` + c[1] + `) <> 'integer'`).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s.%s: %d non-integer values (%v)", c[0], c[1], n, err)
		}
	}
	// the model still sees ISO strings, identical to what version 2 stored
	_ = s.View(func(db *DB) error {
		if m := findMsg(db, "c1", "m1"); m == nil || m.CreatedAt != iso {
			t.Errorf("message ISO round trip: %+v", m)
		}
		return nil
	})
}

// ISO strings written through the store read back identically, milliseconds included.
func TestTimestamps_ISORoundTrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "s.db"))
	iso := "2026-03-04T05:06:07.089Z"
	_ = s.Update(func(db *DB) error {
		db.SeedDemo()
		ch := db.ChannelsOf("g-home")[0]
		db.AddMessage(&model.Message{ID: "m-rt", ChannelID: ch.ID, AuthorID: "u-madam", Content: "x", CreatedAt: iso})
		return nil
	})
	_ = s.View(func(db *DB) error {
		ch := db.ChannelsOf("g-home")[0]
		if m := findMsg(db, ch.ID, "m-rt"); m == nil || m.CreatedAt != iso {
			t.Errorf("round trip: %+v", m)
		}
		return nil
	})
}

// The approvals status CHECK accepts 'expired' and refuses anything unknown.
func TestApprovals_ExpiredStatusAllowed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v2.db")
	raw := buildV2(t, p)
	for _, q := range []string{
		`INSERT INTO workspaces(id, name, icon_color, owner_id) VALUES ('w1','Home','#000000','u-madam')`,
		`INSERT INTO channels(id, workspace_id, name, kind, position) VALUES ('c1','w1','general','text',0)`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()
	s := open(t, p)
	defer s.Close()
	ins := `INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at)
		VALUES (?, 'w1', 'c1', 'u-miss', 'u-madam', 's', 'r', ?, 1, 2)`
	if err := s.Exec(ins, "ap-exp", "expired"); err != nil {
		t.Errorf("status 'expired' refused: %v", err)
	}
	if err := s.Exec(ins, "ap-bad", "bogus"); err == nil {
		t.Error("status 'bogus' accepted")
	}
}

func findMsg(db *DB, channel, id string) *model.Message {
	for _, m := range db.Messages(channel) {
		if m.ID == id {
			return m
		}
	}
	return nil
}
