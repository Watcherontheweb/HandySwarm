package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fx1Rows adds a populated workspace to the version-2 database buildV2 makes: roles, role permissions, members, member
// roles, channels, an approval that a message and a job both point at, a direct chat, and an audit row with its
// journal reference. Version-2 time columns are TEXT ISO. Synthetic data only.
func fx1Rows() []string {
	const iso = "'2026-01-01T00:00:00.123Z'"
	return []string{
		"INSERT INTO workspaces(id,name,icon_color,owner_id) VALUES('w1','Home','#112233','u-madam')",
		"INSERT INTO roles(id,workspace_id,name,position,scope) VALUES('r1','w1','Admin',0,'any'),('r2','w1','Kid',1,'any')",
		"INSERT INTO role_permissions(role_id,bit) VALUES('r1',1),('r1',2),('r2',3)",
		"INSERT INTO members(workspace_id,user_id,joined_at) VALUES('w1','u-madam'," + iso + "),('w1','u-miss'," + iso + ")",
		"INSERT INTO member_roles(workspace_id,user_id,role_id,ord) VALUES('w1','u-madam','r1',0),('w1','u-miss','r2',0),('w1','u-miss','r1',1)",
		"INSERT INTO channels(id,workspace_id,name,kind,position) VALUES('c1','w1','general','text',0),('c-dm',NULL,'dm','dm',0)",
		"INSERT INTO channel_recipients(channel_id,user_id,ord) VALUES('c-dm','u-madam',0),('c-dm','u-miss',1)",
		"INSERT INTO approvals(id,workspace_id,channel_id,requester_id,approver_id,summary,reason,status,created_at) VALUES('a1','w1','c1','u-miss','u-madam','s','r','pending'," + iso + ")",
		"INSERT INTO jobs(id,title,project,status,requested_by,phase,created_at,updated_at,workspace_id,channel_id,approval_id) VALUES('j1','t','p','awaiting_approval','u-miss','plan'," + iso + "," + iso + ",'w1','c1','a1')",
		"INSERT INTO messages(id,channel_id,seq,author_id,content,created_at,approval_id,job_id) VALUES('m1','c1',1,'u-madam','hi'," + iso + ",NULL,NULL),('m2','c1',2,'u-miss','ask'," + iso + ",'a1','j1')",
		"INSERT INTO audit_log(id,workspace_id,actor_id,action,target,detail,outcome,created_at) VALUES('au1','w1','u-madam','x','y','z','allowed'," + iso + ")",
		"INSERT INTO audit_journal_refs(audit_seq,journal_id,journal_seq,entry_hash,acked_at) VALUES(1,'" + strings.Repeat("j", 32) + "',1,'" + strings.Repeat("e", 64) + "',1800000000)",
	}
}

// fx1Build makes a populated version-2 file from the first n fixture statements.
func fx1Build(t *testing.T, n int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "v2.db")
	raw := buildV2(t, p)
	defer raw.Close()
	rows := fx1Rows()
	for _, q := range rows[:n] {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("fixture: %v (%s)", err, firstLine(q))
		}
	}
	return p
}

func fx1Counts(t *testing.T, db rawQ, tables []string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tb := range tables {
		rows, err := db.Query("SELECT count(*) FROM " + tb)
		if err != nil {
			t.Fatal(err)
		}
		rows.Next()
		var n int
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		out[tb] = n
	}
	return out
}

func fx1FKCheck(t *testing.T, db rawQ) {
	t.Helper()
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fk int
		_ = rows.Scan(&table, &rowid, &parent, &fk)
		t.Errorf("foreign_key_check: a row of %s references a missing %s", table, parent)
	}
}

// A populated version-2 database goes through every later migration with every row. Migration 3 drops and recreates
// members, messages, jobs and approvals; with foreign keys enforced the drop of members ran its ON DELETE CASCADE and
// silently emptied member_roles, and the drop of approvals failed the commit when a message pointed at one. Each
// subtest keeps a different slice of the fixture so a failure names the table pair that broke.
func TestG2FX1_PopulatedV2KeepsEveryRowToLatest(t *testing.T) {
	all := len(fx1Rows())
	cases := []struct {
		name string
		n    int
	}{
		{"members-and-roles-only", 5},
		{"with-channels-and-approval", 8},
		{"with-job-pointing-at-approval", 9},
		{"with-message-pointing-at-approval", 10},
		{"everything", all},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := fx1Build(t, tc.n)
			raw, err := sql.Open("sqlite3", "file:"+p+"?mode=ro")
			if err != nil {
				t.Fatal(err)
			}
			tables := dataTables()
			before := fx1Counts(t, raw, tables)
			digestsBefore := rawDigests(t, raw, []string{"member_roles", "role_permissions", "roles"})
			raw.Close()
			if before["member_roles"] == 0 && tc.n >= 5 {
				t.Fatal("fixture has no member_roles rows")
			}

			s, err := OpenSQLite(p, func() time.Time { return time.Unix(1800000000, 0) })
			if err != nil {
				t.Fatalf("the upgrade of a populated v2 database failed: %v", err)
			}
			if v, _ := s.SchemaVersions(); fmt.Sprint(v) != "[1 2 3 4 5]" {
				t.Errorf("schema_migrations = %v, want [1 2 3 4 5]", v)
			}
			// foreign keys are enforced again afterwards: deleting a workspace that still has children is refused
			if tc.n >= 5 {
				if err := s.Exec("DELETE FROM workspaces WHERE id='w1'"); err == nil {
					t.Error("foreign keys were not switched back on after the upgrade")
				}
			}
			s.Close()

			chk, err := sql.Open("sqlite3", "file:"+p+"?mode=ro")
			if err != nil {
				t.Fatal(err)
			}
			defer chk.Close()
			after := fx1Counts(t, chk, tables)
			for _, tb := range tables {
				if after[tb] != before[tb] {
					t.Errorf("%s: %d rows before, %d after", tb, before[tb], after[tb])
				}
			}
			digestsAfter := rawDigests(t, chk, []string{"member_roles", "role_permissions", "roles"})
			for tb, d := range digestsBefore {
				if digestsAfter[tb] != d {
					t.Errorf("%s changed: %s -> %s", tb, d, digestsAfter[tb])
				}
			}
			fx1FKCheck(t, chk)
			if tc.n >= 10 {
				var ap, job sql.NullString
				if err := chk.QueryRow("SELECT approval_id, job_id FROM messages WHERE id='m2'").Scan(&ap, &job); err != nil || ap.String != "a1" || job.String != "j1" {
					t.Errorf("the message lost its approval or job link: %v %v %v", ap, job, err)
				}
			}
			if tc.n >= all {
				var n int
				_ = chk.QueryRow("SELECT count(*) FROM audit_log").Scan(&n)
				if n != 2 { // the fixture row and the migration's own record
					t.Errorf("audit_log has %d rows, want 2", n)
				}
				var ms int64
				_ = chk.QueryRow("SELECT joined_at FROM members WHERE user_id='u-madam'").Scan(&ms)
				if want := time.Date(2026, 1, 1, 0, 0, 0, 123e6, time.UTC).UnixMilli(); ms != want {
					t.Errorf("joined_at = %d, want %d", ms, want)
				}
			}
		})
	}
}

// A row whose parent is missing makes the upgrade fail before commit: the database stays at version 2 with every row
// it had, and foreign keys are enforced again on the next open.
func TestG2FX1_OrphanRowAbortsTheUpgradeAndRollsBack(t *testing.T) {
	p := fx1Build(t, len(fx1Rows()))
	raw, err := sql.Open("sqlite3", "file:"+p+"?_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("INSERT INTO messages(id,channel_id,seq,author_id,content,created_at) VALUES('m-orphan','c1',3,'u-ghost','x','2026-01-01T00:00:00.000Z')"); err != nil {
		t.Fatalf("setting up the orphan: %v", err)
	}
	before := fx1Counts(t, raw, dataTables())
	raw.Close()

	if s, err := OpenSQLite(p, time.Now); err == nil {
		s.Close()
		t.Fatal("a database with an orphan row was upgraded")
	} else if !strings.Contains(err.Error(), "foreign key") {
		t.Errorf("error does not say why: %v", err)
	}
	chk, err := sql.Open("sqlite3", "file:"+p+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer chk.Close()
	var v int
	_ = chk.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&v)
	if v != 2 {
		t.Errorf("ledger is at %d after the refused upgrade, want 2", v)
	}
	after := fx1Counts(t, chk, dataTables())
	for tb, n := range before {
		if after[tb] != n {
			t.Errorf("%s: %d rows before, %d after a refused upgrade", tb, n, after[tb])
		}
	}
}

// Migration 3 counts the rows of every table before and after it runs, so a runner that stops switching foreign keys
// off (the cause of both failures above) aborts the upgrade with the table named instead of dropping rows quietly.
func TestG2FX1_RowCountGuardNamesTheTableThatLostRows(t *testing.T) {
	s := NewMemory(nil)
	defer s.Close()
	for _, q := range sampleRows() {
		if err := s.Exec(q); err != nil {
			t.Fatalf("%v (%s)", err, firstLine(q))
		}
	}
	a, err := countTables(s.w, migrateV3Tables)
	if err != nil {
		t.Fatal(err)
	}
	if a["member_roles"] != 2 || a["members"] != 2 {
		t.Fatalf("counts = %v", a)
	}
	b, _ := countTables(s.w, migrateV3Tables)
	if err := compareCounts(a, b); err != nil {
		t.Fatalf("identical counts differ: %v", err)
	}
	if err := s.Exec("DELETE FROM member_roles WHERE user_id = 'agent-1'"); err != nil {
		t.Fatal(err)
	}
	c, _ := countTables(s.w, migrateV3Tables)
	if err := compareCounts(a, c); err == nil || !strings.Contains(err.Error(), "member_roles") || !strings.Contains(err.Error(), "2") {
		t.Errorf("a lost row went unnoticed: %v", err)
	}
	for _, tb := range []string{"members", "member_roles", "messages", "jobs", "approvals", "audit_log", "audit_journal_refs", "host_secrets"} {
		found := false
		for _, x := range migrateV3Tables {
			found = found || x == tb
		}
		if !found {
			t.Errorf("%s is not covered by the migration 3 row count", tb)
		}
	}
}
