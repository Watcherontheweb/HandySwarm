package store

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
)

func mirrorNow() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }

// mirrorFixture is the demo household plus the id of a person who owns the
// server and a channel the agent can post in.
func mirrorFixture(t *testing.T) (*SQLite, string, string) {
	t.Helper()
	s := NewDemoMemory(mirrorNow)
	var owner, channel string
	if err := s.View(func(db *DB) error {
		owner = db.ServerOwner()
		return db.tx.QueryRow("SELECT id FROM channels WHERE kind <> 'category' ORDER BY id LIMIT 1").Scan(&channel)
	}); err != nil {
		t.Fatal(err)
	}
	if owner == "" || channel == "" {
		t.Fatalf("fixture: owner %q channel %q", owner, channel)
	}
	return s, owner, channel
}

func agentBatch(owner string) FeedBatch {
	return FeedBatch{
		Principals: []MirrorPrincipal{
			{ID: owner, AccountType: "human", DisplayName: "Owner Person", Rank: "owner", Status: "active"},
			{ID: "agent-node-1", AccountType: "agent", DisplayName: "Node Agent", Rank: "agent", Status: "active"},
		},
		Devices:       []MirrorDevice{{NodeID: "node-aa", Tier: "personal", Status: "active"}},
		ServerOwnerID: owner,
	}
}

func messageBy(s *SQLite, channel, author string, pos uint64) error {
	return s.Update(func(db *DB) error {
		if err := db.RequireMirrorAt(pos); err != nil {
			return err
		}
		db.AddMessage(&model.Message{ID: db.ID("m"), ChannelID: channel, AuthorID: author, Content: "hello", CreatedAt: db.NowISO()})
		return nil
	})
}

func countMessagesBy(t *testing.T, s *SQLite, author string) int {
	t.Helper()
	var n int
	if err := s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT count(*) FROM messages WHERE author_id = ?", author).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func setALedger(t *testing.T, s *SQLite) {
	t.Helper()
	if err := s.WithApplyLock(func(db *DB) error { return db.SetAuthorityMode(AuthoritySetA, AuthorityLedger) }); err != nil {
		t.Fatal(err)
	}
}

func TestG2Mirror_ApplyThenMessageInsertSucceeds(t *testing.T) {
	s, owner, channel := mirrorFixture(t)
	setALedger(t, s)
	m := NewMirror(s)
	if err := m.Apply(agentBatch(owner), 7); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if m.MirrorPos() != 7 {
		t.Fatalf("mirror_pos %d", m.MirrorPos())
	}
	var typ, ownerID, name, status string
	if err := s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT account_type, owner_id, display_name, status FROM users WHERE id = 'agent-node-1'").Scan(&typ, &ownerID, &name, &status)
	}); err != nil {
		t.Fatalf("agent not mirrored: %v", err)
	}
	if typ != "agent" || ownerID != owner || name != "Node Agent" || status != "active" {
		t.Fatalf("agent row: %s %s %s %s", typ, ownerID, name, status)
	}
	var tier string
	if err := s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT tier FROM devices WHERE node_id = 'node-aa'").Scan(&tier)
	}); err != nil || tier != "personal" {
		t.Fatalf("device row: %q %v", tier, err)
	}
	if err := messageBy(s, channel, "agent-node-1", 7); err != nil {
		t.Fatalf("message by the mirrored agent: %v", err)
	}
	if countMessagesBy(t, s, "agent-node-1") != 1 {
		t.Fatal("message not stored")
	}
}

func TestG2Mirror_BehindRefusesAndLeavesTableUnchanged(t *testing.T) {
	s, owner, channel := mirrorFixture(t)
	setALedger(t, s)
	m := NewMirror(s)
	if err := m.Apply(FeedBatch{Principals: agentBatch(owner).Principals[:1], ServerOwnerID: owner}, 3); err != nil {
		t.Fatal(err)
	}
	// The node created the agent at position 5; the mirror is at 3.
	err := messageBy(s, channel, "agent-node-1", 5)
	if !errors.Is(err, ErrMirrorBehind) {
		t.Fatalf("got %v, want ErrMirrorBehind", err)
	}
	if countMessagesBy(t, s, "agent-node-1") != 0 {
		t.Fatal("a message was stored while the mirror was behind")
	}
	if err := s.RequireMirrorAt(5); !errors.Is(err, ErrMirrorBehind) {
		t.Fatalf("store-level check: %v", err)
	}
	if err := m.Apply(agentBatch(owner), 5); err != nil {
		t.Fatal(err)
	}
	if err := messageBy(s, channel, "agent-node-1", 5); err != nil {
		t.Fatalf("after catching up: %v", err)
	}
}

func TestG2Mirror_WriteOutsideLockFails(t *testing.T) {
	s, owner, _ := mirrorFixture(t)
	setALedger(t, s)
	if err := NewMirror(s).Apply(agentBatch(owner), 1); err != nil {
		t.Fatal(err)
	}
	err := s.Update(func(db *DB) error {
		_, err := db.tx.Exec("UPDATE users SET display_name = 'Changed' WHERE id = 'agent-node-1'")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("mirror write outside the lock: %v", err)
	}
	err = s.Update(func(db *DB) error {
		_, err := db.tx.Exec("INSERT INTO devices(node_id, tier, status) VALUES ('node-zz','shared','active')")
		return err
	})
	if err == nil {
		t.Fatal("device write outside the lock succeeded")
	}
}

func TestG2Mirror_NoCredentialOrCodeColumns(t *testing.T) {
	s, _, _ := mirrorFixture(t)
	for _, table := range []string{"users", "server_owner", "devices"} {
		var cols []string
		if err := s.View(func(db *DB) error {
			rows, err := db.tx.Query("SELECT name FROM pragma_table_info(?)", table)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c string
				if err := rows.Scan(&c); err != nil {
					return err
				}
				cols = append(cols, c)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		if len(cols) == 0 {
			t.Fatalf("%s has no columns", table)
		}
		for _, c := range cols {
			for _, bad := range []string{"cred", "pass", "hash", "secret", "code", "key", "pub", "token", "sign", "invite"} {
				if strings.Contains(strings.ToLower(c), bad) {
					t.Fatalf("mirror table %s has column %s", table, c)
				}
			}
		}
	}
	// The batch types carry no such field either.
	for _, v := range []any{MirrorPrincipal{}, MirrorDevice{}, FeedBatch{}} {
		if err := noSecretFields(v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestG2Mirror_ApplyIsIdempotent(t *testing.T) {
	s, owner, _ := mirrorFixture(t)
	setALedger(t, s)
	m := NewMirror(s)
	snap := func() string {
		var out strings.Builder
		_ = s.View(func(db *DB) error {
			for _, q := range []string{
				"SELECT group_concat(id||':'||account_type||':'||display_name||':'||status||':'||ifnull(owner_id,''), ',') FROM (SELECT * FROM users ORDER BY id)",
				"SELECT group_concat(node_id||':'||tier||':'||status, ',') FROM (SELECT * FROM devices ORDER BY node_id)",
				"SELECT user_id FROM server_owner",
				"SELECT value FROM meta WHERE key = 'mirror_pos'",
			} {
				var v *string
				_ = db.tx.QueryRow(q).Scan(&v)
				if v != nil {
					out.WriteString(*v)
				}
				out.WriteString("|")
			}
			return nil
		})
		return out.String()
	}
	if err := m.Apply(agentBatch(owner), 4); err != nil {
		t.Fatal(err)
	}
	first := snap()
	if err := m.Apply(agentBatch(owner), 4); err != nil {
		t.Fatalf("repeated batch: %v", err)
	}
	if snap() != first {
		t.Fatal("a repeated batch changed the mirror")
	}
	// An older position never moves the mirror back.
	if err := m.Apply(agentBatch(owner), 2); !errors.Is(err, ErrMirrorBackwards) {
		t.Fatalf("older batch: %v", err)
	}
	if m.MirrorPos() != 4 {
		t.Fatal("mirror moved back")
	}
}

func TestG2Mirror_RefusesBadBatchesWholly(t *testing.T) {
	s, owner, _ := mirrorFixture(t)
	setALedger(t, s)
	m := NewMirror(s)
	cases := map[string]FeedBatch{
		"agent without server owner": {Principals: []MirrorPrincipal{{ID: "agent-x", AccountType: "agent", DisplayName: "X", Status: "active"}}},
		"unknown account type":       {Principals: []MirrorPrincipal{{ID: "p-x", AccountType: "robot", DisplayName: "X", Status: "active"}}, ServerOwnerID: owner},
		"empty id":                   {Principals: []MirrorPrincipal{{ID: "", AccountType: "human", DisplayName: "X", Status: "active"}}, ServerOwnerID: owner},
		"type change":                {Principals: []MirrorPrincipal{{ID: owner, AccountType: "agent", DisplayName: "X", Status: "active"}}, ServerOwnerID: owner},
		"device without id":          {Devices: []MirrorDevice{{Tier: "shared", Status: "active"}}, ServerOwnerID: owner},
	}
	for name, b := range cases {
		if err := m.Apply(b, 9); err == nil {
			t.Fatalf("%s: applied", name)
		}
		if m.MirrorPos() != 0 {
			t.Fatalf("%s: position moved", name)
		}
	}
}

func TestG2Mirror_PrincipalsNeverDeleted(t *testing.T) {
	s, owner, _ := mirrorFixture(t)
	m := NewMirror(s)
	if err := m.Apply(agentBatch(owner), 1); err != nil {
		t.Fatal(err)
	}
	b := agentBatch(owner)
	b.Principals = b.Principals[:1]
	b.Devices = nil
	if err := m.Apply(b, 2); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT count(*) FROM users WHERE id = 'agent-node-1'").Scan(&n)
	})
	if n != 1 {
		t.Fatal("a principal missing from a batch was deleted")
	}
	rev := agentBatch(owner)
	rev.Principals[1].Status = "revoked"
	if err := m.Apply(rev, 3); err != nil {
		t.Fatal(err)
	}
	var st string
	_ = s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT status FROM users WHERE id = 'agent-node-1'").Scan(&st)
	})
	if st != "revoked" {
		t.Fatalf("status %q", st)
	}
}

func noSecretFields(v any) error {
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		name := strings.ToLower(rt.Field(i).Name)
		for _, bad := range []string{"cred", "pass", "hash", "secret", "code", "key", "pub", "token", "sign", "invite"} {
			if strings.Contains(name, bad) {
				return fmt.Errorf("%s has field %s", rt.Name(), rt.Field(i).Name)
			}
		}
	}
	return nil
}
