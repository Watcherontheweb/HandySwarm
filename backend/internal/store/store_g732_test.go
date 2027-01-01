package store

import (
	"path/filepath"
	"testing"
	"time"
)

func g732Open(t *testing.T) *SQLite {
	t.Helper()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "g732.db"), func() time.Time { return time.Unix(1700000000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func g732Update(t *testing.T, st *SQLite, f func(db *DB)) {
	t.Helper()
	if err := st.Update(func(db *DB) error { f(db); return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestG732_Helpers(t *testing.T) {
	if msOrNull(time.Time{}) != nil {
		t.Fatal("msOrNull of the zero time must be NULL")
	}
	if got := msOrNull(time.UnixMilli(1700000000123)); got != int64(1700000000123) {
		t.Fatalf("msOrNull = %#v", got)
	}
	if b2i(true) != 1 || b2i(false) != 0 {
		t.Fatal("b2i")
	}
	if nullIfEmpty("") != nil || nullIfEmpty("a") != "a" {
		t.Fatal("nullIfEmpty")
	}
	if p := ptr("x"); p == nil || *p != "x" {
		t.Fatal("ptr")
	}
	if itoa36(0) != "0" || itoa36(35) != "z" || itoa36(36) != "10" {
		t.Fatalf("itoa36: %q %q %q", itoa36(0), itoa36(35), itoa36(36))
	}
}

func TestG732_BootstrapAndLookups(t *testing.T) {
	st := g732Open(t)
	g732Update(t, st, func(db *DB) {
		if n := db.HumanCount(); n != 0 {
			t.Fatalf("fresh store has %d humans", n)
		}
		u, g := db.Bootstrap("owner", "Owner One", "$argon2id$synthetic-1", "Home")
		if u == nil || g == nil || u.Username != "owner" || g.OwnerID != u.ID {
			t.Fatalf("bootstrap = %+v %+v", u, g)
		}
		if db.HumanCount() != 1 {
			t.Fatalf("after bootstrap humans = %d", db.HumanCount())
		}
		if got := db.UserByUsername("owner"); got == nil || got.ID != u.ID {
			t.Fatalf("UserByUsername = %+v", got)
		}
		if db.UserByUsername("nobody") != nil {
			t.Fatal("UserByUsername found a missing user")
		}
		c := db.Credential(u.ID)
		if c == nil || c.Hash != "$argon2id$synthetic-1" {
			t.Fatalf("credential = %+v", c)
		}
		if db.Credential("u-missing") != nil {
			t.Fatal("credential for a missing user")
		}
	})
}

func TestG732_Sessions(t *testing.T) {
	st := g732Open(t)
	base := time.UnixMilli(1700000000000)
	g732Update(t, st, func(db *DB) {
		u, _ := db.Bootstrap("owner", "Owner One", "$argon2id$synthetic-1", "Home")
		db.PutSession(&Session{IDHash: "5e55b00000000000000000000000000000000000000000000000000000000000", UserID: u.ID, CreatedAt: base, ExpiresAt: base.Add(time.Hour), DeviceID: "device-1", SharedDevice: true, LastSeenAt: base, IdleExpiresAt: base.Add(time.Minute), SessionPubKey: "pk", ClientPeerID: "peer"})
		db.PutSession(&Session{IDHash: "5e55a00000000000000000000000000000000000000000000000000000000000", UserID: u.ID, CreatedAt: base, ExpiresAt: base.Add(2 * time.Hour)})
		got := db.Session("5e55b00000000000000000000000000000000000000000000000000000000000")
		if got == nil || got.AuthMethod != "password" || got.DeviceID != "device-1" || !got.SharedDevice || got.SessionPubKey != "pk" || got.ClientPeerID != "peer" || got.LastSeenAt.UnixMilli() != base.UnixMilli() || got.IdleExpiresAt.IsZero() {
			t.Fatalf("session s-b = %+v", got)
		}
		if bare := db.Session("5e55a00000000000000000000000000000000000000000000000000000000000"); bare == nil || bare.DeviceID != "" || !bare.LastSeenAt.IsZero() || !bare.IdleExpiresAt.IsZero() {
			t.Fatalf("session s-a = %+v", bare)
		}
		if db.Session("5e55ff0000000000000000000000000000000000000000000000000000000000") != nil {
			t.Fatal("missing session found")
		}
		if ids := db.SessionsOf(u.ID); len(ids) != 2 || ids[0] != "5e55a00000000000000000000000000000000000000000000000000000000000" || ids[1] != "5e55b00000000000000000000000000000000000000000000000000000000000" {
			t.Fatalf("SessionsOf = %v", ids)
		}
		if db.DeleteSession("5e55ff0000000000000000000000000000000000000000000000000000000000") {
			t.Fatal("deleting a missing session reported true")
		}
		if !db.DeleteSession("5e55a00000000000000000000000000000000000000000000000000000000000") || db.Session("5e55a00000000000000000000000000000000000000000000000000000000000") != nil {
			t.Fatal("DeleteSession did not remove s-a")
		}
		db.PutSession(&Session{IDHash: "5e55c00000000000000000000000000000000000000000000000000000000000", UserID: u.ID, CreatedAt: base, ExpiresAt: base.Add(30 * time.Minute)})
		if n := db.PruneSessions(base.Add(45 * time.Minute)); n != 1 {
			t.Fatalf("PruneSessions removed %d, want 1", n)
		}
		if n := db.RevokeAllSessions(); n != 1 {
			t.Fatalf("RevokeAllSessions removed %d, want 1", n)
		}
		if len(db.SessionsOf(u.ID)) != 0 {
			t.Fatal("sessions remain after revoke all")
		}
	})
}

func TestG732_InvitesAndEnroll(t *testing.T) {
	st := g732Open(t)
	base := time.UnixMilli(1700000000000)
	g732Update(t, st, func(db *DB) {
		owner, g := db.Bootstrap("owner", "Owner One", "$argon2id$synthetic-1", "Home")
		db.AddInvite(&Invite{ID: "inv-1", TokenHash: "7a10000000000000000000000000000000000000000000000000000000000000", GuildID: g.ID, CreatedBy: owner.ID, CreatedAt: base, ExpiresAt: base.Add(time.Hour)})
		inv := db.InviteByHash("7a10000000000000000000000000000000000000000000000000000000000000")
		if inv == nil || inv.ID != "inv-1" || inv.Minor || inv.ConsumedAt != nil {
			t.Fatalf("invite = %+v", inv)
		}
		if db.InviteByHash("7aff000000000000000000000000000000000000000000000000000000000000") != nil {
			t.Fatal("missing invite found")
		}
		u, m := db.Enroll(inv, "adult", "Adult One", "$argon2id$synthetic-2")
		if u == nil || m == nil || u.IsMinor || m.GuildID != g.ID || len(m.Roles) != 1 {
			t.Fatalf("enroll = %+v %+v", u, m)
		}
		if again := db.InviteByHash("7a10000000000000000000000000000000000000000000000000000000000000"); again == nil || again.ConsumedAt == nil || again.ConsumedBy != u.ID {
			t.Fatalf("invite after enroll = %+v", again)
		}
		db.AddInvite(&Invite{ID: "inv-2", TokenHash: "7a20000000000000000000000000000000000000000000000000000000000000", GuildID: g.ID, CreatedBy: owner.ID, Minor: true, GuardianID: owner.ID, CreatedAt: base, ExpiresAt: base.Add(time.Hour)})
		mu, mm := db.Enroll(db.InviteByHash("7a20000000000000000000000000000000000000000000000000000000000000"), "minor", "Minor One", "$argon2id$synthetic-3")
		if mu == nil || !mu.IsMinor || mu.GuardianID == nil || *mu.GuardianID != owner.ID || len(mm.Roles) != 1 || mm.Roles[0] == m.Roles[0] {
			t.Fatalf("minor enroll = %+v %+v", mu, mm)
		}
		if db.HumanCount() != 3 {
			t.Fatalf("humans = %d, want 3", db.HumanCount())
		}
	})
}
