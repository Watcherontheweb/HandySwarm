package auth

// G7-64 auth coverage tests (written by the lander after the coder's file
// only checked that the package links). They drive the host code functions
// in hostcodes.go directly. Synthetic data only; injected clock, no sleeps.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func g764Store(t *testing.T) store.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(dir, "skein.db"), time.Now)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func g764SetOwner(t *testing.T, st store.Store, minor bool, typ model.AccountType) {
	t.Helper()
	err := st.Update(func(db *store.DB) error {
		if minor {
			g := "guardian-1"
			db.AddUser(&model.User{ID: g, Username: "guardian1", DisplayName: "Guardian One", AccountType: model.Human})
			db.AddUser(&model.User{ID: "owner-1", Username: "owner1", DisplayName: "Owner One", AccountType: typ, IsMinor: true, GuardianID: &g})
			db.SetServerOwner("owner-1")
			return nil
		}
		db.AddUser(&model.User{ID: "owner-1", Username: "owner1", DisplayName: "Owner One", AccountType: typ, IsMinor: minor})
		db.SetServerOwner("owner-1")
		return nil
	})
	if err != nil {
		t.Fatalf("set owner: %v", err)
	}
}

func g764HostAuditCount(t *testing.T, st store.Store, action string) int {
	t.Helper()
	n := 0
	if err := st.View(func(db *store.DB) error {
		for _, a := range db.AuditOf("", 1000) {
			if a.Action == action && a.ActorID == HostActor {
				n++
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	return n
}

func TestG764Auth_IssueBootstrapCodeOnFreshServer(t *testing.T) {
	st := g764Store(t)
	clk := newFakeClock()
	code, exp, err := IssueBootstrapCode(st, clk.Now, BootstrapTTL)
	if err != nil {
		t.Fatalf("IssueBootstrapCode: %v", err)
	}
	if code == "" {
		t.Fatal("empty setup code")
	}
	if !exp.Equal(clk.Now().Add(BootstrapTTL)) {
		t.Fatalf("expiry %v, want %v", exp, clk.Now().Add(BootstrapTTL))
	}
	if n := g764HostAuditCount(t, st, "bootstrap.secret_issued"); n != 1 {
		t.Fatalf("host audit entries = %d, want 1", n)
	}
	code2, _, err := IssueBootstrapCode(st, clk.Now, time.Minute)
	if err != nil || code2 == "" || code2 == code {
		t.Fatalf("second issue: %q %v", code2, err)
	}
}

func TestG764Auth_IssueBootstrapCodeRefusesBadLifetime(t *testing.T) {
	st := g764Store(t)
	clk := newFakeClock()
	for _, ttl := range []time.Duration{0, 59 * time.Second, time.Hour + time.Second, -time.Minute} {
		code, _, err := IssueBootstrapCode(st, clk.Now, ttl)
		if err == nil || code != "" || !strings.Contains(err.Error(), "between 1m and 1h") {
			t.Errorf("ttl %v: code %q err %v", ttl, code, err)
		}
	}
	if n := g764HostAuditCount(t, st, "bootstrap.secret_issued"); n != 0 {
		t.Fatalf("refused issue wrote %d audit entries", n)
	}
}

func TestG764Auth_IssueBootstrapCodeRefusesWhenOwnerExists(t *testing.T) {
	st := g764Store(t)
	g764SetOwner(t, st, false, model.Human)
	code, _, err := IssueBootstrapCode(st, newFakeClock().Now, BootstrapTTL)
	if err == nil || code != "" || !strings.Contains(err.Error(), "already has an owner") {
		t.Fatalf("owner exists: code %q err %v", code, err)
	}
}

func TestG764Auth_StartRecoveryForAdultOwner(t *testing.T) {
	st := g764Store(t)
	g764SetOwner(t, st, false, model.Human)
	clk := newFakeClock()
	code, opens, exp, revoked, err := StartRecovery(st, clk.Now, RecoveryWindow)
	if err != nil {
		t.Fatalf("StartRecovery: %v", err)
	}
	if code == "" {
		t.Fatal("empty recovery code")
	}
	if !opens.Equal(clk.Now()) || !exp.Equal(clk.Now().Add(RecoveryWindow)) {
		t.Fatalf("opens %v expires %v", opens, exp)
	}
	if revoked != 0 {
		t.Fatalf("revoked %d sessions on a server with none", revoked)
	}
	if n := g764HostAuditCount(t, st, "recovery.secret_issued"); n < 1 {
		t.Fatal("recovery start was not audited")
	}
}

func TestG764Auth_StartRecoveryRefusals(t *testing.T) {
	clk := newFakeClock()
	fresh := g764Store(t)
	if _, _, _, _, err := StartRecovery(fresh, clk.Now, RecoveryWindow); err == nil || !strings.Contains(err.Error(), "no owner") {
		t.Errorf("no owner: %v", err)
	}
	owned := g764Store(t)
	g764SetOwner(t, owned, false, model.Human)
	for _, w := range []time.Duration{0, 30 * time.Second, MaxRecoveryWindow + time.Second} {
		if _, _, _, _, err := StartRecovery(owned, clk.Now, w); err == nil || !strings.Contains(err.Error(), "bad recovery window") {
			t.Errorf("window %v: %v", w, err)
		}
	}
}
