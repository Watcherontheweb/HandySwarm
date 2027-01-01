package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func setupCode(t *testing.T, st store.Store, now func() time.Time) string {
	t.Helper()
	code, _, err := auth.IssueBootstrapCode(st, now, auth.BootstrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func bootstrapBody(code, user string) map[string]string {
	return map[string]string{"setup_code": code, "username": user, "display_name": "Owner", "password": testPW, "workspace_name": "Household"}
}

// Owner setup needs a host-minted setup code: no code, a wrong code, a superseded or expired code all fail; the
// right code creates the owner, the first workspace and the server-owner record in one transaction, once.
func TestBootstrap_NeedsHostSetupCode(t *testing.T) {
	path := t.TempDir() + "/empty.db"
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	st := openDB(t, path)
	e := newEnvOn(t, st, path, func(o *Options) { o.Now = clock })
	if p := e.probe(""); !p.NeedsBootstrap || p.UserID != nil || p.Recovery != nil {
		t.Fatalf("probe on empty server = %+v", p)
	}
	// no code minted yet: refused before any account work, from any address (there is no loopback rule any more)
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody("", "owner"), reqOpt{}), 403, "bootstrap-owner")
	old := setupCode(t, st, clock)
	code := setupCode(t, st, clock) // supersedes the first
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody(old, "owner"), reqOpt{}), 403, "wrong or expired")
	short := bootstrapBody(code, "owner")
	short["password"] = "short"
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", short, reqOpt{}), 400, "")
	// expiry
	mu.Lock()
	now = now.Add(auth.BootstrapTTL + time.Second)
	mu.Unlock()
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody(code, "owner"), reqOpt{}), 403, "wrong or expired")
	code = setupCode(t, st, clock)
	r := e.do("POST", "/api/auth/bootstrap", bootstrapBody(code, "owner"), reqOpt{})
	wantStatus(t, r, 200, "")
	c := cookieOf(t, r)
	ready := readyAs(e, c)
	if len(ready.Guilds) != 1 || ready.Guilds[0].Name != "Household" || ready.Guilds[0].OwnerID != ready.UserID {
		t.Fatalf("bootstrap world = %+v", ready.Guilds)
	}
	if !hasAudit(auditOf(e, c, ready.Guilds[0].ID), "account.bootstrap", "allowed", "") {
		t.Fatal("bootstrap not audited")
	}
	_ = st.View(func(db *store.DB) error {
		if db.ServerOwner() != ready.UserID {
			t.Errorf("server owner = %q", db.ServerOwner())
		}
		if db.LiveHostSecret(store.PurposeBootstrap) != nil {
			t.Error("setup code still live after use")
		}
		if a := db.AuditOf("", 50); !hasAudit(a, "bootstrap.secret_used", "allowed", "") || !hasAudit(a, "bootstrap.secret_failed", "blocked", "") {
			t.Errorf("server-level audit: %+v", a)
		}
		return nil
	})
	// the used code cannot be replayed, and no new code can be minted once an owner exists
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody(code, "intruder"), reqOpt{}), 409, "already set up")
	if _, _, err := auth.IssueBootstrapCode(st, clock, auth.BootstrapTTL); err == nil {
		t.Fatal("setup code minted after bootstrap")
	}
	e.loginAs("owner", testPW)
}

// Wrong codes never destroy a live setup code: they only raise the audited counter, and the real code still works.
func TestBootstrap_WrongCodesNeverBurnTheCode(t *testing.T) {
	path := t.TempDir() + "/empty.db"
	st := openDB(t, path)
	e := newEnvOn(t, st, path, nil)
	code := setupCode(t, st, time.Now)
	for i := 0; i < 7; i++ {
		wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody("wrong-"+code[:8], "owner"), reqOpt{}), 403, "")
	}
	_ = st.View(func(db *store.DB) error {
		live := db.LiveHostSecret(store.PurposeBootstrap)
		if live == nil || live.FailedAttempts != 7 {
			t.Fatalf("live code after 7 wrong tries: %+v", live)
		}
		return nil
	})
	wantStatus(t, e.do("POST", "/api/auth/bootstrap", bootstrapBody(code, "owner"), reqOpt{}), 200, "")
}

// Only one bootstrap can win, even racing with one valid code.
func TestBootstrap_ConcurrentOnlyOneWins(t *testing.T) {
	path := t.TempDir() + "/race.db"
	st := openDB(t, path)
	f := newEnvOn(t, st, path, nil)
	code := setupCode(t, st, time.Now)
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = f.do("POST", "/api/auth/bootstrap", bootstrapBody(code, "owner-"+string(rune('a'+i))), reqOpt{}).status
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, c := range codes {
		if c == 200 {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent bootstrap: %v", codes)
	}
}

// Break-glass recovery: the host command revokes every session (open sockets close), adults (not minors) see the
// pending recovery, permission changes are locked, the code works at once (no cooling-off), wrong codes are refused,
// and the right code resets the owner's password, signs everyone out again and is audited in every workspace.
func TestRecovery_BannerLockAndReset(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.SessionCheck = 20 * time.Millisecond })
	madam := e.login("u-madam")
	ws, _, err := e.dial(madam, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()

	code, opens, _, revoked, err := auth.StartRecovery(e.db, time.Now, 15*time.Minute)
	if err != nil || revoked == 0 {
		t.Fatalf("start: %v revoked=%d", err, revoked)
	}
	if time.Since(opens) > time.Minute {
		t.Fatalf("recovery code does not open at once: opens %s ago", time.Since(opens))
	}
	// the open socket notices the revoked session
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("socket stayed open after the host revoked every session")
			}
			break
		}
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: madam}), 401, "")

	// visible to signed-out browsers and adults, not to minors
	if p := e.probe(""); p.Recovery == nil || !p.Recovery.Pending {
		t.Fatalf("signed-out probe: %+v", p)
	}
	madam = e.login("u-madam")
	if p := e.probe(madam); p.Recovery == nil || p.Recovery.OpensAt == "" {
		t.Fatal("adult does not see the pending recovery")
	}
	if p := e.probe(e.login("u-miss")); p.Recovery != nil {
		t.Fatal("a minor sees the recovery banner")
	}
	if !hasAudit(auditOf(e, e.login("u-owner"), "g-home"), "recovery.secret_issued", "allowed", "") {
		t.Fatal("recovery start not in the workspace audit log")
	}
	// permission changes are locked and the refusal is audited
	owner0 := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", map[string]any{}, reqOpt{cookie: owner0}), 423, "recovery is pending")
	wantStatus(t, e.do("POST", "/api/guilds/g-home/templates/family/apply", map[string]any{}, reqOpt{cookie: owner0}), 423, "")
	owner := e.login("u-owner")
	if !hasAudit(auditOf(e, owner, "g-home"), "invite.create", "blocked", "recovery is pending") {
		t.Fatal("locked change not audited")
	}

	// the cancel route is gone: a pending recovery simply works until used or its window ends
	wantStatus(t, e.do("POST", "/api/auth/recover/cancel", map[string]any{}, reqOpt{cookie: madam}), 404, "")

	// the code works at once: a wrong code is refused, the right one resets the password without any waiting
	body := map[string]string{"recovery_code": code, "password": "a brand new owner passphrase"}
	wantStatus(t, e.do("POST", "/api/auth/recover", map[string]string{"recovery_code": "nope", "password": body["password"]}, reqOpt{}), 403, "")
	r := e.do("POST", "/api/auth/recover", body, reqOpt{})
	wantStatus(t, r, 200, "")
	ownerCookie := cookieOf(t, r)
	if p := e.probe(ownerCookie); p.UserID == nil || *p.UserID != "u-owner" || p.Recovery != nil {
		t.Fatalf("after recovery: %+v", p)
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: owner}), 401, "") // everyone else signed out again
	wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": testPW}, reqOpt{}), 401, "")
	e.loginAs("owner", body["password"])
	wantStatus(t, e.do("POST", "/api/auth/recover", body, reqOpt{}), 400, "No owner recovery") // single use
	if !hasAudit(auditOf(e, ownerCookie, "g-skein"), "recovery.secret_used", "allowed", "") {
		t.Fatal("recovery completion not audited")
	}
	wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", map[string]any{}, reqOpt{cookie: ownerCookie}), 200, "") // unlocked
}

// The cancel route is gone (404): there is no cancel window any more.
func TestRecovery_NoCancelRoute(t *testing.T) {
	e := newEnv(t, nil)
	if _, _, _, _, err := auth.StartRecovery(e.db, time.Now, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.do("POST", "/api/auth/recover/cancel", map[string]any{}, reqOpt{cookie: e.login("u-madam")}), 404, "")
}

// Recovery never creates an account and refuses when the recorded owner is not an adult person.
func TestRecovery_RequiresAdultOwner(t *testing.T) {
	st := store.NewMemory(time.Now)
	defer st.Close()
	if _, _, _, _, err := auth.StartRecovery(st, time.Now, time.Minute); err == nil || !strings.Contains(err.Error(), "no owner") {
		t.Fatalf("recovery without an owner: %v", err)
	}
	_ = st.Update(func(db *store.DB) error { db.SeedDemo(); return nil })
	if err := st.Update(func(db *store.DB) error {
		db.IssueHostSecret(store.PurposeRecovery, strings.Repeat("a", 64), "u-miss", db.Now(), db.Now().Add(time.Minute))
		return nil
	}); err == nil {
		t.Fatal("a recovery secret targeting a minor was stored")
	}
	_ = model.Human
}

// The window is bounded: 1 minute to MaxRecoveryWindow, and the code opens at once within it.
func TestRecovery_WindowBounds(t *testing.T) {
	st := store.NewMemory(time.Now)
	defer st.Close()
	_ = st.Update(func(db *store.DB) error { db.SeedDemo(); return nil })
	for _, bad := range []time.Duration{0, time.Second, time.Minute - time.Nanosecond, auth.MaxRecoveryWindow + time.Second} {
		if _, _, _, _, err := auth.StartRecovery(st, time.Now, bad); err == nil {
			t.Fatalf("window %s accepted", bad)
		}
	}
	_, opens, expires, _, err := auth.StartRecovery(st, time.Now, time.Minute)
	if err != nil {
		t.Fatalf("1m window refused: %v", err)
	}
	if !opens.Equal(expires.Add(-time.Minute)) {
		t.Fatalf("window not honoured: %s %s", opens, expires)
	}
}

// Wrong recovery codes are refused and counted, but never destroy the live code: the real one still works, at once.
func TestRecovery_WrongCodesNeverBurn(t *testing.T) {
	e := newEnv(t, nil)
	code, _, _, _, err := auth.StartRecovery(e.db, time.Now, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		wantStatus(t, e.do("POST", "/api/auth/recover", map[string]string{"recovery_code": "guess", "password": "a brand new owner passphrase"}, reqOpt{}), 403, "")
	}
	_ = e.db.View(func(db *store.DB) error {
		if r := db.PendingRecovery(); r == nil || r.FailedAttempts != 7 {
			t.Fatalf("live code after 7 wrong tries: %+v", r)
		}
		return nil
	})
	wantStatus(t, e.do("POST", "/api/auth/recover", map[string]string{"recovery_code": code, "password": "a brand new owner passphrase"}, reqOpt{}), 200, "")
}
