package server

import (
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

type probe struct {
	UserID         *string `json:"user_id"`
	NeedsBootstrap bool    `json:"needs_bootstrap"`
	DevLogin       bool    `json:"dev_login"`
	Recovery       *struct {
		Pending   bool   `json:"pending"`
		OpensAt   string `json:"opens_at"`
		ExpiresAt string `json:"expires_at"`
	} `json:"recovery"`
}

func (e *env) probe(cookie string) probe {
	var p probe
	r := e.do("GET", "/api/auth/session", nil, reqOpt{cookie: cookie})
	wantStatus(e.t, r, 200, "")
	r.json(e.t, &p)
	return p
}

func auditOf(e *env, cookie, gid string) []model.AuditEntry {
	var log []model.AuditEntry
	r := e.do("GET", "/api/guilds/"+gid+"/audit-log", nil, reqOpt{cookie: cookie})
	wantStatus(e.t, r, 200, "")
	r.json(e.t, &log)
	return log
}

func meOf(r model.ReadyPayload) model.User {
	for _, u := range r.Users {
		if u.ID == r.UserID {
			return u
		}
	}
	return model.User{}
}

func hasAudit(log []model.AuditEntry, action, outcome, detailPart string) bool {
	for _, a := range log {
		if a.Action == action && a.Outcome == outcome && strings.Contains(a.Detail+" "+a.Target, detailPart) {
			return true
		}
	}
	return false
}

func TestLogin_PasswordSuccessAndUniformFailure(t *testing.T) {
	e := newEnv(t, nil)
	c := e.loginAs("owner", testPW)
	if p := e.probe(c); p.UserID == nil || *p.UserID != "u-owner" || p.NeedsBootstrap || p.DevLogin {
		t.Fatalf("probe = %+v", p)
	}
	wrong := e.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": testPW + "x"}, reqOpt{})
	unknown := e.do("POST", "/api/auth/login", map[string]string{"username": "nobody-here", "password": testPW}, reqOpt{})
	wantStatus(t, wrong, 401, "Invalid username or password")
	wantStatus(t, unknown, 401, "Invalid username or password") // same answer: no account enumeration
	if wrong.header.Get("Set-Cookie") != "" {
		t.Fatal("failed login set a cookie")
	}
	// usernames are case-insensitive on input; passwords are not
	e.loginAs("  Owner ", testPW)
	wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": strings.ToUpper(testPW)}, reqOpt{}), 401, "")
}

func TestLogin_RotatesSession(t *testing.T) {
	e := newEnv(t, nil)
	old := e.login("u-owner")
	r := e.do("POST", "/api/auth/login", map[string]string{"username": "madam", "password": testPW}, reqOpt{cookie: old})
	wantStatus(t, r, 200, "")
	nc := cookieOf(t, r)
	if nc == old {
		t.Fatal("token not rotated")
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: old}), 401, "")
	if p := e.probe(nc); p.UserID == nil || *p.UserID != "u-madam" {
		t.Fatalf("probe = %+v", p)
	}
}

func TestLogin_AgentsCanNeverSignIn(t *testing.T) {
	e := newEnv(t, nil)
	for _, a := range []string{"aide", "coordinator", "homework-helper"} {
		wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": a, "password": testPW}, reqOpt{}), 401, "Invalid username or password")
	}
	// even a credential row smuggled in for an agent is refused by the schema
	h, _ := auth.Hash(testPW, testArgon)
	if err := e.db.Exec(`INSERT INTO credentials(user_id, hash, updated_at) VALUES ('a-aide', ?, 0)`, h); err == nil {
		t.Fatal("schema accepted an agent credential")
	}
	wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "aide", "password": testPW}, reqOpt{}), 401, "")
}

// D5: a run of failures against one account only slows that account down, bounded: it is never a hard block, and it
// never touches another account.
func TestLogin_RateLimited(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 5; i++ {
		wantStatus(t, e.do("POST", "/api/auth/login", map[string]string{"username": "madam", "password": "wrong password " + string(rune('a'+i))}, reqOpt{}), 401, "")
	}
	e.loginAs("madam", testPW) // the right password still gets in: a delay, not a lock
	e.loginAs("owner", testPW)

	// per node: 20 attempts a minute across any usernames
	f := newEnv(t, nil)
	got429 := false
	for i := 0; i < 25 && !got429; i++ {
		got429 = f.do("POST", "/api/auth/login", map[string]string{"username": "user-" + string(rune('a'+i)), "password": testPW}, reqOpt{}).status == 429
	}
	if !got429 {
		t.Fatal("no per-node limit on login")
	}
}

type invite struct {
	ID         string `json:"id"`
	Token      string `json:"token"`
	Minor      bool   `json:"minor"`
	GuardianID string `json:"guardian_id"`
	ExpiresAt  string `json:"expires_at"`
}

func (e *env) invite(cookie string, body map[string]any) invite {
	e.t.Helper()
	var in invite
	r := e.do("POST", "/api/guilds/g-home/invites", body, reqOpt{cookie: cookie})
	wantStatus(e.t, r, 200, "")
	r.json(e.t, &in)
	return in
}

func enrollBody(tok, user string) map[string]string {
	return map[string]string{"invite_token": tok, "username": user, "display_name": "Ward", "password": "a fresh long passphrase"}
}

func TestInvites_MinorEnrollmentSingleUseAndAudited(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	in := e.invite(owner, map[string]any{"minor": true, "guardian_id": "u-madam"})
	if in.Token == "" || !in.Minor || in.GuardianID != "u-madam" {
		t.Fatalf("invite = %+v", in)
	}
	// the token is stored only as a hash
	_ = e.db.View(func(db *store.DB) error {
		if db.InviteByHash(in.Token) != nil || db.InviteByHash(auth.HashToken(in.Token)) == nil {
			t.Fatal("invite token stored in the clear")
		}
		return nil
	})
	r := e.do("POST", "/api/auth/enroll", enrollBody(in.Token, "ward"), reqOpt{})
	wantStatus(t, r, 200, "")
	ward := cookieOf(t, r)
	ready := readyAs(e, ward)
	me := meOf(ready)
	if me.Username != "ward" || !me.IsMinor || me.GuardianID == nil || *me.GuardianID != "u-madam" || me.AccountType != model.Human {
		t.Fatalf("enrolled user = %+v", me)
	}
	for _, g := range ready.Guilds {
		if g.ID != "g-home" {
			t.Fatalf("minor can see workspace %s", g.ID)
		}
	}
	// READY only lists people and agents the new member shares a workspace with (plus their owners/guardians)
	visible := map[string]bool{}
	for _, m := range ready.Members {
		visible[m.UserID] = true
	}
	for _, u := range ready.Users {
		if !visible[u.ID] {
			linked := false
			for _, o := range ready.Users {
				if (o.OwnerID != nil && *o.OwnerID == u.ID) || (o.GuardianID != nil && *o.GuardianID == u.ID) {
					linked = true
				}
			}
			if !linked {
				t.Errorf("READY leaked unrelated account %s to a new member", u.ID)
			}
		}
	}
	if len(ready.Users) >= len(readyAs(e, owner).Users) {
		t.Errorf("new member sees as many accounts (%d) as the owner of every workspace", len(ready.Users))
	}
	// single use: the same token can't enroll anyone else
	wantStatus(t, e.do("POST", "/api/auth/enroll", enrollBody(in.Token, "ward-two"), reqOpt{}), 400, "invalid, already used or expired")
	log := auditOf(e, owner, "g-home")
	if !hasAudit(log, "invite.create", "allowed", in.ID) || !hasAudit(log, "member.enroll", "allowed", "guardian Madam") {
		t.Fatalf("invite/enroll not audited: %+v", log[:3])
	}
	// the new account signs in with its password afterwards
	e.loginAs("ward", "a fresh long passphrase")
}

func TestInvites_ExpiryAndBadTokens(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	e := newEnv(t, func(o *Options) { o.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now } })
	owner := e.login("u-owner")
	in := e.invite(owner, map[string]any{"minor": false, "ttl_hours": 1})
	mu.Lock()
	now = now.Add(61 * time.Minute)
	mu.Unlock()
	wantStatus(t, e.do("POST", "/api/auth/enroll", enrollBody(in.Token, "late-comer"), reqOpt{}), 400, "expired")
	wantStatus(t, e.do("POST", "/api/auth/enroll", enrollBody("made-up-token", "guesser"), reqOpt{}), 400, "invalid")
	for _, ttl := range []int{-1, 169} {
		wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", map[string]any{"ttl_hours": ttl}, reqOpt{cookie: owner}), 400, "between 1 and 168")
	}
	// enrollment validates the account and refuses a taken username without consuming the invite
	in2 := e.invite(owner, map[string]any{})
	wantStatus(t, e.do("POST", "/api/auth/enroll", enrollBody(in2.Token, "madam"), reqOpt{}), 409, "taken")
	b := enrollBody(in2.Token, "newcomer")
	b["password"] = "short"
	wantStatus(t, e.do("POST", "/api/auth/enroll", b, reqOpt{}), 400, "")
	wantStatus(t, e.do("POST", "/api/auth/enroll", enrollBody(in2.Token, "newcomer"), reqOpt{}), 200, "")
}

func TestInvites_MinorNeedsAHumanGuardian(t *testing.T) {
	e := newEnv(t, nil)
	owner, madam, ym := e.login("u-owner"), e.login("u-madam"), e.login("u-ym")
	// the owner grants Parents Invite Members, so the guardian rule (not the permission) is what's tested for Madam
	parent := roleByName(e, owner, "g-home", "Parent")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+parent.ID, map[string]any{"permissions": parent.Permissions | perms.InviteMembers}, reqOpt{cookie: owner}), 200, "")
	cases := []struct {
		cookie string
		body   map[string]any
		want   string
	}{
		{owner, map[string]any{"minor": true}, "must name a human guardian"},
		{owner, map[string]any{"minor": true, "guardian_id": "a-aide"}, "never an agent"},
		{owner, map[string]any{"minor": true, "guardian_id": "u-miss"}, "A minor cannot be a guardian"},
		{owner, map[string]any{"minor": true, "guardian_id": "u-nobody"}, "member of this workspace"},
		{madam, map[string]any{"minor": true, "guardian_id": "u-owner"}, "Only the workspace owner"},
		{ym, map[string]any{"minor": false}, "Invite Members"},
	}
	for _, c := range cases {
		wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", c.body, reqOpt{cookie: c.cookie}), 403, c.want)
	}
	wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false, "guardian_id": "u-madam"}, reqOpt{cookie: owner}), 400, "Only a minor's invite")
	// A parent with Invite Members can invite a minor with themself as guardian.
	wantStatus(t, e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": true, "guardian_id": "u-madam"}, reqOpt{cookie: madam}), 200, "")
	log := auditOf(e, owner, "g-home")
	if !hasAudit(log, "invite.create", "blocked", "never an agent") {
		t.Fatal("refused invites not audited")
	}
}

func TestRestart_SessionsAndStatePersist(t *testing.T) {
	e := newEnv(t, nil)
	madam := e.login("u-madam")
	wantStatus(t, e.do("POST", "/api/approvals/ap-1", map[string]string{"decision": "approve"}, reqOpt{cookie: madam}), 200, "")
	in := e.invite(e.login("u-owner"), map[string]any{})
	path := e.dbPath
	e.stop()

	f := newEnvOn(t, openDB(t, path), path, nil)
	if p := f.probe(madam); p.UserID == nil || *p.UserID != "u-madam" {
		t.Fatalf("session lost across restart: %+v", p)
	}
	for _, a := range readyAs(f, madam).Approvals {
		if a.ID == "ap-1" && a.Status != "approved" {
			t.Fatalf("approval lost: %+v", a)
		}
	}
	wantStatus(t, f.do("POST", "/api/auth/enroll", enrollBody(in.Token, "after-restart"), reqOpt{}), 200, "") // invites survive too
	if !hasAudit(auditOf(f, f.login("u-owner"), "g-home"), "approval.decide", "allowed", "") {
		t.Fatal("audit lost across restart")
	}
	wantStatus(t, f.do("POST", "/api/auth/logout", map[string]any{}, reqOpt{cookie: madam}), 200, "")
	f.stop()
	h := newEnvOn(t, openDB(t, path), path, nil)
	if h.probe(madam).UserID != nil {
		t.Fatal("revoked session came back after restart")
	}
}

func TestSessions_ExpireAndArePruned(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	e := newEnv(t, func(o *Options) {
		o.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		o.SessionTTL = time.Hour
	})
	c := e.login("u-miss")
	mu.Lock()
	now = now.Add(61 * time.Minute)
	mu.Unlock()
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: c}), 401, "")
	if n := e.srv.PruneSessions(); n < 1 {
		t.Fatalf("pruned %d", n)
	}
}

// Production cost parameters work end to end (other tests use cheap ones for speed).
func TestLogin_DefaultArgonParams(t *testing.T) {
	path := t.TempDir() + "/d.db"
	st := openDB(t, path)
	if ok, err := SeedDemo(st, testPW, auth.Default); !ok || err != nil {
		t.Fatal(ok, err)
	}
	e := newEnvOn(t, st, path, func(o *Options) { o.Argon = nil })
	e.loginAs("owner", testPW)
	_ = st.View(func(db *store.DB) error {
		if !strings.HasPrefix(db.Credential("u-owner").Hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
			t.Fatal("not argon2id default params")
		}
		return nil
	})
}
