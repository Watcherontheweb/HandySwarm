package server

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// Local human authentication: argon2id passwords, first-run owner bootstrap, invite-only enrollment.
// Agents never sign in: they have no credentials, the schema refuses one for them, and login refuses them anyway.

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr) // never X-Forwarded-For on a TCP listener: no proxy is trusted there
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitKey is the rate-limit key for a request: the tailnet node (and the account, when one is named) behind the
// proxy, or the remote address on a plain TCP listener. Never a cookie: one user cannot lock another's username,
// because the key includes the node and the delay is bounded.
func (s *Server) limitKey(r *http.Request, account string) string {
	var k string
	if p, ok := peerFrom(r); ok {
		k = "node:" + p.NodeID
	} else {
		k = "ip:" + clientIP(r)
	}
	if account != "" {
		k += ",account:" + account
	}
	return k
}

// waitDelay holds the request for d (the bounded per-account delay), or until the client goes away.
func (s *Server) waitDelay(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	writeErr(w, http.StatusTooManyRequests, "Too many attempts. Try again later.")
}

// authHandler wraps the unauthenticated auth endpoints with the same CSRF/Origin checks as every API call.
func (s *Server) authHandler(w http.ResponseWriter, r *http.Request, f func() (int, any, error)) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	st, out, err := f()
	if err != nil {
		if err == errHandled {
			return
		}
		if he, ok := err.(*httpError); ok {
			writeErr(w, he.status, he.msg)
			return
		}
		s.opt.Logf("auth error: %v", err)
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	writeJSON(w, st, out)
}

// sessionProbe answers 200 either way: it is how the frontend picks the sign-in, first-run or app view, so a
// signed-out browser shouldn't log an error. Every other endpoint returns 401 without a session.
func (s *Server) sessionProbe(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		var uid *string
		me, _, signedIn := s.sessionFrom(r)
		if signedIn {
			uid = &me
		}
		needs := false
		hasPasskeys := false
		var recovery any
		_ = s.view(func(db *store.DB) error {
			needs = db.HumanCount() == 0
			hasPasskeys = db.HasAnyPasskey()
			// A pending break-glass recovery is shown to every adult (and to the sign-in page, which needs it for the
			// recovery form), never to minors. opens_at is the moment the recovery started: the code works at once.
			if rec := db.PendingRecovery(); rec != nil {
				if u := db.User(me); !signedIn || u != nil && !u.IsMinor {
					recovery = map[string]any{"pending": true, "opens_at": db.ISO(rec.NotBefore), "expires_at": db.ISO(rec.ExpiresAt)}
				}
			}
			return nil
		})
		return 200, map[string]any{"user_id": uid, "needs_bootstrap": needs, "direct_bootstrap": s.opt.AllowDirectBootstrap, "dev_login": devLoginCompiled && s.opt.DevLogin, "recovery": recovery, "local_only": s.opt.LocalOnly, "has_passkeys": !s.opt.LocalOnly || hasPasskeys}, nil
	})
}

// startSession rotates any session the browser already had, then issues a fresh cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, t *tx, userID string) {
	if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" { // inside the same transaction as the new session
		old := auth.HashToken(c.Value)
		if t.db.DeleteSession(old) {
			s.hub.CloseSession(old)
		}
	}
	tok, _ := s.newSession(t.db, userID)
	s.setSessionCookie(w, tok)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		var body struct{ Username, Password string }
		if err := decode(r, &body); err != nil {
			return 0, nil, err
		}
		name := strings.ToLower(strings.TrimSpace(body.Username))
		key := s.limitKey(r, name)
		if ok, wait := s.limits.login.Allow(s.limitKey(r, "")); !ok { // all login attempts from one tailnet node
			tooMany(w, wait)
			return 0, nil, errHandled
		}
		// bounded per-account delay after failures from this node: the request waits, it is never refused for it
		s.waitDelay(r.Context(), s.limits.account.Delay(key))
		var uid, hash string
		_ = s.view(func(db *store.DB) error {
			u := db.UserByUsername(name)
			if u == nil || u.AccountType != model.Human { // agents can never sign in, whatever is stored
				return nil
			}
			if c := db.Credential(u.ID); c != nil {
				uid, hash = u.ID, c.Hash
			}
			return nil
		})
		target := hash
		if target == "" {
			target = auth.Dummy(s.argon) // same work for unknown names: timing doesn't reveal accounts
		}
		ok, err := s.gate.Verify(body.Password, target) // at most 4 argon2id verifications at once
		if err != nil || !ok || uid == "" {
			s.limits.account.Fail(key)
			return 0, nil, fail(http.StatusUnauthorized, "Invalid username or password")
		}
		s.limits.account.Reset(key)
		err = s.update(uid, func(t *tx) error { s.startSession(w, r, t, uid); return nil })
		return 200, map[string]string{"user_id": uid}, err
	})
}

// Owner setup and break-glass recovery need a single-use code that only the host can mint: `skein-shim
// bootstrap-owner` / `skein-shim recover-owner` print it on the server's terminal and store only its SHA-256 (with
// an expiry and a failure counter). Nothing about the network peer is trusted: whoever can run commands on the host
// already owns the database file.

const badSetupCode = "That setup code is wrong or expired. Run the HandySwarm bootstrap-owner command on the server for a new one"
const badRecoveryCode = "That recovery code is wrong or expired. Run the HandySwarm recover-owner command on the server for a new one"

// codeMatches compares a typed code with the live secret's hash in constant time, and checks it has not expired
// by the server's clock.
func (s *Server) codeMatches(code string, h *store.HostSecret) bool {
	got := auth.HashToken(strings.TrimSpace(code))
	return h != nil && subtle.ConstantTimeCompare([]byte(got), []byte(h.SecretHash)) == 1 && s.opt.Now().Before(h.ExpiresAt)
}

// refuseCode counts a wrong code against the live secret of the purpose (an audited counter only: wrong codes never
// destroy a live code) and audits it at server level.
func (s *Server) refuseCode(purpose, msg string) error {
	_ = s.update("", func(t *tx) error {
		t.db.RecordHostSecretFailure(purpose)
		attempts := 0
		if h := t.db.LiveHostSecret(purpose); h != nil {
			attempts = h.FailedAttempts
		}
		t.db.AddAudit(&model.AuditEntry{ID: t.db.ID("au"), GuildID: "", ActorID: "anonymous", Action: purpose + ".secret_failed", Target: purpose, Detail: fmt.Sprintf("Wrong %s code, attempt %d", purpose, attempts), Outcome: "blocked", CreatedAt: t.db.NowISO()})
		return nil
	})
	return fail(http.StatusForbidden, msg)
}

// redeemAllowed applies the per-node and the global limit on setup/recovery code attempts. account is the username
// when one is named (bootstrap), "" for recovery.
func (s *Server) redeemAllowed(w http.ResponseWriter, r *http.Request, account string) bool {
	ok, wait := s.limits.bootstrap.Allow(s.limitKey(r, account))
	if ok {
		ok, wait = s.limits.redeemAll.Allow("all")
	}
	if !ok {
		tooMany(w, wait)
	}
	return ok
}

func (s *Server) bootstrap(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		var body struct {
			SetupCode     string `json:"setup_code"`
			Username      string `json:"username"`
			DisplayName   string `json:"display_name"`
			Password      string `json:"password"`
			WorkspaceName string `json:"workspace_name"`
		}
		if err := decode(r, &body); err != nil {
			return 0, nil, err
		}
		if !s.redeemAllowed(w, r, strings.ToLower(strings.TrimSpace(body.Username))) {
			return 0, nil, errHandled
		}
		direct := s.opt.AllowDirectBootstrap && strings.TrimSpace(body.SetupCode) == ""
		open, valid := false, false
		_ = s.view(func(db *store.DB) error {
			open = db.HumanCount() == 0
			valid = direct || s.codeMatches(body.SetupCode, db.LiveHostSecret(store.PurposeBootstrap))
			return nil
		})
		if !open {
			return 0, nil, fail(http.StatusConflict, "This server is already set up")
		}
		if !valid { // before validating anything else or spending argon2 time
			return 0, nil, s.refuseCode(store.PurposeBootstrap, badSetupCode)
		}
		name := strings.ToLower(strings.TrimSpace(body.Username))
		display, ws, err := validateAccount(name, body.DisplayName, body.Password)
		if err != nil {
			return 0, nil, err
		}
		// The workspace name is optional: first-run setup only creates the owner account, and the owner adds
		// workspaces later with "Add workspace". When no name is given, no workspace is created.
		ws = ""
		if strings.TrimSpace(body.WorkspaceName) != "" {
			if ws, err = auth.CheckDisplayName(body.WorkspaceName); err != nil {
				return 0, nil, fail(http.StatusBadRequest, "Workspace name must be 1–40 characters")
			}
		}
		hash, err := auth.Hash(body.Password, s.argon)
		if err != nil {
			return 0, nil, err
		}
		var uid string
		err = s.update("", func(t *tx) error {
			// Re-checked in the write transaction: one code, one owner, and no account can exist first.
			if t.db.HumanCount() != 0 || t.db.ServerOwner() != "" {
				return fail(http.StatusConflict, "This server is already set up")
			}
			var codeID string
			if !direct {
				code := t.db.LiveHostSecret(store.PurposeBootstrap)
				if !s.codeMatches(body.SetupCode, code) {
					return fail(http.StatusForbidden, badSetupCode)
				}
				t.db.ConsumeHostSecret(code.ID)
				codeID = code.ID
			}
			u, g := t.db.Bootstrap(name, display, hash, ws)
			t.me, uid = u.ID, u.ID
			gid, what := "", "First owner account created"
			if g != nil {
				gid, what = g.ID, "First owner account and workspace created"
			}
			if direct {
				t.audit(gid, "account.bootstrap", u.DisplayName, what+" directly in local setup", "allowed")
			} else {
				t.audit(gid, "account.bootstrap", u.DisplayName, what+" with a host setup code", "allowed")
				t.audit("", "bootstrap.secret_used", u.DisplayName, "Setup code "+codeID+" used", "allowed")
			}
			s.startSession(w, r, t, u.ID)
			return nil
		})
		return 200, map[string]string{"user_id": uid}, err
	})
}

// recover completes a break-glass recovery started on the host: the recovery code works at once until its window
// ends and sets a new password for the existing server owner (an adult person; recovery never creates an account,
// so it can never hand the server to a minor or an agent).
func (s *Server) recover(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		var body struct {
			RecoveryCode string `json:"recovery_code"`
			Password     string `json:"password"`
		}
		if err := decode(r, &body); err != nil {
			return 0, nil, err
		}
		if !s.redeemAllowed(w, r, "") { // no account is named: the key is the tailnet node alone
			return 0, nil, errHandled
		}
		var rec *store.HostSecret
		var owner *model.User
		valid := false
		_ = s.view(func(db *store.DB) error {
			rec = db.PendingRecovery()
			valid = s.codeMatches(body.RecoveryCode, rec)
			if rec != nil {
				owner = db.User(rec.TargetUserID)
			}
			return nil
		})
		if rec == nil {
			return 0, nil, fail(http.StatusBadRequest, "No owner recovery is pending")
		}
		if !valid {
			return 0, nil, s.refuseCode(store.PurposeRecovery, badRecoveryCode)
		}
		if owner == nil || owner.AccountType != model.Human || owner.IsMinor {
			return 0, nil, fail(http.StatusConflict, "The server owner is not an adult person; recovery refused")
		}
		if err := auth.CheckPassword(body.Password, owner.Username); err != nil {
			return 0, nil, fail(http.StatusBadRequest, err.Error())
		}
		hash, err := auth.Hash(body.Password, s.argon)
		if err != nil {
			return 0, nil, err
		}
		err = s.update(owner.ID, func(t *tx) error {
			cur := t.db.PendingRecovery()
			if !s.codeMatches(body.RecoveryCode, cur) || cur.ID != rec.ID {
				return fail(http.StatusForbidden, badRecoveryCode)
			}
			u := t.db.User(cur.TargetUserID)
			if u == nil || u.AccountType != model.Human || u.IsMinor || t.db.ServerOwner() != u.ID {
				return fail(http.StatusConflict, "The server owner is not an adult person; recovery refused")
			}
			t.db.ConsumeHostSecret(cur.ID)
			keys := t.db.RevokePasskeysOf(u.ID) // the owner's old credentials are all replaced
			t.db.PutCredential(&store.Credential{UserID: u.ID, Hash: hash, UpdatedAt: t.db.Now()})
			n := t.db.RevokeAllSessions()
			detail := fmt.Sprintf("Break-glass recovery completed: new owner password set, %d passkeys revoked, %d sessions signed out", keys, n)
			for _, gid := range append([]string{""}, t.db.GuildIDs()...) {
				t.audit(gid, "recovery.secret_used", u.DisplayName, detail, "allowed")
			}
			s.startSession(w, r, t, u.ID)
			return nil
		})
		return 200, map[string]string{"user_id": owner.ID}, err
	})
}

// lockedDuringRecovery refuses role, template and invite changes (423) while a break-glass recovery is pending, so
// nobody can re-shape the household's permissions while the recovery code is live. The refusal is audited.
func (s *Server) lockedDuringRecovery(action string, h handler) handler {
	return func(r *http.Request, me string) (any, error) {
		pending := false
		_ = s.view(func(db *store.DB) error { pending = db.PendingRecovery() != nil; return nil })
		if !pending {
			return h(r, me)
		}
		gid := r.PathValue("id")
		_ = s.update(me, func(t *tx) error {
			if t.db.Member(gid, me) != nil {
				t.audit(gid, action, gid, "Refused: an owner recovery is pending", "blocked")
			}
			return nil
		})
		return nil, fail(http.StatusLocked, "An owner recovery is pending: role, template and invite changes are locked until it completes or its window ends on the server")
	}
}

func validateAccount(username, display, password string) (string, string, error) {
	if err := auth.CheckUsername(username); err != nil {
		return "", "", fail(http.StatusBadRequest, err.Error())
	}
	d, err := auth.CheckDisplayName(display)
	if err != nil {
		return "", "", fail(http.StatusBadRequest, err.Error())
	}
	if err := auth.CheckPassword(password, username); err != nil {
		return "", "", fail(http.StatusBadRequest, err.Error())
	}
	return d, "", nil
}

const badInvite = "This invite is invalid, already used or expired"

func (s *Server) inviteUsable(in *store.Invite) bool {
	return in != nil && in.ConsumedAt == nil && s.opt.Now().Before(in.ExpiresAt)
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		var body struct {
			InviteToken string `json:"invite_token"`
			Username    string `json:"username"`
			DisplayName string `json:"display_name"`
			Password    string `json:"password"`
		}
		if err := decode(r, &body); err != nil {
			return 0, nil, err
		}
		name := strings.ToLower(strings.TrimSpace(body.Username))
		if ok, wait := s.limits.enroll.Allow(s.limitKey(r, name)); !ok {
			tooMany(w, wait)
			return 0, nil, errHandled
		}
		th := auth.HashToken(strings.TrimSpace(body.InviteToken))
		usable := false
		_ = s.view(func(db *store.DB) error { usable = s.inviteUsable(db.InviteByHash(th)); return nil })
		if !usable { // cheap refusal before spending argon2 time
			return 0, nil, fail(http.StatusBadRequest, badInvite)
		}
		display, _, err := validateAccount(name, body.DisplayName, body.Password)
		if err != nil {
			return 0, nil, err
		}
		hash, err := auth.Hash(body.Password, s.argon)
		if err != nil {
			return 0, nil, err
		}
		var uid string
		err = s.update("", func(t *tx) error {
			in := t.db.InviteByHash(th)
			if !s.inviteUsable(in) { // re-checked under the write lock: single use holds under concurrency
				return fail(http.StatusBadRequest, badInvite)
			}
			if t.db.UserByUsername(name) != nil {
				return fail(http.StatusConflict, "That username is taken")
			}
			if in.Minor {
				if g := t.db.User(in.GuardianID); g == nil || g.AccountType != model.Human || g.IsMinor {
					return fail(http.StatusBadRequest, badInvite) // the guardian left or changed: never enroll a minor without one
				}
			}
			u, m := t.db.Enroll(in, name, display, hash)
			t.me, uid = u.ID, u.ID
			aud := audGuild(t.db, in.GuildID, 0)
			t.emit("USER_UPDATE", *u, aud)
			t.emit("GUILD_MEMBER_UPDATE", *m, aud)
			detail := "Adult account, invite " + in.ID
			if in.Minor {
				detail = fmt.Sprintf("Minor account, guardian %s, invite %s", t.db.User(in.GuardianID).DisplayName, in.ID)
			}
			t.audit(in.GuildID, "member.enroll", u.DisplayName, detail, "allowed")
			s.startSession(w, r, t, u.ID)
			return nil
		})
		return 200, map[string]string{"user_id": uid}, err
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, func() (int, any, error) {
		if _, id, ok := s.sessionFrom(r); ok {
			s.endSession(id) // revoked in the database and its sockets closed
		}
		s.clearSessionCookie(w)
		return 200, map[string]bool{"ok": true}, nil
	})
}

// createInvite: POST /api/guilds/{id}/invites {minor, guardian_id, ttl_hours}. Needs Invite Members. A minor's
// invite must name a guardian: an adult human member of the workspace, and only the workspace owner may name
// someone other than themself.
func (s *Server) createInvite(r *http.Request, me string) (any, error) {
	var body struct {
		Minor      bool   `json:"minor"`
		GuardianID string `json:"guardian_id"`
		TTLHours   int    `json:"ttl_hours"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.TTLHours == 0 {
		body.TTLHours = 72
	}
	if body.TTLHours < 1 || body.TTLHours > 168 {
		return nil, fail(http.StatusBadRequest, "Invites last between 1 and 168 hours")
	}
	if !body.Minor && body.GuardianID != "" {
		return nil, fail(http.StatusBadRequest, "Only a minor's invite names a guardian")
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		gid := r.PathValue("id")
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		kind := "Adult invite"
		if body.Minor {
			kind = "Minor invite"
		}
		var v guardrails.Verdict
		if !perms.Has(effective(w, me), perms.InviteMembers) {
			v = fmt.Errorf("You need Invite Members")
		} else if body.Minor {
			g := w.Users[body.GuardianID]
			switch {
			case body.GuardianID == "":
				v = fmt.Errorf("A minor's invite must name a human guardian")
			case g == nil || w.Members[g.ID] == nil:
				v = fmt.Errorf("The guardian must be a member of this workspace")
			case g.AccountType != model.Human:
				v = fmt.Errorf("A guardian must be a person, never an agent")
			case g.IsMinor:
				v = fmt.Errorf("A minor cannot be a guardian")
			case g.ID != me && w.Guild.OwnerID != me:
				v = fmt.Errorf("Only the workspace owner can name someone else as guardian")
			}
			if g != nil {
				kind += " (guardian " + g.DisplayName + ")"
			}
		}
		if err := t.guard(gid, "invite.create", kind, v); err != nil {
			return err
		}
		tok := auth.Token()
		now := s.opt.Now()
		in := &store.Invite{ID: t.db.ID("inv"), TokenHash: auth.HashToken(tok), GuildID: gid, CreatedBy: me, Minor: body.Minor, GuardianID: body.GuardianID,
			CreatedAt: now, ExpiresAt: now.Add(time.Duration(body.TTLHours) * time.Hour)}
		t.db.AddInvite(in)
		t.audit(gid, "invite.create", kind, fmt.Sprintf("%s, single use, expires in %dh", in.ID, body.TTLHours), "allowed")
		out = map[string]any{"id": in.ID, "guild_id": gid, "minor": in.Minor, "guardian_id": in.GuardianID, "expires_at": t.db.ISO(in.ExpiresAt), "token": tok}
		return nil
	})
	return out, err
}

// errHandled: the handler already wrote the response (429).
var errHandled = &httpError{status: 0}

// SeedDemo fills an empty store with the demo household and gives the four demo people the same password
// (skein-shim -seed-demo with SKEIN_DEMO_PASSWORD; tests). Returns false if the store already had data.
func SeedDemo(st store.Store, password string, p auth.Params) (bool, error) {
	if err := auth.CheckPassword(password, ""); err != nil {
		return false, err
	}
	empty := false
	_ = st.View(func(db *store.DB) error { empty = db.UserCount() == 0; return nil })
	if !empty {
		return false, nil
	}
	hashes := map[string]string{}
	for _, id := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
		h, err := auth.Hash(password, p)
		if err != nil {
			return false, err
		}
		hashes[id] = h
	}
	return true, st.Update(func(db *store.DB) error {
		if db.UserCount() != 0 {
			return nil
		}
		db.SeedDemo() // also records the demo owner as the server owner
		for _, id := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
			db.PutCredential(&store.Credential{UserID: id, Hash: hashes[id], UpdatedAt: db.Now()})
		}
		return nil
	})
}
