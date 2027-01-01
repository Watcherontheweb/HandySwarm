package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func TestToolGrantAndEnroll_PasswordOnlySessionRefused(t *testing.T) {
	e := newTGEnv(t)
	AttachLocalEnrollRelay(e.srv, e.node)

	// Create a password-only session directly in the store (AuthMethod: "password", no passkey session).
	pwTok := auth.Token()
	pwSID := auth.HashToken(pwTok)
	_ = e.srv.opt.Store.Update(func(db *store.DB) error {
		db.PutSession(&store.Session{
			IDHash:     pwSID,
			UserID:     "u-owner",
			CreatedAt:  e.now,
			ExpiresAt:  e.now.Add(e.srv.opt.SessionTTL),
			AuthMethod: "password",
		})
		return nil
	})

	// 1. Password-only session with no passkey -> 401 passkey_setup_needed on tool-grant prepare.
	r := e.req("POST", "/api/tool-grant/prepare", map[string]any{"proposal_id": "prop-1", "option": "once"}, pkReq{
		cookies: map[string]string{cookieSession: pwTok},
	})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("password-only tool-grant prepare: got %d %s, want 401", r.status, r.body)
	}
	var body map[string]string
	_ = json.Unmarshal(r.body, &body)
	if body["code"] != "passkey_setup_needed" {
		t.Fatalf("password-only no-passkey code: got %q, want passkey_setup_needed", body["code"])
	}

	// 2. Password-only session cannot call enroll/prepare or enroll/finish!
	r = e.req("POST", "/api/auth/passkey/enroll/prepare", map[string]any{}, pkReq{cookies: map[string]string{cookieSession: pwTok}})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("password-only enroll prepare: got %d, want 401", r.status)
	}
	r = e.req("POST", "/api/auth/passkey/enroll/finish", map[string]any{"prepare_id": "p1"}, pkReq{cookies: map[string]string{cookieSession: pwTok}})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("password-only enroll finish: got %d, want 401", r.status)
	}

	// 3. After adding an app_passkey, password-only session gets passkey_signin_needed (and still cannot enroll).
	_ = e.srv.opt.Store.Update(func(db *store.DB) error {
		db.AddAppPasskey(store.AppPasskey{ID: "pk-pw-test", UserID: "u-owner", RPID: "localhost", PublicKey: []byte{1, 2, 3}, Label: "Test"})
		return nil
	})
	r = e.req("POST", "/api/tool-grant/prepare", map[string]any{"proposal_id": "prop-1", "option": "once"}, pkReq{
		cookies: map[string]string{cookieSession: pwTok},
	})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("password-only with passkey prepare: got %d, want 401", r.status)
	}
	body = nil
	_ = json.Unmarshal(r.body, &body)
	if body["code"] != "passkey_signin_needed" {
		t.Fatalf("password-only with-passkey code: got %q, want passkey_signin_needed", body["code"])
	}
	r = e.req("POST", "/api/auth/passkey/enroll/prepare", map[string]any{}, pkReq{cookies: map[string]string{cookieSession: pwTok}})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("password-only with passkey enroll prepare: got %d, want 401", r.status)
	}

	// 4. Node refusal code needs_passkey_activation is forwarded cleanly.
	e.node.err = &ApprovalError{Status: http.StatusConflict, Code: "needs_passkey_activation"}
	r = e.post("/api/tool-grant/prepare", "POST", "/v1/tool-grant/prepare", map[string]any{"proposal_id": "prop-1", "option": "once"})
	if r.status != http.StatusConflict {
		t.Fatalf("needs_passkey_activation: got %d, want 409", r.status)
	}
	body = nil
	_ = json.Unmarshal(r.body, &body)
	if body["code"] != "needs_passkey_activation" {
		t.Fatalf("forwarded code: got %q, want needs_passkey_activation", body["code"])
	}
}

func TestLocalEnrollRelay_NonOwnerAdminAndSecondAccountRefused(t *testing.T) {
	e := newTGEnv(t)
	AttachLocalEnrollRelay(e.srv, e.node)
	_ = e.srv.opt.Store.Update(func(db *store.DB) error {
		db.SetServerOwner("u-owner")
		return nil
	})
	for _, tc := range []struct {
		name   string
		userID string
		uname  string
	}{
		{"second local account", "u-member-2", "member2"},
		{"non-owner administrator", "u-admin-not-owner", "admin2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok := auth.Token()
			sid := auth.HashToken(tok)
			_ = e.srv.opt.Store.Update(func(db *store.DB) error {
				db.AddUser(&model.User{
					ID:          tc.userID,
					Username:    tc.uname,
					DisplayName: tc.name,
					AccountType: "human",
				})
				db.PutSession(&store.Session{
					IDHash:        sid,
					UserID:        tc.userID,
					CreatedAt:     e.now,
					ExpiresAt:     e.now.Add(e.srv.opt.SessionTTL),
					AuthMethod:    "passkey",
					SessionPubKey: "fake-pub",
				})
				return nil
			})
			r := e.req("POST", "/api/auth/passkey/enroll/prepare", map[string]any{}, pkReq{
				cookies: map[string]string{cookieSession: tok},
				headers: map[string]string{"X-Skein-Pop-Nonce": "n-1", "X-Skein-Pop-Sig": "sig-1"},
			})
			if r.status != http.StatusForbidden {
				t.Fatalf("%s enroll prepare: got %d (%s), want 403", tc.name, r.status, string(r.body))
			}
			r2 := e.req("POST", "/api/auth/passkey/enroll/finish", map[string]any{"prepare_id": "p-1"}, pkReq{
				cookies: map[string]string{cookieSession: tok},
				headers: map[string]string{"X-Skein-Pop-Nonce": "n-2", "X-Skein-Pop-Sig": "sig-2"},
			})
			if r2.status != http.StatusForbidden {
				t.Fatalf("%s enroll finish: got %d (%s), want 403", tc.name, r2.status, string(r2.body))
			}
		})
	}
}
