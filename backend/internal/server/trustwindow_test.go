package server

import (
	"context"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/store"
)

type trustNode struct{ calls int }

func (n *trustNode) Relay(_ context.Context, path string, body map[string]any) ([]byte, error) {
	n.calls++
	return []byte(`{"ok":true,"entry_hash":"trust-window"}`), nil
}

func markPasskeySession(t *testing.T, e *env, cookie string) string {
	t.Helper()
	sid := auth.HashToken(cookie)
	if err := e.db.Update(func(db *store.DB) error {
		se := db.Session(sid)
		if se == nil {
			t.Fatal("no session")
		}
		se.SessionPubKey = "cGs"
		se.AuthMethod = "passkey"
		db.DeleteSession(sid); db.PutSession(se)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return sid
}

func trustEnv(t *testing.T) (*env, *trustNode) {
	t.Helper()
	e := newEnv(t, func(o *Options) { o.Passkey = &fakePasskey{} })
	n := &trustNode{}
	AttachToolGrantRelay(e.srv, n)
	return e, n
}

func TestTrustWindowClickApproval(t *testing.T) {
	e, node := trustEnv(t)
	cookie := e.login("u-owner")
	sid := markPasskeySession(t, e, cookie)

	r := e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once"}, reqOpt{cookie: cookie})
	if r.status != 403 {
		t.Fatalf("no window: %d %s", r.status, r.body)
	}
	if node.calls != 0 {
		t.Fatal("click with no window reached the node")
	}

	e.srv.openTrustWindow(sid, "u-owner", "passkey approval")
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once"}, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("inside window: %d %s", r.status, r.body)
	}

	st := e.srv.trust()
	st.mu.Lock()
	st.windows[sid].ExpiresAt = time.Now().Add(-time.Minute)
	st.mu.Unlock()
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once"}, reqOpt{cookie: cookie})
	if r.status != 403 {
		t.Fatalf("expired: %d %s", r.status, r.body)
	}

	e.srv.openTrustWindow(sid, "u-owner", "passkey approval")
	e.srv.closeTrustWindow(sid, "lock")
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once"}, reqOpt{cookie: cookie})
	if r.status != 403 {
		t.Fatalf("after lock: %d %s", r.status, r.body)
	}

	e.srv.openTrustWindow(sid, "u-owner", "passkey approval")
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "always"}, reqOpt{cookie: cookie})
	if r.status != 403 {
		t.Fatalf("always-passkey option: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once", "action": "security"}, reqOpt{cookie: cookie})
	if r.status != 403 {
		t.Fatalf("always-passkey action: %d %s", r.status, r.body)
	}

	e.srv.openTrustWindow(sid, "u-owner", "passkey approval")
	r = e.do("POST", "/api/auth/logout", map[string]any{}, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("logout: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/tool-grant/click", map[string]any{"proposal_id": "p1", "option": "once"}, reqOpt{cookie: cookie})
	if r.status == 200 {
		t.Fatalf("after sign-out click was accepted: %s", r.body)
	}
}

func TestTrustWindowPasswordSessionCannotOpen(t *testing.T) {
	e, _ := trustEnv(t)
	cookie := e.login("u-owner")
	_, sid, _ := "", auth.HashToken(cookie), true
	e.srv.openTrustWindow(sid, "u-owner", "passkey sign-in")
	r := e.do("GET", "/api/trust-window", nil, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("status: %d %s", r.status, r.body)
	}
	var out struct {
		Open bool `json:"open"`
	}
	r.json(t, &out)
	if out.Open {
		t.Fatal("password session opened a trust window")
	}
}
