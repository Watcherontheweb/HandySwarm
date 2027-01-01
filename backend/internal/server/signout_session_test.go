package server

import "testing"

// After sign-out, the old session cookie must no longer identify the person.
func TestSignOut_OldSessionIsRejected(t *testing.T) {
	e := newEnv(t, nil)
	cookie := e.login("u-owner")
	if p := e.probe(cookie); p.UserID == nil || *p.UserID != "u-owner" {
		t.Fatalf("expected a signed-in session before sign-out: %+v", p)
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookie}), 200, "")
	wantStatus(t, e.do("POST", "/api/auth/logout", map[string]any{}, reqOpt{cookie: cookie}), 200, "")
	if p := e.probe(cookie); p.UserID != nil {
		t.Fatalf("old session still signed in after sign-out: %+v", p)
	}
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookie}), 401, "")
}
