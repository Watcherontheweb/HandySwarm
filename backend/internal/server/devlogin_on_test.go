//go:build devlogin

package server

import "testing"

func TestDevLogin_GatedAndHumansOnly(t *testing.T) {
	off := newEnv(t, func(o *Options) { o.DevLogin = false })
	wantStatus(t, off.do("POST", "/api/auth/dev-login", map[string]string{"user_id": "u-owner"}, reqOpt{}), 404, "")
	wantStatus(t, off.do("GET", "/api/auth/dev-personas", nil, reqOpt{}), 404, "")
	e := newEnv(t, func(o *Options) { o.DevLogin = true })
	wantStatus(t, e.do("POST", "/api/auth/dev-login", map[string]string{"user_id": "a-aide"}, reqOpt{}), 403, "Only people")
	var ps []map[string]any
	e.do("GET", "/api/auth/dev-personas", nil, reqOpt{}).json(t, &ps)
	if len(ps) != 4 {
		t.Fatalf("personas = %v", ps)
	}
}

// Dev sign-in still rotates: the old session is revoked when a new persona signs in.
func TestDevLogin_RotatesSession(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.DevLogin = true })
	old := e.login("u-owner")
	r := e.do("POST", "/api/auth/dev-login", map[string]string{"user_id": "u-madam"}, reqOpt{cookie: old})
	wantStatus(t, r, 200, "")
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: old}), 401, "")
	wantStatus(t, e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookieOf(t, r)}), 200, "")
}
