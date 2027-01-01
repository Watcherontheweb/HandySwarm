//go:build !devlogin

package server

import "testing"

// A production build has no dev sign-in: the routes don't exist, and asking for it is a programming error.
func TestDevLogin_AbsentFromProductionBuild(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("POST", "/api/auth/dev-login", map[string]string{"user_id": "u-owner"}, reqOpt{}), 404, "")
	wantStatus(t, e.do("GET", "/api/auth/dev-personas", nil, reqOpt{}), 404, "")
	if e.probe("").DevLogin {
		t.Fatal("probe advertises dev login")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("New(DevLogin: true) did not panic in a production build")
		}
	}()
	New(Options{DevLogin: true})
}
