package server

import (
	"encoding/json"
	"testing"
)

// A Kid account learns from its own preferences whether an administrator allowed
// file uploads, so the chat page can disable the attach button the server would refuse.
func TestKidAttachmentsReportedInOwnPrefs(t *testing.T) {
	e := newEnv(t, nil)
	prefs := func(cookie string) map[string]any {
		r := e.do("GET", "/api/users/@me/prefs", nil, reqOpt{cookie: cookie})
		if r.status != 200 {
			t.Fatalf("prefs: %d %s", r.status, r.body)
		}
		var m map[string]any
		if err := json.Unmarshal(r.body, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	kid := e.login("u-ym")
	if got := prefs(kid)["kid_attachments"]; got != false {
		t.Errorf("kid default kid_attachments = %v, want false", got)
	}
	adult := e.login("u-madam")
	if got := prefs(adult)["kid_attachments"]; got != true {
		t.Errorf("adult kid_attachments = %v, want true", got)
	}
	owner := e.login("u-owner")
	r := e.do("PUT", "/api/guilds/g-home/members/u-ym/account-profile", map[string]any{"kid_attachments": true}, reqOpt{cookie: owner})
	if r.status != 200 {
		// Some builds use a different field name; report and stop rather than guess.
		t.Fatalf("allow kid uploads: %d %s", r.status, r.body)
	}
	if got := prefs(kid)["kid_attachments"]; got != true {
		t.Errorf("kid after allowance kid_attachments = %v, want true", got)
	}
}
