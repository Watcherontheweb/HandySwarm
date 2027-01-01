package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"skeinworks/shim/internal/store"
)

func TestCompanionChildNoticeAndRemoteClear(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token, "username": "plain-adult-notice", "display_name": "Plain Adult", "password": "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plain := cookieOf(t, r)
	base := "/api/guilds/g-home/kids/u-miss/companion"
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "guided_middle"}, reqOpt{cookie: owner}), http.StatusOK, "")

	latest := func() (int64, map[string]any) {
		var v int64
		var rep map[string]any
		_ = e.db.Update(func(db *store.DB) error {
			p := db.LatestCompanionPlan("g-home", "u-miss")
			v = p.PolicyVersion
			var plan map[string]any
			_ = json.Unmarshal([]byte(p.PlanJSON), &plan)
			rep, _ = plan["reporting"].(map[string]any)
			return nil
		})
		return v, rep
	}

	// Default: notice on.
	var got map[string]any
	rr := e.do("GET", base+"/child-notice", nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &got)
	if got["child_notice"] != true {
		t.Fatalf("default child notice = %v, want on", got["child_notice"])
	}
	// Permissions: Kid and plain Standard User are refused on read and write.
	for _, c := range []string{kid, plain} {
		wantStatus(t, e.do("GET", base+"/child-notice", nil, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("PUT", base+"/child-notice", map[string]any{"child_notice": false}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/activity/clear", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
	}
	wantStatus(t, e.do("PUT", base+"/child-notice", map[string]any{}, reqOpt{cookie: owner}), http.StatusBadRequest, "")

	v0, _ := latest()
	rr = e.do("PUT", base+"/child-notice", map[string]any{"child_notice": false}, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &got)
	if got["child_notice"] != false || got["sent_to_companion"] != true {
		t.Fatalf("turn off = %v", got)
	}
	v1, rep := latest()
	if v1 != v0+1 || rep["child_notice"] != false {
		t.Fatalf("policy after off: version %d (was %d) reporting %v", v1, v0, rep)
	}
	// Publishing a new plan keeps the parent's notice choice.
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "balanced_teen"}, reqOpt{cookie: owner}), http.StatusOK, "")
	if _, rep := latest(); rep["child_notice"] != false {
		t.Fatalf("new plan lost child_notice: %v", rep)
	}
	wantStatus(t, e.do("PUT", base+"/child-notice", map[string]any{"child_notice": true}, reqOpt{cookie: owner}), http.StatusOK, "")
	if _, rep := latest(); rep["child_notice"] != true {
		t.Fatalf("turn on not in plan: %v", rep)
	}
	audited := false
	_ = e.db.Update(func(db *store.DB) error {
		for _, a := range db.AuditOf("g-home", 200) {
			if a.Action == "companion.child_notice" && a.Outcome == "allowed" {
				audited = true
			}
		}
		return nil
	})
	if !audited {
		t.Fatalf("child notice change was not audited")
	}

	// Clear from view: hub archives, records clear_before_utc and publishes a new version.
	now := time.Now().UTC()
	seed := func(seq int64, name string, at time.Time) {
		b, _ := json.Marshal(map[string]any{"seq": seq, "kid_id": "u-miss", "kind": "game", "name": name, "mode": "play", "start_utc": at.Format(time.RFC3339), "duration_s": 60})
		_ = e.db.Update(func(db *store.DB) error {
			db.AddCompanionActivity("comp-test-1", "u-miss", seq, string(b), db.NowISO())
			return nil
		})
	}
	seed(1, "g1", now.Add(-time.Hour))
	seed(2, "g2", now.Add(-30*time.Minute))
	vb, _ := latest()
	rr = e.do("POST", base+"/activity/clear", map[string]any{}, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &got)
	cb, _ := got["clear_before_utc"].(string)
	if cb == "" || got["sent_to_companion"] != true {
		t.Fatalf("clear response = %v", got)
	}
	va, rep := latest()
	if va != vb+1 || rep["clear_before_utc"] != cb || rep["child_notice"] != true {
		t.Fatalf("policy after clear: version %d (was %d) reporting %v", va, vb, rep)
	}
	var vis, arch int
	_ = e.db.Update(func(db *store.DB) error {
		vis, arch = db.CompanionActivityCounts("u-miss")
		cut, _ := time.Parse(time.RFC3339Nano, cb)
		// A late upload of a record that started before the clear is archived on arrival; a newer one stays visible.
		b, _ := json.Marshal(map[string]any{"seq": 3, "kid_id": "u-miss", "kind": "app", "name": "late-old", "start_utc": cut.Add(-time.Minute).Format(time.RFC3339)})
		db.AddCompanionActivity("comp-test-1", "u-miss", 3, string(b), db.NowISO())
		b, _ = json.Marshal(map[string]any{"seq": 4, "kid_id": "u-miss", "kind": "app", "name": "new-after", "start_utc": cut.Add(time.Hour).Format(time.RFC3339)})
		db.AddCompanionActivity("comp-test-1", "u-miss", 4, string(b), db.NowISO())
		db.ArchiveCompanionActivityThrough("u-miss", cut, time.Now())
		return nil
	})
	if vis != 0 || arch != 2 {
		t.Fatalf("after clear visible=%d archived=%d, want 0/2", vis, arch)
	}
	_ = e.db.Update(func(db *store.DB) error {
		vis, arch = db.CompanionActivityCounts("u-miss")
		return nil
	})
	if vis != 1 || arch != 3 {
		t.Fatalf("late upload handling visible=%d archived=%d, want 1/3 (nothing deleted)", vis, arch)
	}
}
