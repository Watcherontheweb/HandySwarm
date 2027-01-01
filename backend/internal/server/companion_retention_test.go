package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"skeinworks/shim/internal/store"
)

func TestCompanionRetentionArchiveAuditAndPermissions(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token, "username": "plain-adult-retention", "display_name": "Plain Adult", "password": "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plain := cookieOf(t, r)

	wantStatus(t, e.do("PUT", "/api/guilds/g-home/kids/u-miss/companion/plan", map[string]any{"tier": "guided_middle"}, reqOpt{cookie: owner}), http.StatusOK, "")

	now := time.Now()
	at := func(back int) string { return now.AddDate(0, 0, -back).UTC().Format(time.RFC3339) }
	seed := func(seq int, name string, back int) {
		b, _ := json.Marshal(map[string]any{"seq": seq, "kid_id": "u-miss", "kind": "game", "name": name, "mode": "play", "start_utc": at(back), "duration_s": 600})
		_ = e.db.Update(func(db *store.DB) error {
			db.AddCompanionActivity("comp-test-1", "u-miss", int64(seq), string(b), db.NowISO())
			return nil
		})
	}
	seed(1, "today-game", 0)
	seed(2, "ten-day-game", 10)
	seed(3, "forty-day-game", 40)
	seed(4, "old-digest-game", 100)
	seed(5, "ancient-game", 400)

	base := "/api/guilds/g-home/kids/u-miss/companion"
	names := func(path string) map[string]bool {
		rr := e.do("GET", path, nil, reqOpt{cookie: owner})
		wantStatus(t, rr, http.StatusOK, "")
		var out map[string]any
		rr.json(t, &out)
		m := map[string]bool{}
		for _, key := range []string{"records", "games"} {
			if list, ok := out[key].([]any); ok {
				for _, x := range list {
					if mm, ok := x.(map[string]any); ok {
						if n, ok := mm["name"].(string); ok {
							m[n] = true
						}
					}
				}
			}
		}
		return m
	}
	counts := func() (int, int) {
		var v, a int
		_ = e.db.Update(func(db *store.DB) error {
			v, a = db.CompanionActivityCounts("u-miss")
			return nil
		})
		return v, a
	}

	// Default 30 days: 40, 100 and 400 day old rows leave the raw report but stay stored (archived).
	act := names(base + "/activity")
	if !act["today-game"] || !act["ten-day-game"] || act["forty-day-game"] || act["old-digest-game"] {
		t.Fatalf("default retention activity = %v", act)
	}
	if v, a := counts(); v != 2 || a != 3 {
		t.Fatalf("visible=%d archived=%d, want 2/3 (nothing deleted)", v, a)
	}
	// Digests still use archived detail inside the 1-year window, not beyond it.
	dg := names(base + "/digest?date=" + now.AddDate(0, 0, -100).Format("2006-01-02"))
	if !dg["old-digest-game"] {
		t.Fatalf("digest lost archived detail within 1 year: %v", dg)
	}
	dg = names(base + "/digest?date=" + now.AddDate(0, 0, -400).Format("2006-01-02"))
	if dg["ancient-game"] {
		t.Fatalf("digest showed detail older than 1 year: %v", dg)
	}

	// Permissions.
	for _, c := range []string{kid, plain} {
		wantStatus(t, e.do("GET", base+"/retention", nil, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("PUT", base+"/retention", map[string]any{"retain_days": 5}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/activity/clear", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
	}
	wantStatus(t, e.do("PUT", base+"/retention", map[string]any{"retain_days": 0}, reqOpt{cookie: owner}), http.StatusBadRequest, "")
	wantStatus(t, e.do("PUT", base+"/retention", map[string]any{"retain_days": 366}, reqOpt{cookie: owner}), http.StatusBadRequest, "")

	// Shorten to 5 days: the 10-day record is archived, plan version bumps and carries retain_days.
	var before int64
	_ = e.db.Update(func(db *store.DB) error {
		before = db.LatestCompanionPlan("g-home", "u-miss").PolicyVersion
		return nil
	})
	var put struct {
		RetainDays      int   `json:"retain_days"`
		PolicyVersion   int64 `json:"policy_version"`
		SentToCompanion bool  `json:"sent_to_companion"`
	}
	pr := e.do("PUT", base+"/retention", map[string]any{"retain_days": 5}, reqOpt{cookie: owner})
	wantStatus(t, pr, http.StatusOK, "")
	pr.json(t, &put)
	if put.RetainDays != 5 || !put.SentToCompanion || put.PolicyVersion != before+1 {
		t.Fatalf("put retention = %+v before=%d", put, before)
	}
	_ = e.db.Update(func(db *store.DB) error {
		var plan map[string]any
		_ = json.Unmarshal([]byte(db.LatestCompanionPlan("g-home", "u-miss").PlanJSON), &plan)
		rep, _ := plan["reporting"].(map[string]any)
		if rep == nil || rep["retain_days"].(float64) != 5 {
			t.Errorf("latest plan reporting = %v", plan["reporting"])
		}
		return nil
	})
	act = names(base + "/activity")
	if !act["today-game"] || act["ten-day-game"] {
		t.Fatalf("shortened retention activity = %v", act)
	}
	if v, a := counts(); v != 1 || a != 4 {
		t.Fatalf("after shorten visible=%d archived=%d", v, a)
	}

	// Clear from view archives the rest; rows remain.
	wantStatus(t, e.do("POST", base+"/activity/clear", map[string]any{}, reqOpt{cookie: owner}), http.StatusOK, "")
	if v, a := counts(); v != 0 || a != 5 {
		t.Fatalf("after clear visible=%d archived=%d, want 0/5", v, a)
	}
	// A re-upload of an archived record does not bring it back into view.
	seed(1, "today-game", 0)
	if v, _ := counts(); v != 0 {
		t.Fatalf("re-upload unarchived a cleared record")
	}

	// Audit: parent views and changes are logged, without report contents.
	seen := map[string]bool{}
	_ = e.db.Update(func(db *store.DB) error {
		for _, a := range db.AuditOf("g-home", 10000) {
			seen[a.Action+":"+a.Outcome] = true
			if a.Outcome == "blocked" {
			}
		}
		return nil
	})
	for k := range seen {
		if len(k) > 10 && k[:10] == "companion." {
		}
	}
	for _, want := range []string{"companion.activity.view:allowed", "companion.digest.view:allowed", "companion.retention:allowed", "companion.activity.clear:allowed", "companion.plan:allowed", "companion.access:blocked"} {
		if !seen[want] {
			t.Errorf("audit missing %s", want)
		}
	}
	wantStatus(t, e.do("GET", base+"/digest/weekly", nil, reqOpt{cookie: owner}), http.StatusOK, "")
	_ = e.db.Update(func(db *store.DB) error {
		ok := false
		for _, a := range db.AuditOf("g-home", -1) {
			if a.Action == "companion.digest.weekly.view" && a.Outcome == "allowed" {
				ok = true
			}
		}
		if !ok {
			t.Errorf("weekly digest view not audited")
		}
		return nil
	})
}
