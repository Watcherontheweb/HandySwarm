package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"skeinworks/shim/internal/store"
)

func TestCompanionWeeklyDigest_RollupAndPermissions(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token, "username": "plain-adult-weekly", "display_name": "Plain Adult", "password": "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plainAdult := cookieOf(t, r)

	now := time.Now()
	day := func(back int) string { return now.AddDate(0, 0, -back).Format("2006-01-02") }
	at := func(back int) string { return now.AddDate(0, 0, -back).UTC().Format(time.RFC3339Nano) }
	err := e.db.Update(func(db *store.DB) error {
		recs := []map[string]any{
			{"seq": 1, "kid_id": "u-miss", "kind": "game", "name": "minecraft-demo", "mode": "play", "start_utc": at(0), "duration_s": 600},
			{"seq": 2, "kid_id": "u-miss", "kind": "game", "name": "minecraft-demo", "mode": "play", "start_utc": at(2), "duration_s": 1200},
			{"seq": 3, "kid_id": "u-miss", "kind": "app", "name": "Khan Academy", "mode": "school", "start_utc": at(3), "duration_s": 1800},
			{"seq": 4, "kid_id": "u-miss", "kind": "mode", "name": "mode", "mode": "school", "start_utc": at(3), "duration_s": 3600},
			{"seq": 5, "kid_id": "u-miss", "kind": "override", "name": "Parent offline unlock", "mode": "play", "start_utc": at(1), "duration_s": 900, "outcome": "accepted: 15 min"},
			// Outside the 7-day window: must not be counted.
			{"seq": 6, "kid_id": "u-miss", "kind": "game", "name": "old-game", "mode": "play", "start_utc": at(9), "duration_s": 6000},
		}
		for _, rec := range recs {
			b, _ := json.Marshal(rec)
			db.AddCompanionActivity("comp-test-1", "u-miss", int64(rec["seq"].(int)), string(b), db.NowISO())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	path := "/api/guilds/g-home/kids/u-miss/companion/digest/weekly?date=" + day(0)
	wantStatus(t, e.do("GET", path, nil, reqOpt{cookie: kid}), http.StatusForbidden, "")
	wantStatus(t, e.do("GET", path, nil, reqOpt{cookie: plainAdult}), http.StatusForbidden, "")
	wantStatus(t, e.do("GET", "/api/guilds/g-home/kids/u-miss/companion/digest/weekly?date=bad", nil, reqOpt{cookie: owner}), http.StatusBadRequest, "")

	var wk struct {
		StartDate string           `json:"start_date"`
		EndDate   string           `json:"end_date"`
		Days      []map[string]any `json:"days"`
		Records   int              `json:"records"`
		Games     []struct {
			Name    string  `json:"name"`
			Minutes float64 `json:"minutes"`
		} `json:"games"`
		Apps []struct {
			Name    string  `json:"name"`
			Minutes float64 `json:"minutes"`
		} `json:"apps"`
		Modes     map[string]float64 `json:"mode_minutes"`
		Overrides []map[string]any   `json:"overrides"`
		Balance   map[string]any     `json:"balance"`
	}
	res := e.do("GET", path, nil, reqOpt{cookie: owner})
	wantStatus(t, res, http.StatusOK, "")
	res.json(t, &wk)
	if wk.StartDate != day(6) || wk.EndDate != day(0) || len(wk.Days) != 7 {
		t.Fatalf("window = %s..%s days=%d, want %s..%s and 7 days", wk.StartDate, wk.EndDate, len(wk.Days), day(6), day(0))
	}
	if wk.Records != 5 {
		t.Fatalf("records = %d, want 5 (old record excluded)", wk.Records)
	}
	if len(wk.Games) != 1 || wk.Games[0].Name != "minecraft-demo" || wk.Games[0].Minutes != 30 {
		t.Fatalf("games = %+v, want minecraft-demo 30", wk.Games)
	}
	if len(wk.Apps) != 1 || wk.Apps[0].Minutes != 30 {
		t.Fatalf("apps = %+v, want 30", wk.Apps)
	}
	if wk.Modes["school"] != 60 {
		t.Fatalf("school minutes = %v, want 60", wk.Modes["school"])
	}
	if len(wk.Overrides) != 1 || wk.Overrides[0]["status"] != "accepted" {
		t.Fatalf("overrides = %+v", wk.Overrides)
	}
	if wk.Balance == nil {
		t.Fatalf("balance missing")
	}
}
