package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"skeinworks/shim/internal/store"
)

func TestCompanionDigest_OfflineParentUnlocksAndPermissions(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")

	// Create a plain Standard User (adult, non-admin, not guardian).
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{
		"minor": false,
	}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token,
		"username":     "plain-adult-digest",
		"display_name": "Plain Adult",
		"password":     "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plainAdult := cookieOf(t, r)

	now := time.Now()
	today := now.Format("2006-01-02")
	noon := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, now.Location())
	t1 := noon.Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano)
	t2 := noon.Add(-5 * time.Minute).UTC().Format(time.RFC3339Nano)

	// Seed override activity records (one refused wrong code, one accepted unlock) plus a game record.
	err := e.db.Update(func(db *store.DB) error {
		recs := []map[string]any{
			{
				"seq":        1,
				"kid_id":     "u-miss",
				"kind":       "override",
				"name":       "Parent offline unlock",
				"mode":       "school",
				"start_utc":  t1,
				"duration_s": 0,
				"outcome":    "rejected_wrong_code",
			},
			{
				"seq":        2,
				"kid_id":     "u-miss",
				"kind":       "override",
				"name":       "Parent offline unlock",
				"mode":       "play",
				"start_utc":  t2,
				"duration_s": 1800,
				"outcome":    "accepted: 30 min, Play Mode (hub_code)",
			},
			{
				"seq":        3,
				"kid_id":     "u-miss",
				"kind":       "game",
				"name":       "minecraft-demo",
				"mode":       "play",
				"start_utc":  t2,
				"duration_s": 600,
			},
		}
		for _, rec := range recs {
			b, _ := json.Marshal(rec)
			db.AddCompanionActivity("comp-test-1", "u-miss", int64(rec["seq"].(int)), string(b), db.NowISO())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed activity: %v", err)
	}

	// Kid and plain Standard User must get 403.
	wantStatus(t, e.do("GET", "/api/guilds/g-home/kids/u-miss/companion/digest?date="+today, nil, reqOpt{cookie: kid}), http.StatusForbidden, "")
	wantStatus(t, e.do("GET", "/api/guilds/g-home/kids/u-miss/companion/digest?date="+today, nil, reqOpt{cookie: plainAdult}), http.StatusForbidden, "")

	// Parent / owner gets 200 with both override entries sorted chronologically.
	var digest struct {
		Date      string `json:"date"`
		Records   int    `json:"records"`
		Games     []struct {
			Name    string  `json:"name"`
			Minutes float64 `json:"minutes"`
		} `json:"games"`
		Overrides []struct {
			Seq      int64   `json:"seq"`
			StartUTC string  `json:"start_utc"`
			Mode     string  `json:"mode"`
			Minutes  float64 `json:"minutes"`
			Status   string  `json:"status"`
			Outcome  string  `json:"outcome"`
		} `json:"overrides"`
	}
	res := e.do("GET", "/api/guilds/g-home/kids/u-miss/companion/digest?date="+today, nil, reqOpt{cookie: owner})
	wantStatus(t, res, http.StatusOK, "")
	res.json(t, &digest)

	if digest.Records != 3 {
		t.Fatalf("records = %d, want 3", digest.Records)
	}
	if len(digest.Overrides) != 2 {
		t.Fatalf("overrides len = %d, want 2", len(digest.Overrides))
	}
	if digest.Overrides[0].Status != "refused" || digest.Overrides[0].Outcome != "rejected_wrong_code" {
		t.Fatalf("override[0] = %+v, want refused/rejected_wrong_code", digest.Overrides[0])
	}
	if digest.Overrides[1].Status != "accepted" || digest.Overrides[1].Minutes != 30 || digest.Overrides[1].Mode != "play" {
		t.Fatalf("override[1] = %+v, want accepted/30/play", digest.Overrides[1])
	}
	if len(digest.Games) != 1 || digest.Games[0].Name != "minecraft-demo" || digest.Games[0].Minutes != 10 {
		t.Fatalf("games = %+v, want minecraft-demo 10 min", digest.Games)
	}
}
