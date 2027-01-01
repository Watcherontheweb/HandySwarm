package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestCompanionChoreConfirmPermissionsAndPlanOptions(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token, "username": "plain-adult-chores", "display_name": "Plain Adult", "password": "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plain := cookieOf(t, r)
	base := "/api/guilds/g-home/kids/u-miss/companion"
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "guided_middle"}, reqOpt{cookie: owner}), http.StatusOK, "")

	for _, c := range []string{kid, plain} {
		wantStatus(t, e.do("POST", base+"/chores/confirm", map[string]any{"chore_id": "chore_dishes"}, reqOpt{cookie: c}), http.StatusForbidden, "")
	}
	// Parent, but no linked computer yet.
	wantStatus(t, e.do("POST", base+"/chores/confirm", map[string]any{"chore_id": "chore_dishes"}, reqOpt{cookie: owner}), http.StatusConflict, "")

	var view map[string]any
	rr := e.do("GET", base, nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &view)
	cc, _ := view["chore_confirmations"].(map[string]any)
	chores, _ := cc["chores"].([]any)
	if len(chores) != 1 || cc["cutoff"] != "17:00" {
		t.Fatalf("chore view = %v", cc)
	}

	// Custom plan with the extra options is accepted and stored.
	plan := map[string]any{
		"time": map[string]any{"bank_cap_min": 180, "warnings_min": []int{15, 5}, "save_grace_min": 3, "holiday_dates": []string{"2026-12-25"},
			"daily_allowance_min": map[string]any{"school_day": 60, "weekend": 90, "holiday": 120}},
		"earning": map[string]any{"school_trickle": map[string]any{"daily_cap_min": 25},
			"chore_before_play_multiplier": map[string]any{"factor": 1.5, "before_local_time": "16:30"},
			"chores":                       []map[string]any{{"id": "chore_dishes", "label": "Dishes", "reward_min": 10}, {"id": "chore_room", "label": "Tidy room", "reward_min": 15}}},
		"requests":  map[string]any{"child_can_request_more_time": true, "max_request_min": 45, "max_requests_per_day": 2, "request_expiry_min": 60},
		"reporting": map[string]any{"daily_digest_time": "19:30"},
		"swarm":     map[string]any{"keep_awake_for_swarm": true, "school_mode_swarm_work": "low_priority"},
	}
	rr = e.do("PUT", base+"/plan", map[string]any{"tier": "custom", "plan": plan}, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr = e.do("GET", base, nil, reqOpt{cookie: owner})
	rr.json(t, &view)
	stored, _ := view["plan"].(map[string]any)
	tm, _ := stored["time"].(map[string]any)
	if tm["bank_cap_min"] != float64(180) {
		b, _ := json.Marshal(stored["time"])
		t.Fatalf("bank cap not stored: %s", b)
	}
	cc, _ = view["chore_confirmations"].(map[string]any)
	if chores, _ = cc["chores"].([]any); len(chores) != 2 || cc["cutoff"] != "16:30" {
		t.Fatalf("edited chore list not shown: %v", cc)
	}

	bad := []map[string]any{
		{"time": map[string]any{"bank_cap_min": -1}},
		{"time": map[string]any{"holiday_dates": []string{"Dec 25"}}},
		{"time": map[string]any{"save_grace_min": 90}},
		{"earning": map[string]any{"chore_before_play_multiplier": map[string]any{"before_local_time": "5pm"}}},
		{"earning": map[string]any{"chores": []map[string]any{{"id": "x", "label": "", "reward_min": 5}}}},
		{"requests": map[string]any{"max_request_min": 0}},
		{"reporting": map[string]any{"daily_digest_time": "25:00"}},
		{"swarm": map[string]any{"school_mode_swarm_work": "turbo"}},
	}
	for i, b := range bad {
		wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "custom", "plan": b}, reqOpt{cookie: owner}), http.StatusBadRequest, "")
		_ = i
	}
}
