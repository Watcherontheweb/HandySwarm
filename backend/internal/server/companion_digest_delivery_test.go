package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCompanionScheduledDigestDeliveryOncePerDay(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token, "username": "plain-adult-digest", "display_name": "Plain Adult", "password": "AdultPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	plain := cookieOf(t, r)
	base := "/api/guilds/g-home/kids/u-miss/companion"
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "custom", "plan": map[string]any{
		"timezone": "America/Denver", "reporting": map[string]any{"daily_digest_time": "20:00"}}},
		reqOpt{cookie: owner}), http.StatusOK, "")

	loc, _ := time.LoadLocation("America/Denver")
	before := time.Date(2026, 12, 25, 19, 59, 0, 0, loc)
	due := time.Date(2026, 12, 25, 20, 0, 30, 0, loc)
	if n, err := e.srv.DeliverDueDailyDigests(context.Background(), before); err != nil || n != 0 {
		t.Fatalf("before digest time: n=%d err=%v", n, err)
	}
	if n, err := e.srv.DeliverDueDailyDigests(context.Background(), due); err != nil || n != 1 {
		t.Fatalf("at digest time: n=%d err=%v", n, err)
	}
	if n, _ := e.srv.DeliverDueDailyDigests(context.Background(), due.Add(5*time.Minute)); n != 0 {
		t.Fatalf("second tick delivered again: n=%d", n)
	}
	if n, _ := e.srv.DeliverDueDailyDigests(context.Background(), due.Add(3*time.Hour)); n != 0 {
		t.Fatalf("later tick delivered again: n=%d", n)
	}

	var st map[string]any
	rr := e.do("GET", base+"/digest/delivery", nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &st)
	if st["last_trigger"] != "scheduled" || st["last_date"] != "2026-12-25" || st["scheduled_time"] != "20:00" {
		t.Fatalf("delivery status = %v", st)
	}
	chID, _ := st["channel_id"].(string)
	if chID == "" {
		t.Fatalf("no digest channel: %v", st)
	}
	chans := []string{chID, "dm-th"}
	rr = e.do("GET", "/api/channels/dm-th/messages", nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	if !strings.Contains(string(rr.body), "Daily digest for") {
		t.Fatalf("digest message missing: %s", string(rr.body))
	}
	for _, c := range []string{kid, plain} {
		for _, ch := range chans {
			rr = e.do("GET", "/api/channels/"+ch+"/messages", nil, reqOpt{cookie: c})
			if rr.status != http.StatusForbidden && rr.status != http.StatusNotFound {
				t.Fatalf("non-parent read digest chat %s: %d", ch, rr.status)
			}
		}
		wantStatus(t, e.do("GET", base+"/digest/delivery", nil, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/digest/deliver", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
	}

	// Manual post works and does not block or duplicate the automatic one.
	wantStatus(t, e.do("POST", base+"/digest/deliver", map[string]any{"date": "2026-12-26"}, reqOpt{cookie: owner}), http.StatusOK, "")
	next := time.Date(2026, 12, 26, 20, 1, 0, 0, loc)
	if n, _ := e.srv.DeliverDueDailyDigests(context.Background(), next); n != 1 {
		t.Fatalf("next day scheduled digest: n=%d", n)
	}
	if n, _ := e.srv.DeliverDueDailyDigests(context.Background(), next.Add(time.Hour)); n != 0 {
		t.Fatalf("next day delivered twice: n=%d", n)
	}
}
