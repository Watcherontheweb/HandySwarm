package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCompanionScheduledWeeklyDigestDeliveryOnSunday(t *testing.T) {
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
	plain := cookieOf(t, r)
	base := "/api/guilds/g-home/kids/u-miss/companion"
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "custom", "plan": map[string]any{
		"timezone": "America/Denver", "reporting": map[string]any{"daily_digest_time": "20:00"}}},
		reqOpt{cookie: owner}), http.StatusOK, "")

	loc, _ := time.LoadLocation("America/Denver")
	// Saturday Dec 26, 2026 after the digest time: no weekly digest.
	sat := time.Date(2026, 12, 26, 21, 0, 0, 0, loc)
	if sat.Weekday() != time.Saturday {
		t.Fatalf("fixture date is %s", sat.Weekday())
	}
	if n, err := e.srv.DeliverDueWeeklyDigests(context.Background(), sat); err != nil || n != 0 {
		t.Fatalf("Saturday: n=%d err=%v", n, err)
	}
	// Sunday Dec 27, 2026 before the digest time: not yet.
	early := time.Date(2026, 12, 27, 19, 59, 0, 0, loc)
	if early.Weekday() != time.Sunday {
		t.Fatalf("fixture date is %s", early.Weekday())
	}
	if n, err := e.srv.DeliverDueWeeklyDigests(context.Background(), early); err != nil || n != 0 {
		t.Fatalf("Sunday before digest time: n=%d err=%v", n, err)
	}
	due := time.Date(2026, 12, 27, 20, 0, 30, 0, loc)
	if n, err := e.srv.DeliverDueWeeklyDigests(context.Background(), due); err != nil || n != 1 {
		t.Fatalf("Sunday at digest time: n=%d err=%v", n, err)
	}
	// Later ticks, including a simulated restart (the record lives in SQLite), never double-post.
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), due.Add(5*time.Minute)); n != 0 {
		t.Fatalf("second tick delivered again: n=%d", n)
	}
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), due.Add(3*time.Hour)); n != 0 {
		t.Fatalf("later tick delivered again: n=%d", n)
	}
	// Monday: nothing.
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), time.Date(2026, 12, 28, 21, 0, 0, 0, loc)); n != 0 {
		t.Fatalf("Monday delivered: n=%d", n)
	}

	var st struct {
		Weekly map[string]any `json:"weekly"`
	}
	rr := e.do("GET", base+"/digest/delivery", nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	rr.json(t, &st)
	if st.Weekly["last_trigger"] != "scheduled" || st.Weekly["last_week_end"] != "2026-12-27" {
		t.Fatalf("weekly delivery status = %v", st.Weekly)
	}
	chID, _ := st.Weekly["channel_id"].(string)
	if chID == "" {
		t.Fatalf("no weekly digest channel: %v", st.Weekly)
	}
	rr = e.do("GET", "/api/channels/dm-th/messages", nil, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	if !strings.Contains(string(rr.body), "Weekly digest for") || !strings.Contains(string(rr.body), "Dec 21, 2026 to Dec 27, 2026") {
		t.Fatalf("weekly digest message missing: %s", string(rr.body))
	}
	for _, c := range []string{kid, plain} {
		rr = e.do("GET", "/api/channels/dm-th/messages", nil, reqOpt{cookie: c})
		if rr.status != http.StatusForbidden && rr.status != http.StatusNotFound {
			t.Fatalf("non-parent read weekly digest chat: %d", rr.status)
		}
		wantStatus(t, e.do("POST", base+"/digest/deliver", map[string]any{"kind": "weekly"}, reqOpt{cookie: c}), http.StatusForbidden, "")
	}

	// Manual weekly post works, is recorded as manual, and does not block the next Sunday's automatic one.
	rr = e.do("POST", base+"/digest/deliver", map[string]any{"kind": "weekly", "date": "2026-12-30"}, reqOpt{cookie: owner})
	wantStatus(t, rr, http.StatusOK, "")
	var mp struct {
		Posted  bool           `json:"posted"`
		Kind    string         `json:"kind"`
		WeekEnd string         `json:"week_end"`
		Summary string         `json:"summary"`
		Weekly  map[string]any `json:"weekly"`
	}
	rr.json(t, &mp)
	if !mp.Posted || mp.Kind != "weekly" || mp.WeekEnd != "2026-12-30" || !strings.Contains(mp.Summary, "Weekly digest for") {
		t.Fatalf("manual weekly post = %+v", mp)
	}
	if mp.Weekly["last_trigger"] != "manual" || mp.Weekly["last_week_end"] != "2026-12-30" {
		t.Fatalf("manual weekly status = %v", mp.Weekly)
	}
	wantStatus(t, e.do("POST", base+"/digest/deliver", map[string]any{"kind": "monthly"}, reqOpt{cookie: owner}), http.StatusBadRequest, "")
	next := time.Date(2027, 1, 3, 20, 1, 0, 0, loc)
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), next); n != 1 {
		t.Fatalf("next Sunday scheduled weekly digest: n=%d", n)
	}
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), next.Add(time.Hour)); n != 0 {
		t.Fatalf("next Sunday delivered twice: n=%d", n)
	}

	// A cleared daily digest time turns the automatic weekly digest off too.
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "custom", "plan": map[string]any{
		"timezone": "America/Denver", "reporting": map[string]any{"daily_digest_time": ""}}},
		reqOpt{cookie: owner}), http.StatusOK, "")
	if n, _ := e.srv.DeliverDueWeeklyDigests(context.Background(), time.Date(2027, 1, 10, 23, 0, 0, 0, loc)); n != 0 {
		t.Fatalf("cleared digest time still delivered: n=%d", n)
	}
}
