package server

import (
	"encoding/json"

	"net/http"
	"skeinworks/shim/internal/store"
	"strings"
	"testing"
)

type pdDraftResp struct {
	Draft *struct {
		DraftID    string         `json:"draft_id"`
		Status     string         `json:"status"`
		Source     string         `json:"source"`
		Summary    string         `json:"summary"`
		ApprovalID string         `json:"approval_id"`
		MessageID  string         `json:"message_id"`
		ChannelID  string         `json:"channel_id"`
		Plan       map[string]any `json:"plan"`
		Published  int64          `json:"published_version"`
	} `json:"draft"`
	Reply string `json:"reply"`
}

func pdActive(t *testing.T, e *env, gid, kid string) (int64, map[string]any) {
	t.Helper()
	var v int64
	var plan map[string]any
	_ = e.db.Update(func(db *store.DB) error {
		if p := db.LatestCompanionPlan(gid, kid); p != nil {
			v = p.PolicyVersion
			_ = json.Unmarshal([]byte(p.PlanJSON), &plan)
		}
		return nil
	})
	return v, plan
}

func pdAllowance(plan map[string]any, key string) float64 {
	f, _ := toF(pmap(pmap(plan["time"])["daily_allowance_min"])[key])
	return f
}

func pdPlainAdult(t *testing.T, e *env, owner, name string) string {
	t.Helper()
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{"minor": false}, reqOpt{cookie: owner}).json(t, &inv)
	r := e.do("POST", "/api/auth/enroll", map[string]any{"invite_token": inv.Token, "username": name, "display_name": "Plain Adult", "password": "AdultPass123!@#"}, reqOpt{})
	wantStatus(t, r, http.StatusOK, "")
	return cookieOf(t, r)
}

func TestCompanionPlanDraftPlainEnglishAndFollowUp(t *testing.T) {
	base := map[string]any{"time": map[string]any{"daily_allowance_min": map[string]any{"school_day": 60.0, "weekend": 90.0, "holiday": 90.0},
		"bedtime_lock": map[string]any{"start": "20:30", "end": "06:30"}},
		"earning":  map[string]any{"chores": []any{map[string]any{"id": "chore_dishes", "label": "Dishes", "reward_min": 10.0}}},
		"requests": map[string]any{"child_can_request_more_time": true}}
	plan, changes, _ := planDraftFromText(base, "45 minutes on school days, 90 minutes on weekends, bedtime at 8:30 PM, 15 minutes for Dishes before 5 PM, no asking for extra time")
	if pdAllowance(plan, "school_day") != 45 || pdAllowance(plan, "weekend") != 90 {
		t.Fatalf("allowances: %v changes=%v", pmap(plan["time"])["daily_allowance_min"], changes)
	}
	if s, _ := pmap(pmap(plan["time"])["bedtime_lock"])["start"].(string); s != "20:30" {
		t.Fatalf("bedtime start = %q", s)
	}
	chores, _ := toList(pmap(plan["earning"])["chores"])
	if rw, _ := toF(pmap(chores[0])["reward_min"]); rw != 15 {
		t.Fatalf("dishes reward = %v", rw)
	}
	if s, _ := pmap(pmap(plan["earning"])["chore_before_play_multiplier"])["before_local_time"].(string); s != "17:00" {
		t.Fatalf("cutoff = %q", s)
	}
	if v, _ := pmap(plan["requests"])["child_can_request_more_time"].(bool); v {
		t.Fatalf("asking for more time should be off")
	}
	next, changes2, _ := planDraftFromText(plan, "actually make weekends 2 hours")
	if pdAllowance(next, "weekend") != 120 || pdAllowance(next, "school_day") != 45 {
		t.Fatalf("follow-up: %v changes=%v", pmap(next["time"])["daily_allowance_min"], changes2)
	}
	if _, err := planDraftFromJSON(base, "`"+"{not json"); err == nil {
		t.Fatalf("bad JSON accepted")
	}
	if _, err := planDraftFromJSON(base, `{"schema":"other"}`); err == nil {
		t.Fatalf("wrong schema accepted")
	}
}

func TestCompanionPlanDesignDraftApprovalFlow(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	plain := pdPlainAdult(t, e, owner, "plain-adult-plans")
	base := "/api/guilds/g-home/kids/u-miss/companion"
	wantStatus(t, e.do("PUT", base+"/plan", map[string]any{"tier": "guided_middle"}, reqOpt{cookie: owner}), http.StatusOK, "")
	v0, p0 := pdActive(t, e, "g-home", "u-miss")

	// Parent opens the plan designer chat.
	var start struct {
		ChannelID string `json:"channel_id"`
	}
	r := e.do("POST", base+"/plan-design", map[string]any{}, reqOpt{cookie: owner})
	wantStatus(t, r, http.StatusOK, "")
	r.json(t, &start)
	if start.ChannelID == "" {
		t.Fatalf("no channel")
	}

	// Parent describes a plan in chat; the built-in assistant drafts it and posts an approval card.
	wantStatus(t, e.do("POST", "/api/channels/"+start.ChannelID+"/messages", map[string]string{"content": "45 minutes on school days, 90 minutes on weekends, bedtime at 8:30 PM, 15 minutes for Dishes before 5 PM, no asking for extra time"}, reqOpt{cookie: owner}), http.StatusOK, "")
	var list struct {
		Drafts []map[string]any `json:"drafts"`
	}
	e.do("GET", base+"/plan-drafts", nil, reqOpt{cookie: owner}).json(t, &list)
	if len(list.Drafts) != 1 || list.Drafts[0]["status"] != "pending" {
		t.Fatalf("drafts after chat message: %v", list.Drafts)
	}
	first := list.Drafts[0]["draft_id"].(string)
	cardMsg, _ := list.Drafts[0]["message_id"].(string)
	approvalID, _ := list.Drafts[0]["approval_id"].(string)
	msgs := e.do("GET", "/api/channels/"+start.ChannelID+"/messages", nil, reqOpt{cookie: owner})
	if !strings.Contains(string(msgs.body), "Here is the plan I drafted") || !strings.Contains(string(msgs.body), `"kind":"approval"`) {
		t.Fatalf("approval card missing: %s", string(msgs.body))
	}
	if !strings.Contains(list.Drafts[0]["summary"].(string), "School-day play time") {
		t.Fatalf("summary = %v", list.Drafts[0]["summary"])
	}
	// Drafting never changes the active plan.
	if v, _ := pdActive(t, e, "g-home", "u-miss"); v != v0 {
		t.Fatalf("active plan changed while draft pending: %d -> %d", v0, v)
	}

	// Kid and plain Standard User are refused everywhere and cannot read the parent chat.
	for _, c := range []string{kid, plain} {
		wantStatus(t, e.do("POST", base+"/plan-design", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("GET", base+"/plan-drafts", nil, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/plan-drafts", map[string]any{"text": "weekends 3 hours"}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/plan-drafts/"+first+"/approve", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", base+"/plan-drafts/"+first+"/reject", map[string]any{}, reqOpt{cookie: c}), http.StatusForbidden, "")
		wantStatus(t, e.do("POST", "/api/approvals/"+approvalID, map[string]any{"decision": "approve"}, reqOpt{cookie: c}), http.StatusForbidden, "")
		rr := e.do("GET", "/api/channels/"+start.ChannelID+"/messages", nil, reqOpt{cookie: c})
		if rr.status != http.StatusNotFound && rr.status != http.StatusForbidden {
			t.Fatalf("non-parent read plan chat: %d", rr.status)
		}
		rr = e.do("PUT", "/api/channels/"+start.ChannelID+"/messages/"+cardMsg+"/reactions/%F0%9F%91%8D", nil, reqOpt{cookie: c})
		if rr.status < 400 {
			t.Fatalf("non-parent reaction accepted: %d", rr.status)
		}
	}
	if v, _ := pdActive(t, e, "g-home", "u-miss"); v != v0 {
		t.Fatalf("active plan changed by non-parent attempt")
	}

	// Parent rejects with thumbs-down: draft rejected, active plan unchanged.
	wantStatus(t, e.do("PUT", "/api/channels/"+start.ChannelID+"/messages/"+cardMsg+"/reactions/%F0%9F%91%8E", nil, reqOpt{cookie: owner}), http.StatusOK, "")
	e.do("GET", base+"/plan-drafts", nil, reqOpt{cookie: owner}).json(t, &list)
	if list.Drafts[0]["status"] != "rejected" {
		t.Fatalf("draft not rejected: %v", list.Drafts[0])
	}
	if v, p := pdActive(t, e, "g-home", "u-miss"); v != v0 || pdAllowance(p, "school_day") != pdAllowance(p0, "school_day") {
		t.Fatalf("active plan changed after rejection")
	}
	// Re-deciding a rejected draft is refused.
	wantStatus(t, e.do("POST", base+"/plan-drafts/"+first+"/approve", map[string]any{}, reqOpt{cookie: owner}), http.StatusConflict, "")
	wantStatus(t, e.do("POST", "/api/approvals/"+approvalID, map[string]any{"decision": "approve"}, reqOpt{cookie: owner}), http.StatusConflict, "")

	// Follow-up tweak builds on the rejected draft and makes a new card.
	wantStatus(t, e.do("POST", "/api/channels/"+start.ChannelID+"/messages", map[string]string{"content": "actually make weekends 2 hours"}, reqOpt{cookie: owner}), http.StatusOK, "")
	e.do("GET", base+"/plan-drafts", nil, reqOpt{cookie: owner}).json(t, &list)
	if len(list.Drafts) != 2 || list.Drafts[0]["status"] != "pending" {
		t.Fatalf("follow-up drafts: %v", list.Drafts)
	}
	second := list.Drafts[0]["draft_id"].(string)
	card2, _ := list.Drafts[0]["message_id"].(string)
	plan2, _ := list.Drafts[0]["plan"].(map[string]any)
	if pdAllowance(plan2, "weekend") != 120 || pdAllowance(plan2, "school_day") != 45 {
		t.Fatalf("follow-up plan allowances: %v", pmap(plan2["time"])["daily_allowance_min"])
	}
	if v, _ := pdActive(t, e, "g-home", "u-miss"); v != v0 {
		t.Fatalf("active plan changed while second draft pending")
	}

	// Parent approves with thumbs-up: signed plan published as the next version.
	wantStatus(t, e.do("PUT", "/api/channels/"+start.ChannelID+"/messages/"+card2+"/reactions/%F0%9F%91%8D", nil, reqOpt{cookie: owner}), http.StatusOK, "")
	v1, p1 := pdActive(t, e, "g-home", "u-miss")
	if v1 != v0+1 || pdAllowance(p1, "weekend") != 120 || pdAllowance(p1, "school_day") != 45 {
		t.Fatalf("published plan: version %d (was %d), allowances %v", v1, v0, pmap(p1["time"])["daily_allowance_min"])
	}
	if v, _ := pmap(p1["requests"])["child_can_request_more_time"].(bool); v {
		t.Fatalf("published plan lost the earlier wish to turn off time requests")
	}
	e.do("GET", base+"/plan-drafts", nil, reqOpt{cookie: owner}).json(t, &list)
	if list.Drafts[0]["status"] != "approved" {
		t.Fatalf("second draft not approved: %v", list.Drafts[0])
	}
	// Re-approving is refused and does not publish again.
	wantStatus(t, e.do("POST", base+"/plan-drafts/"+second+"/approve", map[string]any{}, reqOpt{cookie: owner}), http.StatusConflict, "")
	wantStatus(t, e.do("POST", base+"/plan-drafts/"+second+"/reject", map[string]any{}, reqOpt{cookie: owner}), http.StatusConflict, "")
	if v, _ := pdActive(t, e, "g-home", "u-miss"); v != v1 {
		t.Fatalf("re-approval published again: %d", v)
	}

	// A governess-plan-v1 block is validated; a bad block is refused without a draft.
	var bad pdDraftResp
	rb := e.do("POST", base+"/plan-drafts", map[string]any{"text": `{"schema":"governess-plan-v1","time":{"bank_cap_min":-5}}`}, reqOpt{cookie: owner})
	wantStatus(t, rb, http.StatusOK, "")
	rb.json(t, &bad)
	if bad.Draft != nil || !strings.Contains(bad.Reply, "could not use") {
		t.Fatalf("bad draft not refused: %s", rb.body)
	}
	var good pdDraftResp
	rg := e.do("POST", base+"/plan-drafts", map[string]any{"text": "Here is the draft:\n" + pdFence() + "json\n" + `{"schema":"governess-plan-v1","time":{"daily_allowance_min":{"holiday":150}}}` + "\n" + pdFence()}, reqOpt{cookie: owner})
	wantStatus(t, rg, http.StatusOK, "")
	rg.json(t, &good)
	if good.Draft == nil || good.Draft.Source != "agent_json" || good.Draft.Status != "pending" || pdAllowance(good.Draft.Plan, "holiday") != 150 {
		t.Fatalf("agent JSON draft: %s", rg.body)
	}
	if v, _ := pdActive(t, e, "g-home", "u-miss"); v != v1 {
		t.Fatalf("JSON draft changed active plan")
	}
	// Approve through the button endpoint.
	wantStatus(t, e.do("POST", "/api/approvals/"+good.Draft.ApprovalID, map[string]any{"decision": "approve"}, reqOpt{cookie: owner}), http.StatusOK, "")
	if v, p := pdActive(t, e, "g-home", "u-miss"); v != v1+1 || pdAllowance(p, "holiday") != 150 {
		t.Fatalf("button approval did not publish: %d", v)
	}

	var auditHit bool
	_ = e.db.View(func(db *store.DB) error {
		for _, a := range db.AuditOf("g-home", 500) {
			if a.Action == "companion.plan_draft_approved" {
				auditHit = true
			}
		}
		return nil
	})
	if !auditHit {
		t.Fatalf("approval audit entry missing")
	}
}
