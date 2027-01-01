package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"skeinworks/shim/internal/store"
)

func init() {
	prev := companionRoutes
	companionRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/retention", s.api(s.companionGetRetention))
		s.handle("PUT /api/guilds/{gid}/kids/{uid}/companion/retention", s.api(s.companionPutRetention))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/activity/clear", s.api(s.companionClearActivity))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/child-notice", s.api(s.companionGetChildNotice))
		s.handle("PUT /api/guilds/{gid}/kids/{uid}/companion/child-notice", s.api(s.companionPutChildNotice))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/chores/confirm", s.api(s.companionConfirmChore))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/digest/delivery", s.api(s.companionDigestDeliveryStatus))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/digest/deliver", s.api(s.companionPostDigestNow))
	}
}

// companionApplyRetention archives (never deletes) raw activity older than the Kid's retention.
// companionCarryRetention keeps a parent's saved retention choice in newly published plans.
func companionCarryRetention(db *store.DB, gid, kid string, plan map[string]any) {
	rt := db.CompanionRetentionFor(gid, kid)
	rep, _ := plan["reporting"].(map[string]any)
	if rep == nil {
		rep = map[string]any{}
	}
	if rt.UpdatedAt != "" {
		rep["retain_days"] = rt.RetainDays
	}
	if rt.ChildNotice != nil {
		rep["child_notice"] = *rt.ChildNotice
	}
	if rt.ClearBeforeUTC != "" {
		rep["clear_before_utc"] = rt.ClearBeforeUTC
	}
	plan["reporting"] = rep
}

// companionPlanWithRetention returns the stored plan with the saved retention applied (signed afterwards).
func companionPlanWithRetention(db *store.DB, gid, kid, planJSON string) json.RawMessage {
	rt := db.CompanionRetentionFor(gid, kid)
	if rt.UpdatedAt == "" && rt.ChildNotice == nil && rt.ClearBeforeUTC == "" {
		return json.RawMessage(planJSON)
	}
	var plan map[string]any
	if json.Unmarshal([]byte(planJSON), &plan) != nil {
		return json.RawMessage(planJSON)
	}
	companionCarryRetention(db, gid, kid, plan)
	raw, err := json.Marshal(plan)
	if err != nil {
		return json.RawMessage(planJSON)
	}
	canon, err := companionCanonical(raw)
	if err != nil {
		return json.RawMessage(planJSON)
	}
	return json.RawMessage(canon)
}

func companionApplyRetention(db *store.DB, gid, kid string) store.CompanionRetention {
	rt := db.CompanionRetentionFor(gid, kid)
	now := time.Now()
	db.ArchiveCompanionActivityOlderThan(kid, now.AddDate(0, 0, -rt.RetainDays), now)
	return rt
}

func companionRetentionView(db *store.DB, gid, kid string) map[string]any {
	rt := companionApplyRetention(db, gid, kid)
	vis, arch := db.CompanionActivityCounts(kid)
	return map[string]any{
		"kid_id": kid, "retain_days": rt.RetainDays, "default_retain_days": store.CompanionDefaultRetainDays,
		"min_retain_days": 1, "max_retain_days": 365, "digest_days": store.CompanionDigestDays,
		"visible_records": vis, "archived_records": arch, "cleared_at": rt.ClearedAt, "updated_at": rt.UpdatedAt,
	}
}

func (s *Server) companionGetRetention(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.retention"); err != nil {
			return err
		}
		out = companionRetentionView(t.db, gid, kid)
		return nil
	})
	return out, err
}

// companionRepublishPlan saves a new signed-policy version carrying the parent's saved reporting settings
// (retain_days, child_notice, clear_before_utc) so the child's computer picks them up on its next policy fetch.
func companionRepublishPlan(t *tx, gid, kid, me string) (int64, bool) {
	prev := t.db.LatestCompanionPlan(gid, kid)
	if prev == nil {
		return 0, false
	}
	var plan map[string]any
	if json.Unmarshal([]byte(prev.PlanJSON), &plan) != nil {
		return 0, false
	}
	companionCarryRetention(t.db, gid, kid, plan)
	version := prev.PolicyVersion + 1
	plan["policy_version"] = version
	raw, err := json.Marshal(plan)
	if err != nil {
		return 0, false
	}
	canon, err := companionCanonical(raw)
	if err != nil {
		return 0, false
	}
	t.db.AddCompanionPlan(&store.CompanionPlan{WorkspaceID: gid, KidID: kid, PolicyVersion: version, Tier: prev.Tier, PlanJSON: string(canon), AuthorID: me, ApprovedBy: me, CreatedAt: t.db.NowISO()})
	return version, true
}

// companionRepublishPlanWithRetention saves a new signed-policy version carrying retain_days so the
// child's computer picks up the shortened retention on its next policy fetch.
func companionRepublishPlanWithRetention(t *tx, gid, kid, me string, days int) (int64, bool) {
	prev := t.db.LatestCompanionPlan(gid, kid)
	if prev == nil {
		return 0, false
	}
	var plan map[string]any
	if json.Unmarshal([]byte(prev.PlanJSON), &plan) != nil {
		return 0, false
	}
	rep, _ := plan["reporting"].(map[string]any)
	if rep == nil {
		rep = map[string]any{}
	}
	rep["retain_days"] = days
	plan["reporting"] = rep
	version := prev.PolicyVersion + 1
	plan["policy_version"] = version
	raw, err := json.Marshal(plan)
	if err != nil {
		return 0, false
	}
	canon, err := companionCanonical(raw)
	if err != nil {
		return 0, false
	}
	t.db.AddCompanionPlan(&store.CompanionPlan{WorkspaceID: gid, KidID: kid, PolicyVersion: version, Tier: prev.Tier, PlanJSON: string(canon), AuthorID: me, ApprovedBy: me, CreatedAt: t.db.NowISO()})
	return version, true
}

func (s *Server) companionPutRetention(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		RetainDays int `json:"retain_days"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.retention"); err != nil {
			return err
		}
		if body.RetainDays < 1 || body.RetainDays > 365 {
			return fail(http.StatusBadRequest, "Keep detailed activity for between 1 and 365 days")
		}
		before := t.db.CompanionRetentionFor(gid, kid).RetainDays
		t.db.SetCompanionRetainDays(gid, kid, body.RetainDays, me, t.db.NowISO())
		version, bumped := companionRepublishPlanWithRetention(t, gid, kid, me, body.RetainDays)
		out = companionRetentionView(t.db, gid, kid)
		out["policy_version"] = version
		out["sent_to_companion"] = bumped
		t.audit(gid, "companion.retention", kid, fmt.Sprintf("Activity retention changed from %d to %d days (older detail archived, not deleted)", before, body.RetainDays), "allowed")
		return nil
	})
	return out, err
}

func (s *Server) companionClearActivity(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.activity.clear"); err != nil {
			return err
		}
		now := t.db.NowISO()
		n := t.db.ArchiveAllCompanionActivity(kid, now)
		t.db.MarkCompanionCleared(gid, kid, me, now)
		t.db.SetCompanionClearBefore(gid, kid, now, me, now)
		version, bumped := companionRepublishPlan(t, gid, kid, me)
		out = companionRetentionView(t.db, gid, kid)
		out["archived_now"] = n
		out["clear_before_utc"] = now
		out["policy_version"] = version
		out["sent_to_companion"] = bumped
		t.audit(gid, "companion.activity.clear", kid, fmt.Sprintf("Activity reports cleared from view: %d record(s) moved to the archive (kept, not deleted); the child's computer archives its local copies on its next sync", n), "allowed")
		return nil
	})
	return out, err
}

func companionChildNoticeView(db *store.DB, gid, kid string) map[string]any {
	rt := db.CompanionRetentionFor(gid, kid)
	on := rt.ChildNotice == nil || *rt.ChildNotice
	return map[string]any{"kid_id": kid, "child_notice": on, "default_child_notice": true}
}

func (s *Server) companionGetChildNotice(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.child_notice"); err != nil {
			return err
		}
		out = companionChildNoticeView(t.db, gid, kid)
		return nil
	})
	return out, err
}

// companionPutChildNotice saves the parent's choice and publishes a new signed policy version carrying
// reporting.child_notice so the child's computer shows or hides the notice on its next sync.
func (s *Server) companionPutChildNotice(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		ChildNotice *bool `json:"child_notice"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.child_notice"); err != nil {
			return err
		}
		if body.ChildNotice == nil {
			return fail(http.StatusBadRequest, "Choose whether to show the monitoring notice on the child's computer")
		}
		before := companionChildNoticeView(t.db, gid, kid)["child_notice"].(bool)
		t.db.SetCompanionChildNotice(gid, kid, *body.ChildNotice, me, t.db.NowISO())
		version, bumped := companionRepublishPlan(t, gid, kid, me)
		out = companionChildNoticeView(t.db, gid, kid)
		out["policy_version"] = version
		out["sent_to_companion"] = bumped
		word := func(b bool) string {
			if b {
				return "shown"
			}
			return "hidden"
		}
		t.audit(gid, "companion.child_notice", kid, fmt.Sprintf("Monitoring notice on the child's computer changed from %s to %s", word(before), word(*body.ChildNotice)), "allowed")
		return nil
	})
	return out, err
}
