package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- automatic scheduled weekly digest delivery

func fmtDay(day string) string {
	if t, err := time.Parse("2006-01-02", day); err == nil {
		return t.Format("Jan 2, 2006")
	}
	return day
}

// companionWeeklyDigestText builds the concise plain-English weekly digest message for one child.
func companionWeeklyDigestText(name string, d map[string]any) string {
	start, _ := d["start_date"].(string)
	end, _ := d["end_date"].(string)
	bal := pmap(d["balance"])
	left := "not reported yet"
	if known, _ := bal["known"].(bool); known {
		left = fmtMin(bal["balance_min"]) + " min"
	}
	chores, _ := d["chores"].([]map[string]any)
	bonuses, _ := d["bonuses"].([]map[string]any)
	var bonusMin float64
	for _, b := range bonuses {
		f, _ := toF(b["minutes"])
		bonusMin += f
	}
	unlocks := 0
	if ov, ok := d["overrides"].([]map[string]any); ok {
		for _, o := range ov {
			if o["status"] == "accepted" {
				unlocks++
			}
		}
	}
	lines := []string{
		fmt.Sprintf("Weekly digest for %s (%s to %s)", name, fmtDay(start), fmtDay(end)),
		fmt.Sprintf("Play time used this week: %s min. Play time left now: %s.", fmtMin(d["play_used_min"]), left),
		fmt.Sprintf("Chores confirmed: %d (%s min). Parent bonuses: %d (%s min). Offline unlocks by a parent: %d.", len(chores), fmtMin(d["chore_min"]), len(bonuses), fmtMin(bonusMin), unlocks),
		"Top games: " + topNames(d["games"], 3) + ". Top apps: " + topNames(d["apps"], 3) + ". Top sites: " + topNames(d["sites"], 3) + ".",
	}
	return strings.Join(lines, "\n")
}

// DeliverDueWeeklyDigests posts the automatic weekly digest for every child with a saved companion plan when
// the child's local day is Sunday, the local time has reached the plan's daily digest time, and the weekly
// digest for that Sunday was not posted yet. Children whose daily digest time was cleared are skipped.
// The scheduled record is unique per (workspace, child, Sunday date), so restarts never double-post.
func (s *Server) DeliverDueWeeklyDigests(ctx context.Context, now time.Time) (int, error) {
	n := 0
	err := s.update("", func(t *tx) error {
		for _, pair := range t.db.CompanionPlanKids() {
			if ctx != nil && ctx.Err() != nil {
				return nil
			}
			gid, kid := pair[0], pair[1]
			if t.db.Guild(gid) == nil || t.db.Member(gid, kid) == nil || !companionIsKid(t.db, kid) {
				continue
			}
			p := t.db.LatestCompanionPlan(gid, kid)
			if p == nil {
				continue
			}
			var plan map[string]any
			if json.Unmarshal([]byte(p.PlanJSON), &plan) != nil {
				continue
			}
			at := companionDigestTime(plan)
			if at == "" || !planHHMM.MatchString(at) {
				continue
			}
			local := now.In(companionPlanLocation(plan))
			if local.Weekday() != time.Sunday || local.Format("15:04") < at {
				continue
			}
			end := local.Format("2006-01-02")
			if t.db.CompanionScheduledWeeklyDigestDelivered(gid, kid, end) {
				continue
			}
			companionApplyRetention(t.db, gid, kid)
			endT, _ := time.Parse("2006-01-02", end)
			text := companionWeeklyDigestText(companionKidName(t.db, kid), companionWeeklyDigestData(t, kid, endT, end))
			chs := companionPostDigest(t, gid, kid, text)
			if len(chs) == 0 {
				continue
			}
			if t.db.AddCompanionWeeklyDigestDelivery(store.CompanionWeeklyDigestDelivery{WorkspaceID: gid, KidID: kid, WeekEnd: end, Trigger: "scheduled",
				DeliveredAt: now.UTC().Format(time.RFC3339), ChannelIDs: strings.Join(chs, ","), Summary: text}) {
				t.audit(gid, "companion.weekly_digest_delivered", kid, "Automatic weekly digest for the week ending "+end+" posted to the parent-only digest chat", "allowed")
				n++
			}
		}
		return nil
	})
	return n, err
}

func companionWeeklyDigestDeliveryView(db *store.DB, gid, kid string) map[string]any {
	plan := companionPlanMap(db, gid, kid)
	v := map[string]any{"scheduled_time": companionDigestTime(plan), "scheduled_day": "Sunday", "deliveries": []map[string]any{}}
	list := []map[string]any{}
	for i, d := range db.CompanionWeeklyDigestDeliveriesForKid(gid, kid, 10) {
		chs := []string{}
		if d.ChannelIDs != "" {
			chs = strings.Split(d.ChannelIDs, ",")
		}
		list = append(list, map[string]any{"week_end": d.WeekEnd, "trigger": d.Trigger, "delivered_at": d.DeliveredAt, "channel_ids": chs})
		if i == 0 {
			v["last_delivered_at"] = d.DeliveredAt
			v["last_trigger"] = d.Trigger
			v["last_week_end"] = d.WeekEnd
			if len(chs) > 0 {
				v["channel_id"] = chs[0]
			}
		}
	}
	v["deliveries"] = list
	return v
}

// companionPostWeeklyDigestNow posts the 7-day weekly digest ending on the given date (default: the child's
// local today) to the parent's private chat. It is recorded as a manual delivery, so the automatic Sunday
// delivery still happens once at the scheduled time.
func companionPostWeeklyDigestNow(t *tx, s *Server, gid, kid, date string) (map[string]any, error) {
	plan := companionPlanMap(t.db, gid, kid)
	end := strings.TrimSpace(date)
	if end == "" {
		end = s.opt.Now().In(companionPlanLocation(plan)).Format("2006-01-02")
	}
	endT, err := time.Parse("2006-01-02", end)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "date must look like 2026-12-27")
	}
	companionApplyRetention(t.db, gid, kid)
	text := companionWeeklyDigestText(companionKidName(t.db, kid), companionWeeklyDigestData(t, kid, endT, end))
	chs := companionPostDigest(t, gid, kid, text)
	if len(chs) == 0 {
		return nil, fail(http.StatusConflict, "No parent is available to receive the digest")
	}
	t.db.AddCompanionWeeklyDigestDelivery(store.CompanionWeeklyDigestDelivery{WorkspaceID: gid, KidID: kid, WeekEnd: end, Trigger: "manual",
		DeliveredAt: s.opt.Now().UTC().Format(time.RFC3339), ChannelIDs: strings.Join(chs, ","), Summary: text})
	t.audit(gid, "companion.weekly_digest_delivered", kid, "Parent posted the weekly digest for the week ending "+end+" now", "allowed")
	out := companionDigestDeliveryView(t.db, gid, kid)
	out["weekly"] = companionWeeklyDigestDeliveryView(t.db, gid, kid)
	out["posted"] = true
	out["kind"] = "weekly"
	out["week_end"] = end
	out["summary"] = text
	return out, nil
}
