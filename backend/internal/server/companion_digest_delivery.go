package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- automatic scheduled daily digest delivery

const companionDigestTick = 30 * time.Second

// startDigestScheduler checks every 30 seconds whether any child's automatic daily or weekly digest is due.
// It runs with the server context and stops when the server closes.
func (s *Server) startDigestScheduler() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(companionDigestTick)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				_, _ = s.DeliverDueDailyDigests(s.ctx, s.opt.Now())
				_, _ = s.DeliverDueWeeklyDigests(s.ctx, s.opt.Now())
			}
		}
	}()
}

func companionPlanLocation(plan map[string]any) *time.Location {
	if tz, _ := plan["timezone"].(string); tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			return l
		}
	}
	return time.Local
}

// companionDigestTime returns the plan's daily digest time ("20:00" by default), or "" when the parent cleared it.
func companionDigestTime(plan map[string]any) string {
	rep := pmap(plan["reporting"])
	v, ok := rep["daily_digest_time"]
	if !ok || v == nil {
		return "20:00"
	}
	s, _ := v.(string)
	return s
}

func companionKidName(db *store.DB, kid string) string {
	if u := db.User(kid); u != nil && u.DisplayName != "" {
		return u.DisplayName
	}
	return "Your child"
}

func fmtMin(v any) string {
	f, _ := toF(v)
	if f == float64(int(f)) {
		return fmt.Sprintf("%d", int(f))
	}
	return fmt.Sprintf("%.1f", f)
}

func topNames(v any, n int) string {
	arr, _ := v.([]map[string]any)
	if len(arr) == 0 {
		return "none"
	}
	parts := []string{}
	for i, it := range arr {
		if i >= n {
			break
		}
		name, _ := it["name"].(string)
		parts = append(parts, fmt.Sprintf("%s (%s min)", name, fmtMin(it["minutes"])))
	}
	return strings.Join(parts, ", ")
}

// companionDigestText builds the concise plain-English digest message for one child and day.
func companionDigestText(name string, d map[string]any) string {
	day, _ := d["date"].(string)
	if t, err := time.Parse("2006-01-02", day); err == nil {
		day = t.Format("Jan 2, 2006")
	}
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
		fmt.Sprintf("Daily digest for %s (%s)", name, day),
		fmt.Sprintf("Play time used: %s min. Play time left now: %s.", fmtMin(d["play_used_min"]), left),
		fmt.Sprintf("Chores confirmed: %d (%s min). Parent bonuses: %d (%s min). Offline unlocks by a parent: %d.", len(chores), fmtMin(d["chore_min"]), len(bonuses), fmtMin(bonusMin), unlocks),
		"Top games: " + topNames(d["games"], 3) + ". Top apps: " + topNames(d["apps"], 3) + ". Top sites: " + topNames(d["sites"], 3) + ".",
	}
	return strings.Join(lines, "\n")
}

// companionDigestRecipients lists the adults who receive a child's digest: the guardian, plus the workspace owner.
func companionDigestRecipients(db *store.DB, gid, kid string) []string {
	out := []string{}
	add := func(id string) {
		if id == "" || id == kid {
			return
		}
		for _, x := range out {
			if x == id {
				return
			}
		}
		if u := db.User(id); u == nil || u.AccountType != model.Human || companionIsKid(db, id) {
			return
		}
		out = append(out, id)
	}
	add(companionGuardianOf(db, gid, kid))
	if g := db.Guild(gid); g != nil {
		add(g.OwnerID)
	}
	return out
}

// companionPostDigest posts the digest into each recipient's private chat with the HandySwarm system bot.
// A direct chat is visible only to its two members, so Kid and plain Standard User accounts cannot read it.
func companionPostDigest(t *tx, gid, kid, text string) []string {
	ids := []string{}
	bot := companionCardAuthor(t.db, gid, companionGuardianOf(t.db, gid, kid))
	for _, person := range companionDigestRecipients(t.db, gid, kid) {
		ch := companionBotDM(t, person, bot)
		if ch == nil {
			continue
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: ch.ID, AuthorID: bot, Content: text, CreatedAt: t.db.NowISO()}
		t.db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, ch))
		ids = append(ids, ch.ID)
	}
	return ids
}

// DeliverDueDailyDigests posts the automatic daily digest for every child with a saved companion plan whose
// local time has reached the plan's daily digest time and whose digest for that local date was not posted yet.
// The scheduled delivery record is unique per (workspace, child, local date), so restarts never double-post.
func (s *Server) DeliverDueDailyDigests(ctx context.Context, now time.Time) (int, error) {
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
			if local.Format("15:04") < at {
				continue
			}
			day := local.Format("2006-01-02")
			if t.db.CompanionScheduledDigestDelivered(gid, kid, day) {
				continue
			}
			companionApplyRetention(t.db, gid, kid)
			text := companionDigestText(companionKidName(t.db, kid), companionDigestDay(t, kid, day))
			chs := companionPostDigest(t, gid, kid, text)
			if len(chs) == 0 {
				continue
			}
			if t.db.AddCompanionDigestDelivery(store.CompanionDigestDelivery{WorkspaceID: gid, KidID: kid, DigestDate: day, Trigger: "scheduled",
				DeliveredAt: now.UTC().Format(time.RFC3339), ChannelIDs: strings.Join(chs, ","), Summary: text}) {
				t.audit(gid, "companion.digest_delivered", kid, "Automatic daily digest for "+day+" posted to the parent-only digest chat", "allowed")
				n++
			}
		}
		return nil
	})
	return n, err
}

func companionDigestDeliveryView(db *store.DB, gid, kid string) map[string]any {
	plan := companionPlanMap(db, gid, kid)
	v := map[string]any{"scheduled_time": companionDigestTime(plan), "deliveries": []map[string]any{}}
	defer func() { v["weekly"] = companionWeeklyDigestDeliveryView(db, gid, kid) }()
	list := []map[string]any{}
	for i, d := range db.CompanionDigestDeliveriesForKid(gid, kid, 10) {
		chs := []string{}
		if d.ChannelIDs != "" {
			chs = strings.Split(d.ChannelIDs, ",")
		}
		list = append(list, map[string]any{"date": d.DigestDate, "trigger": d.Trigger, "delivered_at": d.DeliveredAt, "channel_ids": chs})
		if i == 0 {
			v["last_delivered_at"] = d.DeliveredAt
			v["last_trigger"] = d.Trigger
			v["last_date"] = d.DigestDate
			if len(chs) > 0 {
				v["channel_id"] = chs[0]
			}
		}
	}
	v["deliveries"] = list
	return v
}

// companionDigestDeliveryStatus is GET /api/guilds/{gid}/kids/{uid}/companion/digest/delivery (parent-only).
func (s *Server) companionDigestDeliveryStatus(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.digest_delivery"); err != nil {
			return err
		}
		out = companionDigestDeliveryView(t.db, gid, kid)
		return nil
	})
	return out, err
}

// companionPostDigestNow is POST /api/guilds/{gid}/kids/{uid}/companion/digest/deliver {date?, kind?} (parent-only).
// kind "weekly" posts the 7-day weekly digest instead of the daily one.
// It posts today's (or the given day's) digest right away. It is recorded as a manual delivery, so the
// automatic scheduled delivery for that day still happens once at the scheduled time.
func (s *Server) companionPostDigestNow(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		Date string `json:"date"`
		Kind string `json:"kind"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &body); err != nil {
			return nil, err
		}
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.digest_delivered"); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(body.Kind)) {
		case "", "daily":
		case "weekly":
			var err error
			out, err = companionPostWeeklyDigestNow(t, s, gid, kid, body.Date)
			return err
		default:
			return fail(http.StatusBadRequest, "kind must be daily or weekly")
		}
		plan := companionPlanMap(t.db, gid, kid)
		day := strings.TrimSpace(body.Date)
		if day == "" {
			day = s.opt.Now().In(companionPlanLocation(plan)).Format("2006-01-02")
		}
		if _, err := time.Parse("2006-01-02", day); err != nil {
			return fail(http.StatusBadRequest, "date must look like 2026-12-25")
		}
		companionApplyRetention(t.db, gid, kid)
		text := companionDigestText(companionKidName(t.db, kid), companionDigestDay(t, kid, day))
		chs := companionPostDigest(t, gid, kid, text)
		if len(chs) == 0 {
			return fail(http.StatusConflict, "No parent is available to receive the digest")
		}
		now := s.opt.Now()
		t.db.AddCompanionDigestDelivery(store.CompanionDigestDelivery{WorkspaceID: gid, KidID: kid, DigestDate: day, Trigger: "manual",
			DeliveredAt: now.UTC().Format(time.RFC3339), ChannelIDs: strings.Join(chs, ","), Summary: text})
		t.audit(gid, "companion.digest_delivered", kid, "Parent posted the daily digest for "+day+" now", "allowed")
		out = companionDigestDeliveryView(t.db, gid, kid)
		out["posted"] = true
		out["date"] = day
		out["summary"] = text
		return nil
	})
	return out, err
}
