package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- parent balance, bonus grants and daily digest

type companionLedgerEntry struct {
	Seq     int64   `json:"seq"`
	Kind    string  `json:"kind"`
	Minutes float64 `json:"minutes"`
	Bucket  string  `json:"bucket"`
	Source  string  `json:"source"`
	Day     string  `json:"day"`
	WallUTC string  `json:"wall_utc"`
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// companionBalance replays the synced ledger of the Kid's most recently reporting companion, the same way the
// companion itself recomputes its balance (daily bucket + bank bucket, neither below zero).
func companionBalance(db *store.DB, kid string) map[string]any {
	cid := db.CompanionLedgerLatestCompanion(kid)
	if cid == "" {
		return map[string]any{"known": false}
	}
	var daily, bank, usedToday float64
	applied := map[string]bool{}
	today := time.Now().Format("2006-01-02")
	var last string
	n := 0
	for _, raw := range db.CompanionLedgerEntries(cid) {
		var e companionLedgerEntry
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		n++
		switch e.Bucket {
		case "daily":
			daily += e.Minutes
		case "bank":
			bank += e.Minutes
		}
		if e.Kind == "grant" || e.Kind == "parent_adjust" {
			applied[e.Source] = true
		}
		if e.Kind == "play_spent" && e.Day == today {
			usedToday += -e.Minutes
		}
		if e.WallUTC != "" {
			last = e.WallUTC
		}
	}
	if daily < 0 {
		daily = 0
	}
	if bank < 0 {
		bank = 0
	}
	return map[string]any{"known": n > 0, "companion_id": cid, "daily_left_min": round1(daily), "bank_min": round1(bank),
		"balance_min": round1(daily + bank), "play_used_today_min": round1(usedToday), "entries": n, "last_entry_at": last, "applied_grants": applied}
}

func companionAppliedGrants(db *store.DB, kid string) map[string]bool {
	out := map[string]bool{}
	if b := companionBalance(db, kid); b["applied_grants"] != nil {
		out = b["applied_grants"].(map[string]bool)
	}
	return out
}

func companionBonusView(db *store.DB, kid string) []map[string]any {
	applied := companionAppliedGrants(db, kid)
	out := []map[string]any{}
	for _, b := range db.CompanionBonusGrantsForKid(kid) {
		out = append(out, map[string]any{"grant_id": b.ID, "minutes": b.Minutes, "reason": b.Reason, "created_at": b.CreatedAt, "applied": applied[b.ID]})
	}
	return out
}

// companionGrantBonus is POST /api/guilds/{gid}/kids/{uid}/companion/bonus {minutes, reason}.
// It creates one signed bonus grant for the Kid's paired companion; the companion applies each grant id once.
func (s *Server) companionGrantBonus(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.bonus"); err != nil {
			return err
		}
		if body.Minutes < 1 || body.Minutes > 600 {
			return fail(http.StatusBadRequest, "Bonus minutes must be between 1 and 600")
		}
		if len([]rune(body.Reason)) > 200 {
			return fail(http.StatusBadRequest, "The reason can be at most 200 characters")
		}
		var dev *store.CompanionDevice
		for _, d := range t.db.CompanionDevicesForKid(gid, kid) {
			if !d.Revoked {
				dev = d
				break
			}
		}
		if dev == nil {
			return fail(http.StatusConflict, "This child has no linked computer yet. Link a child's computer first.")
		}
		priv, _, err := companionHubKeys(t.db, true)
		if err != nil {
			return err
		}
		id := t.db.ID("bonus")
		g := companionGrant{GrantID: id, KidID: kid, Minutes: body.Minutes, Source: "bonus"}
		if err := companionSignGrant(priv, &g); err != nil {
			return err
		}
		gj, _ := json.Marshal(g)
		seq := t.db.NextCompanionDecisionSeq()
		t.db.AddCompanionBonusGrant(&store.CompanionBonusGrant{ID: id, CompanionID: dev.ID, WorkspaceID: gid, KidID: kid, Minutes: body.Minutes,
			Reason: body.Reason, GrantedBy: me, CreatedAt: t.db.NowISO(), DecisionSeq: seq, GrantJSON: string(gj)})
		t.audit(gid, "companion.bonus", kid, fmt.Sprintf("parent bonus +%d min (%s)", body.Minutes, id), "allowed")
		out = map[string]any{"grant_id": id, "minutes": body.Minutes, "reason": body.Reason, "decision_seq": seq, "status": "waiting_for_companion"}
		return nil
	})
	return out, err
}

func localDay(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		if len(ts) >= 10 {
			return ts[:10]
		}
		return ""
	}
	return t.Local().Format("2006-01-02")
}

// companionKidDigest is GET /api/guilds/{gid}/kids/{uid}/companion/digest?date=YYYY-MM-DD (parent-only).
func (s *Server) companionKidDigest(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	day := r.URL.Query().Get("date")
	if day == "" {
		day = time.Now().Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", day); err != nil {
		return nil, fail(http.StatusBadRequest, "date must look like 2026-12-25")
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.digest"); err != nil {
			return err
		}
		companionApplyRetention(t.db, gid, kid)
		out = companionDigestDay(t, kid, day)
		t.audit(gid, "companion.digest.view", kid, "Parent viewed the daily digest for "+day, "allowed")
		return nil
	})
	return out, err
}

// companionDigestDay computes the parent daily digest facts for one local day.
// The caller has already passed companionParentCheck.
func companionDigestDay(t *tx, kid, day string) map[string]any {
	apps := map[string]float64{}
	games := map[string]float64{}
	sites := map[string]float64{}
	blocked := map[string]int{}
	modes := map[string]float64{}
	overrides := []map[string]any{}
	records := 0
	for _, raw := range t.db.CompanionActivityForDigest(kid) {
		var rec companionActivityRecord
		if json.Unmarshal(raw, &rec) != nil || localDay(rec.StartUTC) != day {
			continue
		}
		records++
		mins := rec.DurationS / 60
		switch rec.Kind {
		case "game":
			games[rec.Name] += mins
		case "app":
			apps[rec.Name] += mins
		case "site":
			sites[rec.Name] += mins
		case "blocked_app", "blocked_site":
			blocked[rec.Name]++
		case "mode":
			modes[rec.Mode] += mins
		case "override":
			st := "refused"
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec.Outcome)), "accepted") {
				st = "accepted"
			}
			overrides = append(overrides, map[string]any{
				"seq":       rec.Seq,
				"start_utc": rec.StartUTC,
				"mode":      rec.Mode,
				"minutes":   round1(mins),
				"status":    st,
				"outcome":   rec.Outcome,
			})
		}
	}
	items := func(m map[string]float64) []map[string]any {
		o := []map[string]any{}
		for k, v := range m {
			o = append(o, map[string]any{"name": k, "minutes": round1(v)})
		}
		sort.Slice(o, func(i, j int) bool { return o[i]["minutes"].(float64) > o[j]["minutes"].(float64) })
		return o
	}
	bl := []map[string]any{}
	for k, v := range blocked {
		bl = append(bl, map[string]any{"name": k, "attempts": v})
	}
	sort.Slice(bl, func(i, j int) bool { return bl[i]["name"].(string) < bl[j]["name"].(string) })
	sort.Slice(overrides, func(i, j int) bool {
		a, b := overrides[i]["start_utc"].(string), overrides[j]["start_utc"].(string)
		if a != b {
			return a < b
		}
		return overrides[i]["seq"].(int64) < overrides[j]["seq"].(int64)
	})

	var used, earned float64
	if cid := t.db.CompanionLedgerLatestCompanion(kid); cid != "" {
		for _, raw := range t.db.CompanionLedgerEntries(cid) {
			var e companionLedgerEntry
			if json.Unmarshal(raw, &e) != nil || e.Day != day {
				continue
			}
			switch e.Kind {
			case "play_spent":
				used += -e.Minutes
			case "school_trickle", "chore_bonus":
				earned += e.Minutes
			}
		}
	}
	reqs := []map[string]any{}
	for _, q := range t.db.CompanionTimeRequestsForKid(kid) {
		if localDay(q.CreatedAt) != day {
			continue
		}
		st := ""
		if ap := t.db.Approval(q.ApprovalID); ap != nil {
			st = ap.Status
		}
		reqs = append(reqs, map[string]any{"request_id": q.RequestID, "minutes": q.Minutes, "reason": q.Reason, "status": st, "created_at": q.CreatedAt})
	}
	bonuses := []map[string]any{}
	applied := companionAppliedGrants(t.db, kid)
	for _, b := range t.db.CompanionBonusGrantsForKid(kid) {
		if localDay(b.CreatedAt) == day {
			bonuses = append(bonuses, map[string]any{"grant_id": b.ID, "minutes": b.Minutes, "reason": b.Reason, "applied": applied[b.ID], "created_at": b.CreatedAt})
		}
	}
	chores := []map[string]any{}
	var choreMin float64
	if cid := t.db.CompanionLedgerLatestCompanion(kid); cid != "" {
		labels := map[string]string{}
		for _, c := range t.db.CompanionChoreCreditsForKid(kid) {
			labels[c.ID] = c.Label
		}
		for _, raw := range t.db.CompanionLedgerEntries(cid) {
			var e companionLedgerEntry
			if json.Unmarshal(raw, &e) != nil || e.Day != day || e.Kind != "chore_bonus" {
				continue
			}
			label := labels[e.Source]
			if label == "" {
				label = e.Source
			}
			chores = append(chores, map[string]any{"decision_id": e.Source, "label": label, "minutes": round1(e.Minutes)})
			choreMin += e.Minutes
		}
	}
	out := map[string]any{"kid_id": kid, "date": day, "records": records, "chores": chores, "chore_min": round1(choreMin), "apps": items(apps), "games": items(games), "sites": items(sites),
		"blocked": bl, "mode_minutes": modes, "overrides": overrides, "play_used_min": round1(used), "earned_min": round1(earned), "requests": reqs, "bonuses": bonuses,
		"balance": companionBalance(t.db, kid)}
	return out
}
