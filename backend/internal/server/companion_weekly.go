package server

import (
	"net/http"
	"sort"
	"time"
)

// companionKidWeeklyDigest is GET /api/guilds/{gid}/kids/{uid}/companion/digest/weekly?date=YYYY-MM-DD
// (parent-only). It rolls up the 7 daily digests ending on the chosen date.
func (s *Server) companionKidWeeklyDigest(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	end := r.URL.Query().Get("date")
	if end == "" {
		end = time.Now().Format("2006-01-02")
	}
	endT, err := time.Parse("2006-01-02", end)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "date must look like 2026-12-25")
	}
	var out map[string]any
	err = s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.digest.weekly"); err != nil {
			return err
		}
		companionApplyRetention(t.db, gid, kid)
		out = companionWeeklyDigestData(t, kid, endT, end)
		t.audit(gid, "companion.digest.weekly.view", kid, "Parent viewed the weekly digest ending "+end, "allowed")
		return nil
	})
	return out, err
}

func addNamed(dst map[string]float64, v any) {
	list, _ := v.([]map[string]any)
	for _, it := range list {
		dst[it["name"].(string)] += it["minutes"].(float64)
	}
}

func namedList(m map[string]float64) []map[string]any {
	o := []map[string]any{}
	for k, v := range m {
		o = append(o, map[string]any{"name": k, "minutes": round1(v)})
	}
	sort.Slice(o, func(i, j int) bool {
		if o[i]["minutes"].(float64) != o[j]["minutes"].(float64) {
			return o[i]["minutes"].(float64) > o[j]["minutes"].(float64)
		}
		return o[i]["name"].(string) < o[j]["name"].(string)
	})
	return o
}

// companionWeeklyDigestData rolls up the 7 daily digests ending on end (YYYY-MM-DD, parsed as endT).
func companionWeeklyDigestData(t *tx, kid string, endT time.Time, end string) map[string]any {
	days := []map[string]any{}
	apps := map[string]float64{}
	games := map[string]float64{}
	sites := map[string]float64{}
	blocked := map[string]int{}
	modes := map[string]float64{}
	overrides := []map[string]any{}
	reqs := []map[string]any{}
	bonuses := []map[string]any{}
	chores := []map[string]any{}
	var choreMin float64
	var used, earned float64
	records := 0
	var balance any
	for i := 6; i >= 0; i-- {
		day := endT.AddDate(0, 0, -i).Format("2006-01-02")
		d := companionDigestDay(t, kid, day)
		days = append(days, d)
		records += d["records"].(int)
		used += d["play_used_min"].(float64)
		earned += d["earned_min"].(float64)
		addNamed(apps, d["apps"])
		addNamed(games, d["games"])
		addNamed(sites, d["sites"])
		for _, b := range d["blocked"].([]map[string]any) {
			blocked[b["name"].(string)] += b["attempts"].(int)
		}
		for m, v := range d["mode_minutes"].(map[string]float64) {
			modes[m] += v
		}
		for _, o := range d["overrides"].([]map[string]any) {
			o["date"] = day
			overrides = append(overrides, o)
		}
		for _, q := range d["requests"].([]map[string]any) {
			q["date"] = day
			reqs = append(reqs, q)
		}
		for _, b := range d["bonuses"].([]map[string]any) {
			b["date"] = day
			bonuses = append(bonuses, b)
		}
		for _, c := range d["chores"].([]map[string]any) {
			c["date"] = day
			chores = append(chores, c)
		}
		choreMin += d["chore_min"].(float64)
		balance = d["balance"]
	}
	bl := []map[string]any{}
	for k, v := range blocked {
		bl = append(bl, map[string]any{"name": k, "attempts": v})
	}
	sort.Slice(bl, func(i, j int) bool { return bl[i]["name"].(string) < bl[j]["name"].(string) })
	rounded := map[string]float64{}
	for m, v := range modes {
		rounded[m] = round1(v)
	}
	out := map[string]any{
		"kid_id":        kid,
		"start_date":    endT.AddDate(0, 0, -6).Format("2006-01-02"),
		"end_date":      end,
		"days":          days,
		"records":       records,
		"apps":          namedList(apps),
		"games":         namedList(games),
		"sites":         namedList(sites),
		"blocked":       bl,
		"mode_minutes":  rounded,
		"overrides":     overrides,
		"requests":      reqs,
		"bonuses":       bonuses,
		"chores":        chores,
		"chore_min":     round1(choreMin),
		"play_used_min": round1(used),
		"earned_min":    round1(earned),
		"balance":       balance,
	}
	return out
}
