package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- parent chore confirmations

type companionChoreCredit struct {
	DecisionID  string `json:"decision_id"`
	KidID       string `json:"kid_id"`
	ChoreID     string `json:"chore_id"`
	Label       string `json:"label"`
	RewardMin   int    `json:"reward_min"`
	ConfirmedAt string `json:"confirmed_at"`
	Signature   string `json:"signature"`
}

func companionSignChoreCredit(priv ed25519.PrivateKey, c *companionChoreCredit) error {
	raw, err := json.Marshal(struct {
		DecisionID  string `json:"decision_id"`
		KidID       string `json:"kid_id"`
		ChoreID     string `json:"chore_id"`
		Label       string `json:"label"`
		RewardMin   int    `json:"reward_min"`
		ConfirmedAt string `json:"confirmed_at"`
	}{c.DecisionID, c.KidID, c.ChoreID, c.Label, c.RewardMin, c.ConfirmedAt})
	if err != nil {
		return err
	}
	cn, err := companionCanonical(raw)
	if err != nil {
		return err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("governess-chore-v1:"), cn...)))
	return nil
}

func companionPlanMap(db *store.DB, gid, kid string) map[string]any {
	if p := db.LatestCompanionPlan(gid, kid); p != nil {
		var m map[string]any
		if json.Unmarshal([]byte(p.PlanJSON), &m) == nil {
			return m
		}
	}
	g := companionGuardianOf(db, gid, kid)
	m, _, _ := companionPreset("guided_middle", kid, g, gid)
	return m
}

func pmap(v any) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

type planChore struct {
	ID        string
	Label     string
	RewardMin int
}

func companionPlanChores(plan map[string]any) []planChore {
	out := []planChore{}
	arr, _ := pmap(plan["earning"])["chores"].([]any)
	for _, x := range arr {
		c := pmap(x)
		id, _ := c["id"].(string)
		label, _ := c["label"].(string)
		rw, _ := c["reward_min"].(float64)
		if id != "" {
			out = append(out, planChore{ID: id, Label: label, RewardMin: int(rw)})
		}
	}
	return out
}

// companionChoreAppliedIDs returns decision ids the companion recorded in its synced ledger (chore_bonus source).
func companionChoreAppliedIDs(db *store.DB, kid string) map[string]bool {
	out := map[string]bool{}
	if cid := db.CompanionLedgerLatestCompanion(kid); cid != "" {
		for _, raw := range db.CompanionLedgerEntries(cid) {
			var e companionLedgerEntry
			if json.Unmarshal(raw, &e) == nil && e.Kind == "chore_bonus" && e.Source != "" {
				out[e.Source] = true
			}
		}
	}
	return out
}

// companionChoreAppliedMinutes maps chore decision ids to the minutes the child's computer actually credited,
// read from the synced ledger (chore_bonus entries) and, if the ledger has not arrived yet, from the
// companion's heartbeat report (chore_applied).
func companionChoreAppliedMinutes(db *store.DB, kid string) map[string]float64 {
	out := map[string]float64{}
	for _, cid := range db.CompanionHeartbeatCompanions(kid) {
		hb, _ := db.CompanionHeartbeat(cid)
		if hb == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(hb), &m) != nil {
			continue
		}
		arr, _ := m["chore_applied"].([]any)
		for _, x := range arr {
			c := pmap(x)
			id, _ := c["decision_id"].(string)
			f, ok := toF(c["minutes"])
			if id != "" && ok {
				out[id] = f
			}
		}
	}
	if cid := db.CompanionLedgerLatestCompanion(kid); cid != "" {
		for _, raw := range db.CompanionLedgerEntries(cid) {
			var e companionLedgerEntry
			if json.Unmarshal(raw, &e) == nil && e.Kind == "chore_bonus" && e.Source != "" {
				out[e.Source] = e.Minutes
			}
		}
	}
	return out
}

func companionChoreView(db *store.DB, gid, kid string) map[string]any {
	plan := companionPlanMap(db, gid, kid)
	chores := []map[string]any{}
	for _, c := range companionPlanChores(plan) {
		chores = append(chores, map[string]any{"id": c.ID, "label": c.Label, "reward_min": c.RewardMin})
	}
	mult := pmap(pmap(plan["earning"])["chore_before_play_multiplier"])
	applied := companionChoreAppliedIDs(db, kid)
	appliedMin := companionChoreAppliedMinutes(db, kid)
	conf := []map[string]any{}
	for _, c := range db.CompanionChoreCreditsForKid(kid) {
		row := map[string]any{"decision_id": c.ID, "chore_id": c.ChoreID, "label": c.Label, "reward_min": c.RewardMin,
			"confirmed_at": c.ConfirmedAt, "before_cutoff": c.BeforeCutoff, "applied": applied[c.ID]}
		if m, ok := appliedMin[c.ID]; ok {
			row["applied"] = true
			row["applied_min"] = round1(m)
			row["applied_source"] = "companion"
		}
		conf = append(conf, row)
	}
	cutoff, _ := mult["before_local_time"].(string)
	factor, _ := mult["factor"].(float64)
	return map[string]any{"chores": chores, "cutoff": cutoff, "factor": factor, "confirmations": conf}
}

// companionConfirmChore is POST /api/guilds/{gid}/kids/{uid}/companion/chores/confirm {chore_id} or
// {label, reward_min} for a one-off chore. Parent-only. Creates one signed, replay-protected chore credit.
func (s *Server) companionConfirmChore(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		ChoreID   string `json:"chore_id"`
		Label     string `json:"label"`
		RewardMin *int   `json:"reward_min"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.chore_confirm"); err != nil {
			return err
		}
		plan := companionPlanMap(t.db, gid, kid)
		body.ChoreID = strings.TrimSpace(body.ChoreID)
		body.Label = strings.TrimSpace(body.Label)
		var choreID, label string
		reward := 0
		if body.ChoreID != "" {
			found := false
			for _, c := range companionPlanChores(plan) {
				if c.ID == body.ChoreID {
					found, choreID, label, reward = true, c.ID, c.Label, c.RewardMin
				}
			}
			if !found {
				return fail(http.StatusBadRequest, "That chore is not on this child's chore list")
			}
		} else {
			if body.Label == "" || len([]rune(body.Label)) > 80 {
				return fail(http.StatusBadRequest, "Enter a chore name of 1 to 80 characters")
			}
			if body.RewardMin == nil || *body.RewardMin < 1 || *body.RewardMin > 600 {
				return fail(http.StatusBadRequest, "Chore reward minutes must be a whole number from 1 to 600")
			}
			label, reward = body.Label, *body.RewardMin
			choreID = "custom_" + t.db.ID("c")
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
		now := time.Now()
		id := t.db.ID("chore")
		cc := companionChoreCredit{DecisionID: id, KidID: kid, ChoreID: choreID, Label: label, RewardMin: reward, ConfirmedAt: now.UTC().Format(time.RFC3339)}
		if err := companionSignChoreCredit(priv, &cc); err != nil {
			return err
		}
		loc := time.Local
		if tz, _ := plan["timezone"].(string); tz != "" {
			if l, err := time.LoadLocation(tz); err == nil {
				loc = l
			}
		}
		mult := pmap(pmap(plan["earning"])["chore_before_play_multiplier"])
		cutoff, _ := mult["before_local_time"].(string)
		before := cutoff == "" || now.In(loc).Format("15:04") < cutoff
		cj, _ := json.Marshal(cc)
		seq := t.db.NextCompanionDecisionSeq()
		t.db.AddCompanionChoreCredit(&store.CompanionChoreCredit{ID: id, CompanionID: dev.ID, WorkspaceID: gid, KidID: kid, ChoreID: choreID, Label: label,
			RewardMin: reward, ConfirmedBy: me, ConfirmedAt: cc.ConfirmedAt, BeforeCutoff: before, DecisionSeq: seq, ChoreJSON: string(cj)})
		t.audit(gid, "companion.chore_confirm", kid, fmt.Sprintf("parent confirmed chore %q (%d min, %s)", label, reward, id), "allowed")
		out = map[string]any{"decision_id": id, "chore_id": choreID, "label": label, "reward_min": reward, "confirmed_at": cc.ConfirmedAt,
			"before_cutoff": before, "cutoff": cutoff, "decision_seq": seq, "status": "waiting_for_companion"}
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- custom plan validation (plain-English errors)

var (
	planHHMM = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	planDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

func toF(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func planNum(m map[string]any, key string) (float64, bool, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false, true
	}
	f, isNum := toF(v)
	return f, true, isNum
}

func checkRange(m map[string]any, key string, lo, hi float64, msg string, errs *[]string) {
	f, present, isNum := planNum(m, key)
	if !present {
		return
	}
	if !isNum || f != float64(int(f)) || f < lo || f > hi {
		*errs = append(*errs, msg)
	}
}

func toList(v any) ([]any, bool) {
	if x, ok := v.([]map[string]any); ok {
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = e
		}
		return out, true
	}
	switch x := v.(type) {
	case []any:
		return x, true
	case []string:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = e
		}
		return out, true
	case []int:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = float64(e)
		}
		return out, true
	}
	return nil, false
}

func checkStrings(m map[string]any, key, msg string, errs *[]string) {
	v, ok := m[key]
	if !ok || v == nil {
		return
	}
	arr, isArr := toList(v)
	if !isArr || len(arr) > 200 {
		*errs = append(*errs, msg)
		return
	}
	for _, x := range arr {
		s, isStr := x.(string)
		if !isStr || len([]rune(s)) > 200 {
			*errs = append(*errs, msg)
			return
		}
	}
}

// companionValidatePlan checks the parent-editable plan settings. It returns a plain-English error or nil.
func companionValidatePlan(plan map[string]any) error {
	var errs []string
	tm := pmap(plan["time"])
	checkRange(tm, "bank_cap_min", 0, 7*24*60, "Bank cap must be a whole number of minutes from 0 to 10080", &errs)
	if v, ok := tm["holiday_dates"]; ok && v != nil {
		arr, isArr := toList(v)
		if !isArr || len(arr) > 366 {
			errs = append(errs, "Holiday dates must be a list of dates like 2026-12-25")
		} else {
			for _, x := range arr {
				s, isStr := x.(string)
				if !isStr || !planDate.MatchString(s) {
					errs = append(errs, "Holiday dates must look like 2026-12-25")
					break
				}
				if _, err := time.Parse("2006-01-02", s); err != nil {
					errs = append(errs, "Holiday dates must be real dates like 2026-12-25")
					break
				}
			}
		}
	}
	if v, ok := tm["warnings_min"]; ok && v != nil {
		arr, isArr := toList(v)
		bad := !isArr || len(arr) > 10
		if isArr {
			for _, x := range arr {
				f, isNum := toF(x)
				if !isNum || f != float64(int(f)) || f < 1 || f > 240 {
					bad = true
				}
			}
		}
		if bad {
			errs = append(errs, "Countdown warnings must be whole minutes from 1 to 240, for example 10, 5, 1")
		}
	}
	checkRange(tm, "save_grace_min", 0, 30, "Save grace period must be a whole number of minutes from 0 to 30", &errs)
	ea := pmap(plan["earning"])
	checkRange(pmap(ea["school_trickle"]), "daily_cap_min", 0, 1440, "Daily School Mode earning cap must be a whole number of minutes from 0 to 1440", &errs)
	mult := pmap(ea["chore_before_play_multiplier"])
	if v, ok := mult["before_local_time"]; ok && v != nil {
		s, isStr := v.(string)
		if !isStr || (s != "" && !planHHMM.MatchString(s)) {
			errs = append(errs, "Chore bonus cutoff time must look like 17:00")
		}
	}
	if v, ok := ea["chores"]; ok && v != nil {
		arr, isArr := toList(v)
		if !isArr || len(arr) > 50 {
			errs = append(errs, "The chore list can have at most 50 chores")
		} else {
			seen := map[string]bool{}
			for _, x := range arr {
				c, isObj := x.(map[string]any)
				if !isObj {
					errs = append(errs, "Each chore needs a name and reward minutes")
					break
				}
				id, _ := c["id"].(string)
				label, _ := c["label"].(string)
				if strings.TrimSpace(id) == "" || strings.TrimSpace(label) == "" || len([]rune(label)) > 80 {
					errs = append(errs, "Each chore needs a name of 1 to 80 characters")
					break
				}
				if seen[id] {
					errs = append(errs, "Each chore needs its own id")
					break
				}
				seen[id] = true
				rw, isNum := toF(c["reward_min"])
				if !isNum || rw != float64(int(rw)) || rw < 0 || rw > 600 {
					errs = append(errs, "Chore reward minutes must be a whole number from 0 to 600")
					break
				}
			}
		}
	}
	checkStrings(pmap(plan["school_mode"]), "apps_allow", "Allowed apps in School Mode must be a list of app names", &errs)
	checkStrings(pmap(plan["play_mode"]), "apps_block", "Blocked apps in Play Mode must be a list of app names", &errs)
	rq := pmap(plan["requests"])
	if v, ok := rq["child_can_request_more_time"]; ok && v != nil {
		if _, isBool := v.(bool); !isBool {
			errs = append(errs, "Allow child to ask for more time must be on or off")
		}
	}
	checkRange(rq, "max_request_min", 1, 240, "Max minutes per request must be a whole number from 1 to 240", &errs)
	checkRange(rq, "max_requests_per_day", 0, 50, "Max requests per day must be a whole number from 0 to 50", &errs)
	checkRange(rq, "request_expiry_min", 1, 1440, "Request expiry must be a whole number of minutes from 1 to 1440", &errs)
	rep := pmap(plan["reporting"])
	if v, ok := rep["daily_digest_time"]; ok && v != nil {
		s, isStr := v.(string)
		if !isStr || (s != "" && !planHHMM.MatchString(s)) {
			errs = append(errs, "Daily digest time must look like 20:00")
		}
	}
	sw := pmap(plan["swarm"])
	if v, ok := sw["keep_awake_for_swarm"]; ok && v != nil {
		if _, isBool := v.(bool); !isBool {
			errs = append(errs, "Keep computer awake must be on or off")
		}
	}
	if v, ok := sw["school_mode_swarm_work"]; ok && v != nil {
		s, _ := v.(string)
		if s != "low_priority" && s != "full" && s != "paused" {
			errs = append(errs, "School Mode swarm priority must be low priority, full speed, or paused")
		}
	}
	if len(errs) > 0 {
		return fail(http.StatusBadRequest, strings.Join(errs, ". "))
	}
	return nil
}
