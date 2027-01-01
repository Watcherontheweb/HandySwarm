package server

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- plain-English plan drafting (built-in assistant)

const (
	pdAmount = `(\d+(?:\.\d+)?|an|a|one|two|three|four|five|six|half(?: an)?|quarter(?: of an)?)\s*(hours?|hrs?|h|minutes?|mins?|m)\b`
	pdClock  = `(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?)?`
)

var (
	pdSchool     = regexp.MustCompile(`(?i)\b(school[ -]?days?|week[ -]?days?|school nights?)\b`)
	pdWeekend    = regexp.MustCompile(`(?i)\bweekends?\b`)
	pdHoliday    = regexp.MustCompile(`(?i)\b(holidays?|vacations?)\b`)
	pdAmountRe   = regexp.MustCompile(`(?i)` + pdAmount)
	pdBedtime    = regexp.MustCompile(`(?i)\b(bed ?time|lights?[ -]out|quiet hours)\b[^\d\n]{0,25}?` + pdClock)
	pdBedEnd     = regexp.MustCompile(`(?i)\b(?:until|till|wake(?:s| up)? at)\s+` + pdClock)
	pdChoreFor   = regexp.MustCompile(`(?i)` + pdAmount + `\s+(?:for|per)\s+(?:doing\s+|the\s+)?([\p{L}][\p{L} '\-]{0,40}?)(?:\s+(?:before|by|done|finished|if|when|and|on)\b|\s*[,.;!]|$)`)
	pdChoreIs    = regexp.MustCompile(`(?i)\b([\p{L}][\p{L} '\-]{1,40}?)\s+(?:is|are)\s+worth\s+` + pdAmount)
	pdCutoff     = regexp.MustCompile(`(?i)\bchores?\b[^.\n]{0,60}?\bbefore\s+` + pdClock + `|\bbefore\s+` + pdClock + `[^.\n]{0,30}?\bchores?\b`)
	pdFactor     = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s*(?:x|×|times)\b`)
	pdNoAsk      = regexp.MustCompile(`(?i)\b(no|not|don'?t|do not|never|stop|disable|turn off|can'?t|cannot)\b[^.\n]{0,30}\b(ask|asking|request|requesting)\b[^.\n]{0,20}\b(time|minutes|more)\b|\bno (?:extra|more) time requests?\b|\btime requests? (?:off|disabled)\b`)
	pdYesAsk     = regexp.MustCompile(`(?i)\b(allow|let|can|may|enable|turn on)\b[^.\n]{0,25}\b(ask|asking|request|requesting)\b[^.\n]{0,20}\b(time|minutes|more)\b|\btime requests? (?:on|enabled)\b`)
	pdMaxReq     = regexp.MustCompile(`(?i)\b(?:ask|request)s?\b[^.\n]{0,20}\b(?:up to|at most|max(?:imum)?(?: of)?)\s+` + pdAmount)
	pdPerDay     = regexp.MustCompile(`(?i)\b(\d+|one|two|three|four|five)\s+(?:time )?requests?\s+(?:a|per|each)\s+day\b|\b(?:at most|up to|max(?:imum)?(?: of)?)\s+(\d+|one|two|three|four|five)\s+(?:time )?requests?\b`)
	pdHideNote   = regexp.MustCompile(`(?i)\b(hide|turn off|disable|remove)\b[^.\n]{0,20}\b(monitoring|activity) (notice|banner|message)\b|\bno monitoring (notice|banner)\b`)
	pdShowNote   = regexp.MustCompile(`(?i)\b(show|turn on|enable|display)\b[^.\n]{0,20}\b(monitoring|activity) (notice|banner|message)\b`)
	pdEarnCap    = regexp.MustCompile(`(?i)\b(?:school(?: mode)? earning|earning)\s+(?:cap|limit|maximum|max)\b[^\d\n]{0,15}?` + pdAmount + `|` + pdAmount + `\s+(?:school(?: mode)? )?earning (?:cap|limit)\b`)
	pdBankCap    = regexp.MustCompile(`(?i)\bbank(?:ed)?(?: time)?\s+(?:cap|limit|maximum|max)\b[^\d\n]{0,15}?` + pdAmount)
	pdDigest     = regexp.MustCompile(`(?i)\b(?:daily )?(?:digest|summary)\b[^\d\n]{0,15}?\b(?:at|around)\s+` + pdClock)
	pdPlayWin    = regexp.MustCompile(`(?i)\bplay(?: time)? (?:hours|window|times)\b[^.\n]{0,30}?\bfrom\s+` + pdClock + `\s+(?:to|until|till|-)\s+` + pdClock)
	pdSplit      = regexp.MustCompile(`[.;!?\n]+|,`)
	pdBeforeTime = regexp.MustCompile(`(?i)\bbefore\s+` + pdClock)
	pdSlug       = regexp.MustCompile(`[^a-z0-9]+`)
)

func pdNumber(s string) (float64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, true
	}
	switch {
	case strings.HasPrefix(s, "half"):
		return 0.5, true
	case strings.HasPrefix(s, "quarter"):
		return 0.25, true
	}
	words := map[string]float64{"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}
	f, ok := words[s]
	return f, ok
}

func pdMinutes(amount, unit string) (int, bool) {
	n, ok := pdNumber(amount)
	if !ok {
		return 0, false
	}
	if strings.HasPrefix(strings.ToLower(unit), "h") {
		n *= 60
	}
	return int(n + 0.5), true
}

// pdTime turns clock parts into "HH:MM". With no am/pm, assumePM treats hours 1-11 as afternoon or evening.
func pdTime(h, m, ampm string, assumePM bool) (string, bool) {
	hh, err := strconv.Atoi(h)
	if err != nil || hh > 23 {
		return "", false
	}
	mm := 0
	if m != "" {
		if mm, err = strconv.Atoi(m); err != nil || mm > 59 {
			return "", false
		}
	}
	switch ap := strings.ToLower(strings.ReplaceAll(ampm, ".", "")); {
	case ap == "pm" && hh < 12:
		hh += 12
	case ap == "am" && hh == 12:
		hh = 0
	case ap == "" && assumePM && hh >= 1 && hh <= 11:
		hh += 12
	}
	return fmt.Sprintf("%02d:%02d", hh, mm), true
}

func pdFriendly(hhmm string) string {
	h, m := 0, 0
	if _, err := fmt.Sscanf(hhmm, "%d:%d", &h, &m); err != nil {
		return hhmm
	}
	suf := "AM"
	if h >= 12 {
		suf = "PM"
	}
	h12 := h % 12
	if h12 == 0 {
		h12 = 12
	}
	return fmt.Sprintf("%d:%02d %s", h12, m, suf)
}

func pdClone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func pdSub(m map[string]any, key string) map[string]any {
	if s, ok := m[key].(map[string]any); ok {
		return s
	}
	s := map[string]any{}
	m[key] = s
	return s
}

func pdMinText(v any) string {
	if f, ok := toF(v); ok {
		return fmt.Sprintf("%d minutes", int(f))
	}
	return "not set"
}

func pdAllowanceChange(plan map[string]any, key, label string, mins int, changes *[]string) {
	al := pdSub(pdSub(plan, "time"), "daily_allowance_min")
	before := pdMinText(al[key])
	al[key] = mins
	*changes = append(*changes, fmt.Sprintf("%s play time: %s -> %d minutes", label, before, mins))
}

// planDraftFromText applies plain-English wishes in text to a copy of base.
func planDraftFromText(base map[string]any, text string) (map[string]any, []string, []string) {
	plan := pdClone(base)
	changes := []string{}
	notes := []string{}
	low := strings.ToLower(text)

	for _, sent := range pdSplit.Split(low, -1) {
		am := pdAmountRe.FindStringSubmatchIndex(sent)
		if am == nil {
			continue
		}
		skip := false
		for _, w := range []string{"chore", "bank", "earning", "request", "ask", "grace", "warning", "bonus"} {
			if strings.Contains(sent, w) {
				skip = true
			}
		}
		if skip {
			continue
		}
		mins, ok := pdMinutes(sent[am[2]:am[3]], sent[am[4]:am[5]])
		if !ok {
			continue
		}
		if mins > 1440 {
			notes = append(notes, "Daily play time can be at most 1440 minutes, so I left that part out.")
			continue
		}
		hit := false
		if pdSchool.MatchString(sent) {
			pdAllowanceChange(plan, "school_day", "School-day", mins, &changes)
			hit = true
		}
		if pdWeekend.MatchString(sent) {
			pdAllowanceChange(plan, "weekend", "Weekend", mins, &changes)
			hit = true
		}
		if pdHoliday.MatchString(sent) {
			pdAllowanceChange(plan, "holiday", "Holiday", mins, &changes)
			hit = true
		}
		if !hit && (strings.Contains(sent, "every day") || strings.Contains(sent, "each day") || strings.Contains(sent, "daily") || strings.Contains(sent, "a day") || strings.Contains(sent, "per day")) {
			pdAllowanceChange(plan, "school_day", "School-day", mins, &changes)
			pdAllowanceChange(plan, "weekend", "Weekend", mins, &changes)
			pdAllowanceChange(plan, "holiday", "Holiday", mins, &changes)
		}
	}

	if m := pdPlayWin.FindStringSubmatch(low); m != nil {
		s, ok1 := pdTime(m[1], m[2], m[3], false)
		e, ok2 := pdTime(m[4], m[5], m[6], true)
		if ok1 && ok2 {
			days := []any{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
			if pdSchool.MatchString(low) && !pdWeekend.MatchString(low) {
				days = []any{"mon", "tue", "wed", "thu", "fri"}
			} else if pdWeekend.MatchString(low) && !pdSchool.MatchString(low) {
				days = []any{"sat", "sun"}
			}
			tm := pdSub(plan, "time")
			wins, _ := toList(tm["play_windows"])
			keep := []any{}
			for _, w := range wins {
				wd, _ := toList(pmap(w)["days"])
				overlap := false
				for _, d := range wd {
					for _, n := range days {
						if d == n {
							overlap = true
						}
					}
				}
				if !overlap {
					keep = append(keep, w)
				}
			}
			keep = append(keep, map[string]any{"days": days, "start": s, "end": e})
			tm["play_windows"] = keep
			changes = append(changes, fmt.Sprintf("Play hours: %s to %s", pdFriendly(s), pdFriendly(e)))
		}
	}

	if m := pdBedtime.FindStringSubmatch(low); m != nil {
		if s, ok := pdTime(m[2], m[3], m[4], true); ok {
			bl := pdSub(pdSub(plan, "time"), "bedtime_lock")
			before, _ := bl["start"].(string)
			bl["start"] = s
			rest := low[strings.Index(low, m[0]):]
			if e := pdBedEnd.FindStringSubmatch(rest); e != nil {
				if end, ok := pdTime(e[1], e[2], e[3], false); ok {
					bl["end"] = end
				}
			}
			bt := "not set"
			if before != "" {
				bt = pdFriendly(before)
			}
			changes = append(changes, fmt.Sprintf("Bedtime lock starts: %s -> %s", bt, pdFriendly(s)))
		}
	}

	addChore := func(label string, mins int) {
		label = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(label), "the "))
		if label == "" || strings.Contains(label, "school") || strings.Contains(label, "weekend") || strings.Contains(label, "play") {
			return
		}
		label = strings.ToUpper(label[:1]) + label[1:]
		ea := pdSub(plan, "earning")
		list, _ := toList(ea["chores"])
		for _, c := range list {
			cm, _ := c.(map[string]any)
			if l, _ := cm["label"].(string); strings.EqualFold(strings.TrimSpace(l), label) {
				before := pdMinText(cm["reward_min"])
				cm["reward_min"] = mins
				ea["chores"] = list
				changes = append(changes, fmt.Sprintf("Chore %q reward: %s -> %d minutes", label, before, mins))
				return
			}
		}
		id := "chore_" + strings.Trim(pdSlug.ReplaceAllString(strings.ToLower(label), "_"), "_")
		list = append(list, map[string]any{"id": id, "label": label, "reward_min": mins, "confirm": "parent"})
		ea["chores"] = list
		changes = append(changes, fmt.Sprintf("New chore %q worth %d minutes", label, mins))
	}
	for _, m := range pdChoreFor.FindAllStringSubmatch(low, -1) {
		if mins, ok := pdMinutes(m[1], m[2]); ok && mins <= 600 {
			addChore(m[3], mins)
		}
	}
	for _, m := range pdChoreIs.FindAllStringSubmatch(low, -1) {
		if mins, ok := pdMinutes(m[2], m[3]); ok && mins <= 600 {
			addChore(m[1], mins)
		}
	}
	cm := pdCutoff.FindStringSubmatch(low)
	if cm == nil && strings.Contains(low, " for ") && pdChoreFor.MatchString(low) {
		cm = pdBeforeTime.FindStringSubmatch(low)
	}
	if m := cm; m != nil {
		h, mi, ap := m[1], m[2], m[3]
		if h == "" {
			h, mi, ap = m[4], m[5], m[6]
		}
		if s, ok := pdTime(h, mi, ap, true); ok {
			mult := pdSub(pdSub(plan, "earning"), "chore_before_play_multiplier")
			before, _ := mult["before_local_time"].(string)
			mult["before_local_time"] = s
			if strings.Contains(low, "double") {
				mult["factor"] = 2.0
			} else if f := pdFactor.FindStringSubmatch(low); f != nil {
				if v, err := strconv.ParseFloat(f[1], 64); err == nil && v >= 1 && v <= 5 {
					mult["factor"] = v
				}
			}
			bt := "not set"
			if before != "" {
				bt = pdFriendly(before)
			}
			changes = append(changes, fmt.Sprintf("Chore bonus cutoff: %s -> %s", bt, pdFriendly(s)))
		}
	} else if strings.Contains(low, "double") && strings.Contains(low, "chore") {
		pdSub(pdSub(plan, "earning"), "chore_before_play_multiplier")["factor"] = 2.0
		changes = append(changes, "Chore bonus: double time when chores are done before play")
	}

	rq := func() map[string]any { return pdSub(plan, "requests") }
	if pdNoAsk.MatchString(low) {
		rq()["child_can_request_more_time"] = false
		changes = append(changes, "Asking for more time: turned off")
	} else if pdYesAsk.MatchString(low) {
		rq()["child_can_request_more_time"] = true
		changes = append(changes, "Asking for more time: allowed")
	}
	if m := pdMaxReq.FindStringSubmatch(low); m != nil {
		if mins, ok := pdMinutes(m[1], m[2]); ok && mins >= 1 && mins <= 240 {
			rq()["max_request_min"] = mins
			changes = append(changes, fmt.Sprintf("Most minutes per time request: %d", mins))
		}
	}
	if m := pdPerDay.FindStringSubmatch(low); m != nil {
		v := m[1]
		if v == "" {
			v = m[2]
		}
		if n, ok := pdNumber(v); ok && n <= 50 {
			rq()["max_requests_per_day"] = int(n)
			changes = append(changes, fmt.Sprintf("Time requests per day: at most %d", int(n)))
		}
	}

	if pdHideNote.MatchString(low) {
		pdSub(plan, "reporting")["child_notice"] = false
		changes = append(changes, "Monitoring notice on the child's computer: hidden")
	} else if pdShowNote.MatchString(low) {
		pdSub(plan, "reporting")["child_notice"] = true
		changes = append(changes, "Monitoring notice on the child's computer: shown")
	}
	if m := pdEarnCap.FindStringSubmatch(low); m != nil {
		a, u := m[1], m[2]
		if a == "" {
			a, u = m[3], m[4]
		}
		if mins, ok := pdMinutes(a, u); ok && mins <= 1440 {
			pdSub(pdSub(plan, "earning"), "school_trickle")["daily_cap_min"] = mins
			changes = append(changes, fmt.Sprintf("School Mode earning cap: %d minutes a day", mins))
		}
	}
	if m := pdBankCap.FindStringSubmatch(low); m != nil {
		if mins, ok := pdMinutes(m[1], m[2]); ok && mins <= 7*24*60 {
			pdSub(plan, "time")["bank_cap_min"] = mins
			changes = append(changes, fmt.Sprintf("Banked time cap: %d minutes", mins))
		}
	}
	if m := pdDigest.FindStringSubmatch(low); m != nil {
		if s, ok := pdTime(m[1], m[2], m[3], true); ok {
			pdSub(plan, "reporting")["daily_digest_time"] = s
			changes = append(changes, "Daily digest time: "+pdFriendly(s))
		}
	}
	return plan, changes, notes
}

func pdFence() string { return string([]byte{96, 96, 96}) }

// planDraftFromJSON reads a governess-plan-v1 block (optionally inside a code fence) and merges it onto base.
func planDraftFromJSON(base map[string]any, text string) (map[string]any, error) {
	s := text
	fence := pdFence()
	if i := strings.Index(s, fence); i >= 0 {
		rest := s[i+3:]
		if nl := strings.Index(rest, "\n"); nl >= 0 {
			rest = rest[nl+1:]
		}
		if j := strings.Index(rest, fence); j >= 0 {
			s = rest[:j]
		}
	} else {
		a, b := strings.Index(s, "{"), strings.LastIndex(s, "}")
		if a < 0 || b <= a {
			return nil, fmt.Errorf("I could not find a plan in that message.")
		}
		s = s[a : b+1]
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(s)), &obj); err != nil {
		return nil, fmt.Errorf("That plan draft is not valid JSON, so I did not make an approval card.")
	}
	if p, ok := obj["plan"].(map[string]any); ok {
		obj = p
	}
	if sc, _ := obj["schema"].(string); sc != "governess-plan-v1" {
		return nil, fmt.Errorf("That plan draft is not a governess-plan-v1 plan, so I did not make an approval card.")
	}
	plan := pdClone(base)
	pdMerge(plan, obj)
	plan["schema"] = "governess-plan-v1"
	return plan, nil
}

func pdMerge(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				pdMerge(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

func pdLooksLikePlanJSON(text string) bool {
	return strings.Contains(text, "governess-plan-v1") || (strings.Contains(text, "\"schema\"") && strings.Contains(text, "{"))
}

func pdSame(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// planDraftChanges lists plain-English differences between two plans.
func planDraftChanges(before, after map[string]any) []string {
	out := []string{}
	bt, at := pmap(before["time"]), pmap(after["time"])
	ba, aa := pmap(bt["daily_allowance_min"]), pmap(at["daily_allowance_min"])
	for _, k := range []struct{ key, label string }{{"school_day", "School-day"}, {"weekend", "Weekend"}, {"holiday", "Holiday"}} {
		if !pdSame(ba[k.key], aa[k.key]) {
			out = append(out, fmt.Sprintf("%s play time: %s -> %s", k.label, pdMinText(ba[k.key]), pdMinText(aa[k.key])))
		}
	}
	bb, ab := pmap(bt["bedtime_lock"]), pmap(at["bedtime_lock"])
	if !pdSame(bb, ab) {
		out = append(out, fmt.Sprintf("Bedtime lock: %v-%v -> %v-%v", bb["start"], bb["end"], ab["start"], ab["end"]))
	}
	if !pdSame(bt["bank_cap_min"], at["bank_cap_min"]) {
		out = append(out, fmt.Sprintf("Banked time cap: %v -> %v minutes", bt["bank_cap_min"], at["bank_cap_min"]))
	}
	if !pdSame(bt["play_windows"], at["play_windows"]) {
		out = append(out, "Play hours changed")
	}
	be, ae := pmap(before["earning"]), pmap(after["earning"])
	if !pdSame(be["chores"], ae["chores"]) {
		parts := []string{}
		list, _ := toList(ae["chores"])
		for _, c := range list {
			cm := pmap(c)
			parts = append(parts, fmt.Sprintf("%v (%s)", cm["label"], pdMinText(cm["reward_min"])))
		}
		out = append(out, "Chores: "+strings.Join(parts, ", "))
	}
	if !pdSame(be["chore_before_play_multiplier"], ae["chore_before_play_multiplier"]) {
		am := pmap(ae["chore_before_play_multiplier"])
		out = append(out, fmt.Sprintf("Chore bonus: %v times before %v", am["factor"], am["before_local_time"]))
	}
	if !pdSame(pmap(be["school_trickle"])["daily_cap_min"], pmap(ae["school_trickle"])["daily_cap_min"]) {
		out = append(out, fmt.Sprintf("School Mode earning cap: %v -> %v minutes", pmap(be["school_trickle"])["daily_cap_min"], pmap(ae["school_trickle"])["daily_cap_min"]))
	}
	br, ar := pmap(before["requests"]), pmap(after["requests"])
	for _, k := range []struct{ key, label string }{{"child_can_request_more_time", "Child may ask for more time"}, {"max_request_min", "Most minutes per time request"}, {"max_requests_per_day", "Time requests per day"}} {
		if !pdSame(br[k.key], ar[k.key]) {
			out = append(out, fmt.Sprintf("%s: %v -> %v", k.label, br[k.key], ar[k.key]))
		}
	}
	bp, ap := pmap(before["reporting"]), pmap(after["reporting"])
	if !pdSame(bp["child_notice"], ap["child_notice"]) {
		out = append(out, fmt.Sprintf("Monitoring notice on the child's computer: %v -> %v", bp["child_notice"], ap["child_notice"]))
	}
	if !pdSame(bp["daily_digest_time"], ap["daily_digest_time"]) {
		out = append(out, fmt.Sprintf("Daily digest time: %v -> %v", bp["daily_digest_time"], ap["daily_digest_time"]))
	}
	if len(out) == 0 && !pdSame(before, after) {
		out = append(out, "Other plan settings changed")
	}
	return out
}
