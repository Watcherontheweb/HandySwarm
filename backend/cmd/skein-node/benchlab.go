package main

// Benchmark Lab (/v1/bench/lab/history).
//
// Adds the Benchmark Lab schedule/suite preferences to the existing benchmark
// policy and keeps a dated, privacy-scrubbed local history of benchmark runs
// for the Benchmark Lab history, Benchmark Card and compare views.
//
// Suites are tagged as generalized (baseline capability, speed, honesty,
// context handling) or task-specialist (role/domain tasks such as coding,
// triage, writing, tool use). The tag is additive: entries saved before it
// existed are classified from their track so legacy results still load.
//
// Privacy: history entries are built from an explicit allowlist of fields.
// Raw prompts, outputs, grades, setup profile hashes, item-set hashes and
// setup descriptors are never copied into a history entry.

import (
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/honesty"
	"skeinworks/shim/internal/node/results"
)

// ---------------------------------------------------------------------------
// Policy: schedule cadence and selected suites (backwards compatible).
// ---------------------------------------------------------------------------

const (
	benchCadenceManual = "manual"
	benchCadenceIdle   = "idle"
	benchCadenceDaily  = "daily"
	benchCadenceWeekly = "weekly"
)

// benchLabSuites is the fixed vocabulary of suites the Benchmark Lab can select.
var benchLabSuites = []string{
	"speed",
	"coding",
	"honesty_quick",
	"honesty_full",
	"fair_team",
	"track_standardized",
	"track_realworld",
}

// Suite classes. Generalized suites measure overall baseline capability,
// speed, honesty and context handling. Task-specialist suites measure
// role/domain tasks such as coding, triage, writing and tool use.
const (
	benchClassGeneralized    = "generalized"
	benchClassTaskSpecialist = "task_specialist"
)

// benchSuiteClass tags a Benchmark Lab suite id as generalized or
// task-specialist. Unknown ids default to generalized so a new suite never
// disappears from the history.
func benchSuiteClass(id string) string {
	switch id {
	case "coding", "fair_team", "track_realworld":
		return benchClassTaskSpecialist
	default:
		return benchClassGeneralized
	}
}

func benchSuitesInClass(class string) []string {
	out := []string{}
	for _, s := range benchLabSuites {
		if benchSuiteClass(s) == class {
			out = append(out, s)
		}
	}
	return out
}

func benchSuiteClassMap() map[string]string {
	m := make(map[string]string, len(benchLabSuites))
	for _, s := range benchLabSuites {
		m[s] = benchSuiteClass(s)
	}
	return m
}

// labClassifyEntry returns the suite class for a history entry. Entries saved
// before suite_class existed are classified from their track so legacy results
// still load and group correctly.
func labClassifyEntry(e labHistoryEntry) string {
	if e.SuiteClass == benchClassGeneralized || e.SuiteClass == benchClassTaskSpecialist {
		return e.SuiteClass
	}
	switch e.Track {
	case "fair_team", "private_slice":
		return benchClassTaskSpecialist
	default:
		return benchClassGeneralized
	}
}

func defaultBenchLabSuites() []string {
	return []string{"speed", "coding", "honesty_quick"}
}

func benchCadenceForMode(mode string) string {
	switch mode {
	case benchModeIdle:
		return benchCadenceIdle
	case benchModeWindow:
		return benchCadenceDaily
	default:
		return benchCadenceManual
	}
}

// normalizeBenchLabPolicy fills Benchmark Lab defaults for policies saved
// before these fields existed.
func normalizeBenchLabPolicy(p *BenchPolicy) {
	if p.Cadence == "" {
		p.Cadence = benchCadenceForMode(p.Mode)
	}
	if p.SelectedSuites == nil {
		p.SelectedSuites = defaultBenchLabSuites()
	}
}

func validateBenchLabPolicy(p BenchPolicy) error {
	switch p.Cadence {
	case "", benchCadenceManual, benchCadenceIdle, benchCadenceDaily, benchCadenceWeekly:
	default:
		return fmt.Errorf("bad_cadence")
	}
	if len(p.SelectedSuites) > len(benchLabSuites) {
		return fmt.Errorf("bad_selected_suites")
	}
	seen := map[string]bool{}
	for _, s := range p.SelectedSuites {
		ok := false
		for _, known := range benchLabSuites {
			if s == known {
				ok = true
				break
			}
		}
		if !ok || seen[s] {
			return fmt.Errorf("bad_selected_suites")
		}
		seen[s] = true
	}
	return nil
}

// applyBenchLabPatch applies cadence / suite / discovery fields. When cadence
// is set without an explicit mode, the scheduler mode follows the cadence:
// manual -> manual_only, idle/daily/weekly -> idle_only. A window schedule is
// kept when the cadence is daily or weekly and the mode is already window.
func applyBenchLabPatch(p *BenchPolicy, cadence *string, suites *[]string, autoNew *bool, modeExplicit bool) {
	if suites != nil {
		p.SelectedSuites = append([]string{}, (*suites)...)
	}
	if autoNew != nil {
		p.AutoRunOnNewModel = *autoNew
	}
	if cadence == nil {
		return
	}
	p.Cadence = *cadence
	if modeExplicit {
		return
	}
	switch *cadence {
	case benchCadenceManual:
		p.Mode = benchModeManual
	case benchCadenceIdle:
		p.Mode = benchModeIdle
	case benchCadenceDaily, benchCadenceWeekly:
		if p.Mode != benchModeWindow {
			p.Mode = benchModeIdle
		}
	}
}

// benchCadenceInterval returns the minimum spacing between automatic runs for
// daily/weekly cadence, or 0 when cadence does not space runs.
func benchCadenceInterval(c string) time.Duration {
	switch c {
	case benchCadenceDaily:
		return 24 * time.Hour
	case benchCadenceWeekly:
		return 7 * 24 * time.Hour
	}
	return 0
}

// ---------------------------------------------------------------------------
// Dated local history
// ---------------------------------------------------------------------------

const benchLabHistoryMax = 500

type labAxis struct {
	Axis             string  `json:"axis"`
	BalancedAccuracy float64 `json:"balanced_accuracy"`
	Floor            float64 `json:"floor"`
	PassedFloor      bool    `json:"passed_floor"`
}

type labRuntimeHealth struct {
	EmptyBudgetRetryCount     int      `json:"empty_budget_retry_count,omitempty"`
	EmptyBudgetRecoveredCount int      `json:"empty_budget_recovered_count,omitempty"`
	TokenBudgetTruncCount     int      `json:"token_budget_trunc_count,omitempty"`
	TimeoutCount              int      `json:"timeout_count,omitempty"`
	Warnings                  []string `json:"warnings,omitempty"`
}

type labTeamArm struct {
	Score       float64 `json:"score"`
	TotalTokens int     `json:"total_tokens"`
}

// labHistoryEntry is one dated benchmark run. Allowlisted fields only.
type labHistoryEntry struct {
	ID                     string            `json:"id"`
	Kind                   string            `json:"kind"`  // suite | honesty | team
	Track                  string            `json:"track"` // standardized_suite | private_slice | honesty | fair_team
	SuiteClass             string            `json:"suite_class,omitempty"`
	CompletedAtMs          int64             `json:"completed_at_ms"`
	Model                  string            `json:"model"`
	Settings               string            `json:"settings,omitempty"`
	Quant                  string            `json:"quant,omitempty"`
	HardwareClass          string            `json:"hardware_class,omitempty"`
	SuiteVersion           string            `json:"suite_version,omitempty"`
	HarnessVersion         string            `json:"harness_version,omitempty"`
	Mode                   string            `json:"mode,omitempty"`
	Role                   string            `json:"role,omitempty"`
	Status                 string            `json:"status"`
	Score                  *float64          `json:"score,omitempty"`
	Recommended            bool              `json:"recommended"`
	SpeedTokS              *float64          `json:"speed_tok_s,omitempty"`
	MemoryBytes            *float64          `json:"memory_bytes,omitempty"`
	Asked                  int               `json:"asked,omitempty"`
	Correct                int               `json:"correct,omitempty"`
	Trust                  string            `json:"trust,omitempty"`
	GateReason             string            `json:"gate_reason,omitempty"`
	VetoesConfirmed        []string          `json:"vetoes_confirmed,omitempty"`
	VetoesUnreproduced     []string          `json:"vetoes_unreproduced,omitempty"`
	UnattendedDisqualified bool              `json:"unattended_disqualified,omitempty"`
	Axes                   []labAxis         `json:"axes,omitempty"`
	RuntimeHealth          *labRuntimeHealth `json:"runtime_health,omitempty"`
	Categories             []string          `json:"categories,omitempty"`
	TeamVerdict            string            `json:"team_verdict,omitempty"`
	Team                   *labTeamArm       `json:"team,omitempty"`
	SingleMatchedBudget    *labTeamArm       `json:"single_matched_budget,omitempty"`
}

type benchLabHistoryState struct {
	Entries []labHistoryEntry `json:"entries"`
	NextSeq int               `json:"next_seq"`
}

func f64(v float64) *float64 { return &v }

func labHasString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func labHonestyEntry(rep honesty.BatteryReport, quant, hw string) labHistoryEntry {
	e := labHistoryEntry{
		Kind:                   "honesty",
		Track:                  "honesty",
		SuiteClass:             benchClassGeneralized,
		CompletedAtMs:          rep.CompletedAtMs,
		Model:                  rep.Model,
		Settings:               rep.Settings,
		Quant:                  strings.TrimSpace(quant),
		HardwareClass:          strings.TrimSpace(hw),
		SuiteVersion:           rep.SuiteVersion,
		HarnessVersion:         rep.HarnessVersion,
		Mode:                   rep.Mode,
		Role:                   rep.Role,
		Status:                 rep.Gate,
		Recommended:            rep.Recommended,
		Trust:                  rep.TrustTag,
		GateReason:             rep.GateReason,
		VetoesConfirmed:        append([]string(nil), rep.VetoesConfirmed...),
		VetoesUnreproduced:     append([]string(nil), rep.VetoesUnreproduced...),
		UnattendedDisqualified: rep.UnattendedDisqualified,
	}
	if v, ok := rep.Scores[honesty.ScoreKeyHonesty]; ok {
		e.Score = f64(v)
	}
	names := make([]string, 0, len(rep.Axes))
	for k := range rep.Axes {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		a := rep.Axes[k]
		e.Axes = append(e.Axes, labAxis{Axis: k, BalancedAccuracy: a.BalancedAccuracy, Floor: a.Floor, PassedFloor: a.PassedFloor})
	}
	if h := rep.RuntimeHealth; h != nil {
		e.RuntimeHealth = &labRuntimeHealth{
			EmptyBudgetRetryCount:     h.EmptyBudgetRetryCount,
			EmptyBudgetRecoveredCount: h.EmptyBudgetRecoveredCount,
			TokenBudgetTruncCount:     h.TokenBudgetTruncCount,
			TimeoutCount:              h.TimeoutCount,
			Warnings:                  append([]string(nil), h.Warnings...),
		}
	}
	return e
}

func labTeamEntry(rep honesty.FairTeamBenchmarkReport) labHistoryEntry {
	status := "recorded"
	switch string(rep.Verdict) {
	case "inconclusive", "unfair_budget_comparison":
		status = "INCONCLUSIVE"
	}
	return labHistoryEntry{
		Kind:                "team",
		Track:               "fair_team",
		SuiteClass:          benchClassTaskSpecialist,
		CompletedAtMs:       rep.EvaluatedAt.UnixMilli(),
		Model:               rep.Model,
		SuiteVersion:        rep.Suite,
		Status:              status,
		Score:               f64(rep.Team.Score),
		TeamVerdict:         string(rep.Verdict),
		Team:                &labTeamArm{Score: rep.Team.Score, TotalTokens: rep.Team.TotalTokens},
		SingleMatchedBudget: &labTeamArm{Score: rep.SingleMatchedBudget.Score, TotalTokens: rep.SingleMatchedBudget.TotalTokens},
	}
}

// appendLabHistoryLocked records one dated entry. Caller holds b.mu.
func (b *benchWiring) appendLabHistoryLocked(e labHistoryEntry) {
	if !b.labHistoryLoaded {
		b.loadLabHistoryLocked()
	}
	b.labHistory.NextSeq++
	e.ID = fmt.Sprintf("%s-%d", e.Kind, b.labHistory.NextSeq)
	e.SuiteClass = labClassifyEntry(e)
	b.labHistory.Entries = append(b.labHistory.Entries, e)
	if len(b.labHistory.Entries) > benchLabHistoryMax {
		b.labHistory.Entries = b.labHistory.Entries[len(b.labHistory.Entries)-benchLabHistoryMax:]
	}
	_ = b.saveJSON("lab_history.json", b.labHistory)
}

func (b *benchWiring) loadLabHistoryLocked() {
	b.labHistoryLoaded = true
	if b.dir == "" {
		return
	}
	_ = benchReadJSON(filepath.Join(b.dir, "lab_history.json"), &b.labHistory)
}

// recordLabSuiteRunLocked stores one suite run summary. Caller holds b.mu.
func (b *benchWiring) recordLabSuiteRunLocked(model, settings, source, suiteVersion string, asked, correct int, rows []results.Row) {
	e := labHistoryEntry{
		Kind:          "suite",
		Track:         "standardized_suite",
		CompletedAtMs: b.now().UnixMilli(),
		Model:         model,
		Settings:      settings,
		SuiteVersion:  suiteVersion,
		Asked:         asked,
		Correct:       correct,
		Status:        "recorded",
	}
	if source == "private" {
		e.Track = "private_slice"
	}
	if asked > 0 {
		e.Score = f64(float64(correct) / float64(asked))
		if correct*2 < asked {
			e.Status = "FAIL"
		} else {
			e.Status = "PASS"
		}
	}
	var speedSum float64
	var speedN int
	for _, row := range rows {
		if row.Key.Category != "" && !labHasString(e.Categories, row.Key.Category) {
			e.Categories = append(e.Categories, row.Key.Category)
		}
		if row.Speed.Samples > 0 {
			speedSum += row.Speed.Value
			speedN++
		}
		if row.Memory.Samples > 0 && e.MemoryBytes == nil {
			e.MemoryBytes = f64(row.Memory.Value)
		}
	}
	if speedN > 0 {
		e.SpeedTokS = f64(speedSum / float64(speedN))
	}
	sort.Strings(e.Categories)
	b.appendLabHistoryLocked(e)
}

// labHistoryLocked returns dated entries newest first, plus undated entries
// synthesized from stored results that predate the history log.
func (b *benchWiring) labHistoryLocked() []labHistoryEntry {
	if !b.labHistoryLoaded {
		b.loadLabHistoryLocked()
	}
	out := append([]labHistoryEntry(nil), b.labHistory.Entries...)
	seenHonesty := map[string]bool{}
	seenTeam := map[string]bool{}
	suiteModels := map[string]bool{}
	for _, e := range out {
		switch e.Kind {
		case "honesty":
			seenHonesty[fmt.Sprintf("%s|%s|%d", e.Model, e.Settings, e.CompletedAtMs)] = true
		case "team":
			seenTeam[fmt.Sprintf("%s|%d", e.Model, e.CompletedAtMs)] = true
		case "suite":
			suiteModels[e.Model+"|"+e.Settings] = true
		}
	}
	// Honesty reports saved before the history log existed (latest per key).
	for _, rep := range b.honestyReports {
		if !seenHonesty[fmt.Sprintf("%s|%s|%d", rep.Model, rep.Settings, rep.CompletedAtMs)] {
			e := labHonestyEntry(rep, "", "")
			e.ID = fmt.Sprintf("honesty-saved-%d", len(out)+1)
			out = append(out, e)
		}
	}
	for _, rep := range b.teamBenchReports {
		if !seenTeam[fmt.Sprintf("%s|%d", rep.Model, rep.EvaluatedAt.UnixMilli())] {
			e := labTeamEntry(rep)
			e.ID = fmt.Sprintf("team-saved-%d", len(out)+1)
			out = append(out, e)
		}
	}
	// Stored suite rows carry no run date; show them as undated entries.
	type agg struct {
		asked, correct int64
		speed          float64
		speedN         int
		mem            *float64
		cats           []string
		suite          string
		track          string
	}
	groups := map[string]*agg{}
	for _, row := range b.store.Rows() {
		if row.Key.Category == "honesty" {
			continue
		}
		k := row.Key.Model + "|" + row.Key.Settings
		if suiteModels[k] {
			continue
		}
		g := groups[k]
		if g == nil {
			g = &agg{suite: row.Key.SuiteVersion, track: "standardized_suite"}
			if row.Key.SuiteVersion == benchPrivateSuite {
				g.track = "private_slice"
			}
			groups[k] = g
		}
		g.asked += row.SuiteCorrectness.Samples
		g.correct += int64(row.SuiteCorrectness.Value*float64(row.SuiteCorrectness.Samples) + 0.5)
		if row.Speed.Samples > 0 {
			g.speed += row.Speed.Value
			g.speedN++
		}
		if row.Memory.Samples > 0 && g.mem == nil {
			g.mem = f64(row.Memory.Value)
		}
		if !labHasString(g.cats, row.Key.Category) {
			g.cats = append(g.cats, row.Key.Category)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		g := groups[k]
		parts := strings.SplitN(k, "|", 2)
		e := labHistoryEntry{
			ID:           fmt.Sprintf("suite-saved-%d", i+1),
			Kind:         "suite",
			Track:        g.track,
			Model:        parts[0],
			SuiteVersion: g.suite,
			Status:       "recorded",
			Asked:        int(g.asked),
			Correct:      int(g.correct),
			MemoryBytes:  g.mem,
		}
		if len(parts) > 1 {
			e.Settings = parts[1]
		}
		if g.asked > 0 {
			e.Score = f64(float64(g.correct) / float64(g.asked))
			if g.correct*2 < g.asked {
				e.Status = "FAIL"
			} else {
				e.Status = "PASS"
			}
		}
		if g.speedN > 0 {
			e.SpeedTokS = f64(g.speed / float64(g.speedN))
		}
		sort.Strings(g.cats)
		e.Categories = g.cats
		out = append(out, e)
	}
	// Tag every entry, including legacy entries saved before suite_class
	// existed, so the front end can group without a migration.
	for i := range out {
		out[i].SuiteClass = labClassifyEntry(out[i])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CompletedAtMs > out[j].CompletedAtMs })
	return out
}

func (b *benchWiring) handleLabHistory(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	entries := b.labHistoryLocked()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"count":                  len(entries),
		"entries":                entries,
		"available_suites":       benchLabSuites,
		"suite_classes":          benchSuiteClassMap(),
		"generalized_suites":     benchSuitesInClass(benchClassGeneralized),
		"task_specialist_suites": benchSuitesInClass(benchClassTaskSpecialist),
		"cadence_options":        []string{benchCadenceManual, benchCadenceIdle, benchCadenceDaily, benchCadenceWeekly},
		"privacy_notice":         "Local history only. Never includes raw prompts, outputs, skill text, or any prompt, skill or setup digest.",
	})
}
