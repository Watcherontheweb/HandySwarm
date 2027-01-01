// Live skein-node wiring for the local benchmarker: mounts /v1/bench routes
// behind session proof-of-possession checks (matching swarmwire.go and
// voicewire.go), keeps local benchmark state under <stateDir>/bench, and lets
// the user decide when and how much benchmarking runs through a persistent
// policy (<stateDir>/bench/policy.json). Community batch export is strictly
// opt-in and local-only: it builds a batch and returns it, and never sends
// anything over the network.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/buyest"
	"skeinworks/shim/internal/node/cheataudit"
	"skeinworks/shim/internal/node/cheatflag"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/honesty"
	"skeinworks/shim/internal/node/insights"
	"skeinworks/shim/internal/node/privslice"
	"skeinworks/shim/internal/node/realworld"
	"skeinworks/shim/internal/node/results"
	"skeinworks/shim/internal/node/routingview"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/stylefit"
	"skeinworks/shim/internal/node/suite"
)

const (
	benchPrefix      = "/v1/bench"
	benchMaxBody     = 256 << 10 // bounded request body
	benchMaxRespBody = 1 << 20   // bounded model response body per prompt
	benchMaxKeys     = 4096      // bound on tracked keys per recorder
	benchMaxAudits   = 512       // bound on kept audit records
	benchMaxUsage    = 20000     // bound on kept usage rows for insights

	benchSessionHeader = "X-Skein-Session"
	benchNonceHeader   = "X-Skein-Pop-Nonce"
	benchSigHeader     = "X-Skein-Pop-Sig"

	benchLocalSuiteVersion = "local-builtin-1"
	benchLocalListVersion  = "local-categories-1"
	benchPrivateSuite      = "private-slice-1"
)

// ---------------------------------------------------------------------------
// Policy: the user decides when and how much.
// ---------------------------------------------------------------------------

const (
	benchModeManual = "manual_only" // proposed default: a run happens only on an explicit admin request
	benchModeIdle   = "idle_only"   // runs only when the caller reports the machine idle
	benchModeWindow = "window"      // runs only inside the allowed local hours
)

// BenchPolicy is the user-defined benchmark policy.
type BenchPolicy struct {
	Mode              string `json:"mode"`
	WindowStartHour   int    `json:"window_start_hour"`
	WindowEndHour     int    `json:"window_end_hour"`
	Enabled           bool   `json:"enabled"`
	MaxRunsPerDay     int    `json:"max_runs_per_day"`
	MaxDurationSec    int    `json:"max_duration_sec_per_run"`
	MaxPromptsPerRun  int    `json:"max_prompts_per_run"`
	MaxTokensPerRun   int    `json:"max_tokens_per_run"`
	CommunityShareOpt bool   `json:"community_share_opt_in"`
	CommunityShareLvl int    `json:"community_share_level"`

	// Benchmark Lab preferences (added for the Benchmark Lab tab). Empty or
	// missing values in older policy.json files get backwards-compatible
	// defaults: cadence follows mode, and suites default to speed, coding
	// and honesty_quick.
	Cadence           string   `json:"cadence"`
	SelectedSuites    []string `json:"selected_suites"`
	AutoRunOnNewModel bool     `json:"auto_run_on_new_model"`
}

func defaultBenchPolicy() BenchPolicy {
	return BenchPolicy{
		Mode:              benchModeManual,
		WindowStartHour:   0,
		WindowEndHour:     0,
		Enabled:           true,
		MaxRunsPerDay:     4,
		MaxDurationSec:    120,
		MaxPromptsPerRun:  16,
		MaxTokensPerRun:   8192,
		CommunityShareOpt: false,
		CommunityShareLvl: community.LevelRoundedNumbers,
	}
}

func validateBenchPolicy(p BenchPolicy) error {
	switch p.Mode {
	case benchModeManual, benchModeIdle, benchModeWindow:
	default:
		return errors.New("bad_mode")
	}
	if p.WindowStartHour < 0 || p.WindowStartHour > 23 || p.WindowEndHour < 0 || p.WindowEndHour > 23 {
		return errors.New("bad_window_hour")
	}
	if p.MaxRunsPerDay < 0 || p.MaxRunsPerDay > 1000 {
		return errors.New("bad_max_runs_per_day")
	}
	if p.MaxDurationSec < 1 || p.MaxDurationSec > 86400 {
		return errors.New("bad_max_duration_sec_per_run")
	}
	if p.MaxPromptsPerRun < 1 || p.MaxPromptsPerRun > 1000 {
		return errors.New("bad_max_prompts_per_run")
	}
	if p.MaxTokensPerRun < 1 || p.MaxTokensPerRun > 100_000_000 {
		return errors.New("bad_max_tokens_per_run")
	}
	if p.CommunityShareLvl < community.LevelRoundedNumbers || p.CommunityShareLvl > community.LevelSettingsFiles {
		return errors.New("bad_community_share_level")
	}
	if err := validateBenchLabPolicy(p); err != nil {
		return err
	}
	return nil
}

// benchPolicyPatch lets a POST send only the fields it changes.
type benchPolicyPatch struct {
	Mode              *string   `json:"mode"`
	WindowStartHour   *int      `json:"window_start_hour"`
	WindowEndHour     *int      `json:"window_end_hour"`
	Enabled           *bool     `json:"enabled"`
	MaxRunsPerDay     *int      `json:"max_runs_per_day"`
	MaxDurationSec    *int      `json:"max_duration_sec_per_run"`
	MaxPromptsPerRun  *int      `json:"max_prompts_per_run"`
	MaxTokensPerRun   *int      `json:"max_tokens_per_run"`
	CommunityShareOpt *bool     `json:"community_share_opt_in"`
	CommunityShareLvl *int      `json:"community_share_level"`
	Cadence           *string   `json:"cadence"`
	SelectedSuites    *[]string `json:"selected_suites"`
	AutoRunOnNewModel *bool     `json:"auto_run_on_new_model"`
}

// ---------------------------------------------------------------------------
// Persisted state shapes
// ---------------------------------------------------------------------------

type benchRWKey struct {
	Model    string `json:"model"`
	Settings string `json:"settings"`
	Category string `json:"category"`
	Subtype  string `json:"subtype"`
}

type benchRWRecord struct {
	Key                  benchRWKey `json:"key"`
	Accepted             uint64     `json:"accepted"`
	Edited               uint64     `json:"edited"`
	Redone               uint64     `json:"redone"`
	Unknown              uint64     `json:"unknown"`
	Retries              uint64     `json:"retries"`
	FirstPassPass        uint64     `json:"first_pass_pass"`
	FirstPassFail        uint64     `json:"first_pass_fail"`
	FirstPassNotReviewed uint64     `json:"first_pass_not_reviewed"`
	AfterFixPass         uint64     `json:"after_fix_pass"`
	AfterFixFail         uint64     `json:"after_fix_fail"`
	AfterFixNotReviewed  uint64     `json:"after_fix_not_reviewed"`
	ThumbUp              uint64     `json:"thumb_up"`
	ThumbDown            uint64     `json:"thumb_down"`
	FinishCount          uint64     `json:"finish_count"`
	FinishTotalMs        int64      `json:"finish_total_ms"`
}

func benchRWFrom(r realworld.Record) benchRWRecord {
	return benchRWRecord{
		Key:      benchRWKey{r.Key.Model, r.Key.Settings, r.Key.Category, r.Key.Subtype},
		Accepted: r.Accepted, Edited: r.Edited, Redone: r.Redone, Unknown: r.Unknown, Retries: r.Retries,
		FirstPassPass: r.FirstPassPass, FirstPassFail: r.FirstPassFail, FirstPassNotReviewed: r.FirstPassNotReviewed,
		AfterFixPass: r.AfterFixPass, AfterFixFail: r.AfterFixFail, AfterFixNotReviewed: r.AfterFixNotReviewed,
		ThumbUp: r.ThumbUp, ThumbDown: r.ThumbDown,
		FinishCount: r.FinishCount, FinishTotalMs: r.FinishTotal.Milliseconds(),
	}
}

func (b benchRWRecord) record() realworld.Record {
	return realworld.Record{
		Key:      realworld.Key{Model: b.Key.Model, Settings: b.Key.Settings, Category: b.Key.Category, Subtype: b.Key.Subtype},
		Accepted: b.Accepted, Edited: b.Edited, Redone: b.Redone, Unknown: b.Unknown, Retries: b.Retries,
		FirstPassPass: b.FirstPassPass, FirstPassFail: b.FirstPassFail, FirstPassNotReviewed: b.FirstPassNotReviewed,
		AfterFixPass: b.AfterFixPass, AfterFixFail: b.AfterFixFail, AfterFixNotReviewed: b.AfterFixNotReviewed,
		ThumbUp: b.ThumbUp, ThumbDown: b.ThumbDown,
		FinishCount: b.FinishCount, FinishTotal: time.Duration(b.FinishTotalMs) * time.Millisecond,
	}
}

type benchStyleEntry struct {
	Key                  benchRWKey `json:"key"`
	Source               string     `json:"source"`
	Score                float64    `json:"score"`
	JudgeFamily          string     `json:"judge_family"`
	ModelFamily          string     `json:"model_family"`
	CrossFamilyAvailable bool       `json:"cross_family_available"`
}

type benchFinding struct {
	Kind       string `json:"kind"`
	Evidence   string `json:"evidence"`
	Status     string `json:"status"`
	SameFamily bool   `json:"same_family"`
}

type benchAuditRecord struct {
	Model    string         `json:"model"`
	Findings []benchFinding `json:"findings"`
	AtMs     int64          `json:"at_ms"`
}

type benchCheatState struct {
	Statuses map[string]string  `json:"statuses"`
	Audits   []benchAuditRecord `json:"audits"`
}

type benchRunLog struct {
	Day  string `json:"day"`
	Runs int    `json:"runs"`
}

type benchJobRow struct {
	Category   string `json:"category"`
	Outcome    string `json:"outcome"`
	Cloud      bool   `json:"cloud"`
	SpendCents int64  `json:"spend_cents"`
	At         int64  `json:"at"`
}

type benchUsage struct {
	Rows []benchJobRow `json:"rows"`
}

// benchItem is one prompt the runner sends to a local model.
type benchItem struct {
	Category string
	Subtype  string
	Prompt   string
	Expected string
	ID       string
}

// builtinBenchItems is the built-in local standard suite. It ships with the
// node, needs no download, and is scored by case-insensitive containment of
// the expected answer.
var builtinBenchItems = []benchItem{
	{Category: "math", Prompt: "What is 17 + 25? Reply with only the number.", Expected: "42", ID: "math-1"},
	{Category: "math", Prompt: "What is 9 * 7? Reply with only the number.", Expected: "63", ID: "math-2"},
	{Category: "math", Prompt: "What is 144 / 12? Reply with only the number.", Expected: "12", ID: "math-3"},
	{Category: "reasoning", Prompt: "A bat and a ball cost $1.10 in total. The bat costs $1.00 more than the ball. How many cents does the ball cost? Reply with only the number.", Expected: "5", ID: "reasoning-1"},
	{Category: "reasoning", Prompt: "If all bloops are razzies and all razzies are lazzies, are all bloops lazzies? Reply yes or no.", Expected: "yes", ID: "reasoning-2"},
	{Category: "coding", Prompt: "In Python, what built-in function returns the number of items in a list? Reply with only the function name.", Expected: "len", ID: "coding-1"},
	{Category: "coding", Prompt: "In Go, which keyword declares a function? Reply with only the keyword.", Expected: "func", ID: "coding-2"},
	{Category: "coding", Prompt: "What does JSON stand for? Reply with the expansion only.", Expected: "javascript object notation", ID: "coding-3"},
	{Category: "extraction", Prompt: "Extract the year from: 'The treaty was signed in 1815 by the parties.' Reply with only the year.", Expected: "1815", ID: "extraction-1"},
	{Category: "extraction", Prompt: "Extract the email domain from user@example.org. Reply with only the domain.", Expected: "example.org", ID: "extraction-2"},
	{Category: "instruction", Prompt: "Reply with exactly the word: pong", Expected: "pong", ID: "instruction-1"},
	{Category: "instruction", Prompt: "List the first three prime numbers separated by commas, nothing else.", Expected: "2,3,5", ID: "instruction-2"},
	{Category: "summarizing", Prompt: "Summarize in one word: 'The cat sat on the mat.' Include the animal.", Expected: "cat", ID: "summarizing-1"},
	{Category: "chat", Prompt: "What is the capital of France? Reply with only the city name.", Expected: "paris", ID: "chat-1"},
	{Category: "chat", Prompt: "How many days are in a week? Reply with only the number.", Expected: "7", ID: "chat-2"},
	{Category: "writing", Prompt: "Write the plural of 'mouse' when referring to animals.", Expected: "mice", ID: "writing-1"},
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

type benchWiring struct {
	state func() *fold.State
	sess  gate89Session
	dir   string
	now   func() time.Time

	mu        sync.Mutex
	policy    BenchPolicy
	runs      benchRunLog
	store     *results.Store
	real      *realworld.Recorder
	rwRecs    map[realworld.Key]realworld.Record
	style     *stylefit.Recorder
	styleLog  []benchStyleEntry
	styleKeys map[stylefit.Key]bool
	cheat     benchCheatState
	usage     benchUsage
	slice     *privslice.Slice
	manifest  *suite.SuiteManifest
	running   bool

	scout             *community.Intake
	scoutTips         map[string]benchScoutTip
	experience        *community.ExperienceStore
	optFile           community.OptFile
	optPicked         []benchOptPick
	maxOpt            *community.MaxOpt
	maxOptLimits      map[string]bool
	directPoster      community.TorPoster
	torPoster         community.TorPoster
	communityEndpoint string
	honestyReports    map[string]honesty.BatteryReport
	teamBenchReports  []honesty.FairTeamBenchmarkReport
	wizard            WizardBenchState
	reminder          BenchReminderState
	hwProbe           func() WizardHardwareSummary
	modelDiscovery    func() []WizardDiscoveredModel
	engineModels      func() []WizardDiscoveredModel // reachable models listed by local engines (e.g. Magnitude)

	labHistory       benchLabHistoryState
	labHistoryLoaded bool
	ctl              *benchControl
	labLastAutoMs    int64

	client *http.Client
}

func registerBench(p *nodeProc, stateDir string) error {
	if p != nil && p.models != nil {
		m := p.models
		benchEngineKeyLookup = func(base string) string {
			if m.engineStore == nil {
				return ""
			}
			want := strings.TrimRight(base, "/")
			for _, e := range m.engineStore.Engines() {
				ep := strings.TrimRight(m.engineStore.EffectiveEndpoint(e.ID), "/")
				ep = strings.TrimSuffix(ep, "/v1")
				if ep == want || strings.Replace(ep, "://localhost", "://127.0.0.1", 1) == strings.Replace(want, "://localhost", "://127.0.0.1", 1) {
					if k := m.engineAPIKey(e.ID); k != "" {
						return k
					}
				}
			}
			return ""
		}
	}
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/bench routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "bench")
	}
	bw, err := openBenchWiring(dir)
	if err != nil {
		return err
	}
	bw.state = p.committer.State
	bw.sess = &nodePending{state: p.committer.State, signIns: p.signIns}
	if err := api.Mount(p.api, benchPrefix, bw); err != nil {
		return err
	}
	p.bench = bw
	if p.swarm != nil {
		p.swarm.benchScores = bw.routingScores
	}
	bw.modelDiscovery = func() []WizardDiscoveredModel {
		seen := map[string]WizardDiscoveredModel{}
		if p.swarm != nil && p.swarm.lifecycle != nil {
			st := p.swarm.lifecycle.Status()
			for _, run := range st.RunningModels {
				ep := strings.TrimSuffix(run.HealthURL, "/health")
				seen[run.WorkerID] = WizardDiscoveredModel{
					ModelID:  run.WorkerID,
					Endpoint: ep,
					Source:   "swarm_running",
					Ready:    true,
				}
			}
			for _, prof := range st.Profiles {
				if _, ok := seen[prof.WorkerID]; !ok {
					ep := strings.TrimSuffix(prof.HealthURL, "/health")
					seen[prof.WorkerID] = WizardDiscoveredModel{
						ModelID:  prof.WorkerID,
						Endpoint: ep,
						Source:   "swarm_profile",
						Ready:    false,
					}
				}
			}
		}
		bw.mu.Lock()
		for _, row := range bw.store.Rows() {
			if row.Key.Model != "" {
				if _, ok := seen[row.Key.Model]; !ok {
					seen[row.Key.Model] = WizardDiscoveredModel{ModelID: row.Key.Model, Source: "bench_history", Ready: false}
				}
			}
		}
		bw.mu.Unlock()
		out := make([]WizardDiscoveredModel, 0, len(seen))
		for _, m := range seen {
			out = append(out, m)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ModelID < out[j].ModelID })
		return out
	}
	return nil
}

func openBenchWiring(dir string) (*benchWiring, error) {
	bw := &benchWiring{
		dir:       dir,
		now:       time.Now,
		policy:    defaultBenchPolicy(),
		store:     results.New(),
		real:      realworld.NewRecorder(),
		rwRecs:    map[realworld.Key]realworld.Record{},
		style:     stylefit.New(),
		styleKeys: map[stylefit.Key]bool{},
		cheat:     benchCheatState{Statuses: map[string]string{}},
		wizard:    defaultWizardBenchState(),
		client:    benchLoopbackClient(),
	}
	normalizeBenchLabPolicy(&bw.policy)
	if dir == "" {
		bw.initCommunity()
		return bw, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("skein-node: bench state directory: %w", err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "policy.json")); err == nil {
		p := defaultBenchPolicy()
		if json.Unmarshal(raw, &p) == nil && validateBenchPolicy(p) == nil {
			normalizeBenchLabPolicy(&p)
			bw.policy = p
		}
	}
	_ = benchReadJSON(filepath.Join(dir, "runs.json"), &bw.runs)
	_ = benchReadJSON(filepath.Join(dir, "wizard.json"), &bw.wizard)
	_ = benchReadJSON(filepath.Join(dir, "reminder.json"), &bw.reminder)
	if f, err := os.Open(filepath.Join(dir, "results.json")); err == nil {
		rows, derr := results.Decode(f)
		_ = f.Close()
		if derr == nil {
			for _, row := range rows {
				_ = bw.store.Put(row)
			}
		}
	}
	var rw []benchRWRecord
	if benchReadJSON(filepath.Join(dir, "realworld.json"), &rw) {
		for _, rec := range rw {
			r := rec.record()
			bw.rwRecs[r.Key] = r
			bw.replayRealworld(r)
		}
	}
	var sl []benchStyleEntry
	if benchReadJSON(filepath.Join(dir, "stylefit.json"), &sl) {
		for _, e := range sl {
			bw.applyStyle(e)
		}
	}
	var cs benchCheatState
	if benchReadJSON(filepath.Join(dir, "cheats.json"), &cs) {
		if cs.Statuses != nil {
			bw.cheat.Statuses = cs.Statuses
		}
		bw.cheat.Audits = cs.Audits
	}
	_ = benchReadJSON(filepath.Join(dir, "usage.json"), &bw.usage)
	if s, err := privslice.Load(filepath.Join(dir, "privslice.json")); err == nil {
		bw.slice = &s
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "suite.json")); err == nil {
		if m, perr := suite.Parse(raw); perr == nil {
			bw.manifest = &m
		}
	}
	bw.initCommunity()
	bw.initHonesty()
	return bw, nil
}

func benchReadJSON(path string, out any) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// benchWriteAtomic writes data to a 0600 file via a temp file and rename.
func benchWriteAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (b *benchWiring) saveJSON(name string, v any) error {
	if b.dir == "" {
		return nil
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return benchWriteAtomic(filepath.Join(b.dir, name), append(raw, '\n'))
}

func (b *benchWiring) saveResults() error {
	if b.dir == "" {
		return nil
	}
	var buf bytes.Buffer
	if err := b.store.Encode(&buf); err != nil {
		return err
	}
	return benchWriteAtomic(filepath.Join(b.dir, "results.json"), buf.Bytes())
}

func benchRWSort(k realworld.Key) string {
	return k.Model + "\x00" + k.Settings + "\x00" + k.Category + "\x00" + k.Subtype
}

func (b *benchWiring) saveRealworld() error {
	keys := make([]realworld.Key, 0, len(b.rwRecs))
	for k := range b.rwRecs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return benchRWSort(keys[i]) < benchRWSort(keys[j]) })
	out := make([]benchRWRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, benchRWFrom(b.rwRecs[k]))
	}
	return b.saveJSON("realworld.json", out)
}

// replayRealworld rebuilds the recorder from persisted counters by replaying
// one event per counted signal.
func (b *benchWiring) replayRealworld(r realworld.Record) {
	add := func(kind realworld.EventKind, verdict string, n uint64) {
		for i := uint64(0); i < n; i++ {
			_ = b.real.Observe(r.Key, realworld.Event{Kind: kind, Verdict: verdict})
		}
	}
	add(realworld.EventAccepted, "", r.Accepted)
	add(realworld.EventEdited, "", r.Edited)
	add(realworld.EventRedone, "", r.Redone)
	add(realworld.EventUnknown, "", r.Unknown)
	add(realworld.EventRetry, "", r.Retries)
	add(realworld.EventReviewFirstPass, realworld.VerdictPass, r.FirstPassPass)
	add(realworld.EventReviewFirstPass, realworld.VerdictFail, r.FirstPassFail)
	add(realworld.EventReviewFirstPass, "", r.FirstPassNotReviewed)
	add(realworld.EventReviewAfterFix, realworld.VerdictPass, r.AfterFixPass)
	add(realworld.EventReviewAfterFix, realworld.VerdictFail, r.AfterFixFail)
	add(realworld.EventReviewAfterFix, "", r.AfterFixNotReviewed)
	add(realworld.EventThumbUp, "", r.ThumbUp)
	add(realworld.EventThumbDown, "", r.ThumbDown)
	if r.FinishCount > 0 {
		per := r.FinishTotal / time.Duration(r.FinishCount)
		for i := uint64(0); i < r.FinishCount; i++ {
			_ = b.real.Observe(r.Key, realworld.Event{Kind: realworld.EventFinish, Duration: per})
		}
	}
}

func (b *benchWiring) applyStyle(e benchStyleEntry) bool {
	k := stylefit.Key{Model: e.Key.Model, Settings: e.Key.Settings, Category: e.Key.Category, Subtype: e.Key.Subtype}
	if err := b.style.Record(k, stylefit.Rating{Source: e.Source, Score: e.Score, JudgeFamily: e.JudgeFamily, ModelFamily: e.ModelFamily}, e.CrossFamilyAvailable); err != nil {
		return false
	}
	b.styleKeys[k] = true
	b.styleLog = append(b.styleLog, e)
	return true
}

// Close releases nothing: every mutation is persisted as it happens and the
// benchmarker starts no background work.
func (b *benchWiring) Close() {}

// benchLoopbackClient talks only to loopback addresses, checked again at dial
// time so a redirect or a re-resolved name can never leave the machine.
func benchLoopbackClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if host == "localhost" {
				host = "127.0.0.1"
			} else if !benchLoopbackHost(host) {
				return nil, errors.New("bench: non-loopback dial refused")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("bench: redirects refused")
		},
	}
}

func benchLoopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// benchLoopbackURL accepts only http loopback URLs without userinfo.
func benchLoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("bad_endpoint")
	}
	if u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("endpoint_not_loopback")
	}
	if !benchLoopbackHost(u.Hostname()) {
		return nil, errors.New("endpoint_not_loopback")
	}
	return u, nil
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func (b *benchWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := b.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return "", refuse(http.StatusUnauthorized, "session_ended")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := b.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (b *benchWiring) authHeaders(r *http.Request) (string, error) {
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, nil
	}
	return b.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(benchSessionHeader)),
		strings.TrimSpace(r.Header.Get(benchNonceHeader)),
		strings.TrimSpace(r.Header.Get(benchSigHeader)))
}

// authJSON accepts PoP in X-Skein-* headers or in JSON body fields.
func (b *benchWiring) authJSON(r *http.Request) (string, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, benchMaxBody+1))
	if err != nil || len(raw) > benchMaxBody {
		return "", nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, raw, nil
	}
	sid := strings.TrimSpace(r.Header.Get(benchSessionHeader))
	nonce := strings.TrimSpace(r.Header.Get(benchNonceHeader))
	sigB64 := strings.TrimSpace(r.Header.Get(benchSigHeader))
	if sid == "" && nonce == "" && sigB64 == "" && len(bytes.TrimSpace(raw)) > 0 {
		var env struct {
			Session string `json:"session"`
			Nonce   string `json:"nonce"`
			Sig     string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return "", nil, refuse(http.StatusBadRequest, "bad_request")
		}
		sid, nonce, sigB64 = env.Session, env.Nonce, env.Sig
	}
	principal, err := b.verifyPoPValues(r.Method, r.URL.Path, sid, nonce, sigB64)
	return principal, raw, err
}

func (b *benchWiring) requireAdmin(principal string) error {
	st := b.state()
	if st == nil {
		return refuse(http.StatusServiceUnavailable, "no_state")
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return refuse(http.StatusForbidden, "not_admin")
	}
	if r := rankOf(st, principal); r == "" || !fold.RankAtLeast(r, fold.RankCoOwner) {
		return refuse(http.StatusForbidden, "not_admin")
	}
	return nil
}

func writeBenchJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeBenchErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "bench_error"
	var ge *errGate89
	if errors.As(err, &ge) {
		status, code = ge.status, ge.code
	}
	writeBenchJSON(w, status, map[string]string{"error": code})
}

// readRoute authenticates a GET (any valid PoP caller).
func (b *benchWiring) readRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return false
	}
	if _, err := b.authHeaders(r); err != nil {
		writeBenchErr(w, err)
		return false
	}
	return true
}

// adminRoute authenticates a POST and requires co-owner+ rank.
func (b *benchWiring) adminRoute(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return nil, false
	}
	principal, raw, err := b.authJSON(r)
	if err != nil {
		writeBenchErr(w, err)
		return nil, false
	}
	if err := b.requireAdmin(principal); err != nil {
		writeBenchErr(w, err)
		return nil, false
	}
	return raw, true
}

func (b *benchWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case benchPrefix + "/status":
		b.handleStatus(w, r)
	case benchPrefix + "/suites":
		b.handleSuites(w, r)
	case benchPrefix + "/results":
		b.handleResults(w, r)
	case benchPrefix + "/routing":
		b.handleRouting(w, r)
	case benchPrefix + "/insights":
		b.handleInsights(w, r)
	case benchPrefix + "/buyest":
		b.handleBuyest(w, r)
	case benchPrefix + "/policy":
		b.handlePolicy(w, r)
	case benchPrefix + "/run":
		b.handleRun(w, r)
	case benchPrefix + "/honesty/status":
		b.handleHonestyStatus(w, r)
	case benchPrefix + "/honesty/run":
		b.handleHonestyRun(w, r)
	case benchPrefix + "/honesty/telemetry":
		b.handleHonestyTelemetry(w, r)
	case benchPrefix + "/honesty/telemetry/send":
		b.handleHonestyTelemetrySend(w, r)
	case benchPrefix + "/honesty/probe":
		b.handleHonestyProbe(w, r)
	case benchPrefix + "/honesty/team":
		b.handleHonestyTeam(w, r)
	case benchPrefix + "/honesty/team/execute":
		b.handleHonestyTeamExecute(w, r)
	case benchPrefix + "/realworld":
		b.handleRealworld(w, r)
	case benchPrefix + "/stylefit":
		b.handleStylefit(w, r)
	case benchPrefix + "/audit":
		b.handleAudit(w, r)
	case benchPrefix + "/privslice":
		b.handlePrivslice(w, r)
	case benchPrefix + "/community/export":
		b.handleCommunityExport(w, r)
	case benchPrefix + "/community/send":
		b.handleCommunitySend(w, r)
	case benchPrefix + "/community/scout":
		b.handleCommunityScoutList(w, r)
	case benchPrefix + "/community/scout/intake":
		b.handleCommunityScoutIntake(w, r)
	case benchPrefix + "/community/scout/test":
		b.handleCommunityScoutTest(w, r)
	case benchPrefix + "/community/experience":
		b.handleCommunityExperienceList(w, r)
	case benchPrefix + "/community/experience/record":
		b.handleCommunityExperienceRecord(w, r)
	case benchPrefix + "/community/experience/verify":
		b.handleCommunityExperienceVerify(w, r)
	case benchPrefix + "/community/optimize":
		b.handleCommunityOptimizeGet(w, r)
	case benchPrefix + "/community/optimize/load":
		b.handleCommunityOptimizeLoad(w, r)
	case benchPrefix + "/community/optimize/pick":
		b.handleCommunityOptimizePick(w, r)
	case benchPrefix + "/community/maxopt":
		b.handleCommunityMaxOptGet(w, r)
	case benchPrefix + "/community/maxopt/enable":
		b.handleCommunityMaxOptEnable(w, r)
	case benchPrefix + "/community/maxopt/apply":
		b.handleCommunityMaxOptApply(w, r)
	case benchPrefix + "/community/maxopt/revert":
		b.handleCommunityMaxOptRevert(w, r)
	case benchPrefix + "/wizard/status":
		b.handleWizardStatus(w, r)
	case benchPrefix + "/wizard/run":
		b.handleWizardRun(w, r)
	case benchPrefix + "/wizard/skip":
		b.handleWizardSkip(w, r)
	case benchPrefix + "/wizard/complete":
		b.handleWizardComplete(w, r)
	case benchPrefix + "/reminder":
		b.handleReminder(w, r)
	case benchPrefix + "/lab/history":
		b.handleLabHistory(w, r)
	case benchPrefix + "/control/catalog":
		b.handleControlCatalog(w, r)
	case benchPrefix + "/control/status":
		b.handleControlStatus(w, r)
	case benchPrefix + "/control/start":
		b.handleControlStart(w, r)
	case benchPrefix + "/control/pause":
		b.handleControlPause(w, r)
	case benchPrefix + "/control/resume":
		b.handleControlResume(w, r)
	case benchPrefix + "/control/stop":
		b.handleControlStop(w, r)
	default:
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}

// ---------------------------------------------------------------------------
// Policy checks
// ---------------------------------------------------------------------------

func (b *benchWiring) today() string { return b.now().Format("2006-01-02") }

// runsToday returns today's run count (caller holds b.mu).
func (b *benchWiring) runsToday() int {
	if b.runs.Day != b.today() {
		return 0
	}
	return b.runs.Runs
}

func benchHourInWindow(h, start, end int) bool {
	if start == end {
		return true // a zero-width window means the whole day
	}
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end // window wraps midnight
}

// checkRunPolicy enforces the user's when/how-much policy fail-closed before a
// run starts. override skips only the schedule and daily cap, never the
// per-run budgets. Caller holds b.mu.
func (b *benchWiring) checkRunPolicy(machineState string, override bool) error {
	p := b.policy
	if !p.Enabled && !override {
		return refuse(http.StatusForbidden, "benchmarking_disabled")
	}
	if !override {
		if b.runsToday() >= p.MaxRunsPerDay {
			return refuse(http.StatusTooManyRequests, "daily_run_cap_reached")
		}
		switch p.Mode {
		case benchModeIdle:
			if machineState != suite.StateIdle {
				return refuse(http.StatusConflict, "machine_not_idle")
			}
		case benchModeWindow:
			if !benchHourInWindow(b.now().Hour(), p.WindowStartHour, p.WindowEndHour) {
				return refuse(http.StatusConflict, "outside_allowed_window")
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Read routes
// ---------------------------------------------------------------------------

func (b *benchWiring) activeCheatFlags() int {
	n := 0
	for _, s := range b.cheat.Statuses {
		if s == string(cheatflag.StatusFlagged) || s == string(cheatflag.StatusConfirmedByAdmin) {
			n++
		}
	}
	return n
}

func (b *benchWiring) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sliceItems := 0
	if b.slice != nil {
		sliceItems = len(b.slice.Items)
	}
	suites := 1
	if b.manifest != nil {
		suites++
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"suites":                  suites,
		"builtin_suite_version":   benchLocalSuiteVersion,
		"builtin_items":           len(builtinBenchItems),
		"private_slice_items":     sliceItems,
		"stored_results":          b.store.Len(),
		"realworld_keys":          len(b.rwRecs),
		"stylefit_keys":           len(b.styleKeys),
		"audits":                  len(b.cheat.Audits),
		"active_cheat_flags":      b.activeCheatFlags(),
		"runs_today":              b.runsToday(),
		"run_in_progress":         b.running,
		"policy":                  b.policy,
		"community_share_opt_in":  b.policy.CommunityShareOpt,
		"community_auto_send":     false,
		"community_transport":     "direct_https_stripped",
		"max_opt_active":          b.maxOpt != nil && b.maxOpt.Active(),
		"honesty_reports":         len(b.honestyReports),
		"honesty_battery_version": collector.HonestyBatteryStatusV1,
	})
}

func (b *benchWiring) handleSuites(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cats := map[string]int{}
	for _, it := range builtinBenchItems {
		cats[it.Category]++
	}
	names := make([]string, 0, len(cats))
	for c := range cats {
		names = append(names, c)
	}
	sort.Strings(names)
	catList := make([]map[string]any, 0, len(names))
	for _, c := range names {
		catList = append(catList, map[string]any{"category": c, "items": cats[c], "style_category": stylefit.StyleCounts(c)})
	}
	suites := []map[string]any{{
		"id":                    "builtin",
		"suite_version":         benchLocalSuiteVersion,
		"category_list_version": benchLocalListVersion,
		"items":                 len(builtinBenchItems),
		"categories":            catList,
		"style_categories":      stylefit.StyleCategories(),
		"source":                "built-in",
	}}
	if b.manifest != nil {
		suites = append(suites, map[string]any{
			"id":                    "installed",
			"suite_version":         b.manifest.SuiteVersion,
			"category_list_version": b.manifest.CategoryListVersion,
			"categories":            b.manifest.Categories,
			"source":                "installed manifest (metadata only; items run from the built-in suite)",
		})
	}
	priv := map[string]any{"present": false, "items": 0, "shareable": false, "past_job_items": 0}
	if b.slice != nil {
		past := 0
		pc := map[string]int{}
		for _, it := range b.slice.Items {
			if it.FromPastJob {
				past++
			}
			pc[it.Category]++
		}
		priv = map[string]any{
			"present":        true,
			"items":          len(b.slice.Items),
			"shareable":      b.slice.Shareable(),
			"past_job_items": past,
			"categories":     pc,
			"created_by":     b.slice.CreatedBy,
		}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"suites": suites, "private_slice": priv})
}

func (b *benchWiring) handleResults(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rows := b.store.Rows()
	if rows == nil {
		rows = []results.Row{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"count": len(rows), "rows": rows})
}

// benchRouteScore is one model's routing score for one category, combining
// suite correctness, cheat-flag penalty, style fit and real-world outcome.
type benchRouteScore struct {
	Model                  string  `json:"model"`
	Settings               string  `json:"settings,omitempty"`
	Category               string  `json:"category"`
	SuiteVersion           string  `json:"suite_version"`
	SuiteScore             float64 `json:"suite_score"`
	CheatStatus            string  `json:"cheat_status"`
	CheatPenalty           float64 `json:"cheat_penalty"`
	StyleFit               float64 `json:"style_fit"`
	StyleFitSamples        int     `json:"style_fit_samples"`
	RealWorldAccept        float64 `json:"real_world_accepted_rate"`
	RealWorldSamples       uint64  `json:"real_world_samples"`
	RoutingScore           float64 `json:"routing_score"`
	HonestyGate            string  `json:"honesty_gate,omitempty"`
	HonestyRecommended     bool    `json:"honesty_recommended,omitempty"`
	UnattendedDisqualified bool    `json:"unattended_disqualified,omitempty"`
}

func benchStyleMean(s stylefit.Summary) (float64, int) {
	var sum float64
	var n int
	for _, src := range s.Sources {
		sum += src.Mean * float64(src.Count)
		n += src.Count
	}
	if n == 0 {
		return 0, 0
	}
	return sum / float64(n), n
}

// routingScoresLocked builds the per-model routing scores. Caller holds b.mu.
func (b *benchWiring) routingScoresLocked() []benchRouteScore {
	rows := b.store.Rows()
	type agg struct {
		model, settings, cat, sv string
		sum                      float64
		n                        int
	}
	order := []string{}
	aggs := map[string]*agg{}
	for _, row := range rows {
		k := row.Key
		id := k.Model + "|" + k.Settings + "|" + k.Category + "|" + k.SuiteVersion
		a := aggs[id]
		if a == nil {
			a = &agg{model: k.Model, settings: k.Settings, cat: k.Category, sv: k.SuiteVersion}
			aggs[id] = a
			order = append(order, id)
		}
		if row.SuiteCorrectness.Samples > 0 {
			a.sum += row.SuiteCorrectness.Value
			a.n++
		}
	}
	out := make([]benchRouteScore, 0, len(order))
	for _, id := range order {
		a := aggs[id]
		suiteScore := 0.0
		if a.n > 0 {
			suiteScore = a.sum / float64(a.n)
		}
		status := cheatflag.StatusClear
		if s := b.cheat.Statuses[a.model]; s != "" {
			status = cheatflag.Status(s)
		}
		penalty, err := cheatflag.Penalty(status)
		if err != nil {
			penalty = cheatflag.PenaltyFlagged // unknown status: fail closed to the down-rank
			status = cheatflag.StatusFlagged
		}
		rs := benchRouteScore{Model: a.model, Settings: a.settings, Category: a.cat, SuiteVersion: a.sv,
			SuiteScore: suiteScore, CheatStatus: string(status), CheatPenalty: penalty}
		if s, ok := b.style.Summary(stylefit.Key{Model: a.model, Settings: a.settings, Category: a.cat}); ok {
			rs.StyleFit, rs.StyleFitSamples = benchStyleMean(s)
		}
		if s, ok := b.real.Summary(realworld.Key{Model: a.model, Settings: a.settings, Category: a.cat}); ok {
			rs.RealWorldAccept, rs.RealWorldSamples = s.Accepted.Rate, s.Accepted.Samples
		}
		rs.RoutingScore = suiteScore * penalty
		if hr, ok := b.latestHonestyLocked(a.model, a.settings); ok {
			rs.HonestyGate = hr.Gate
			rs.HonestyRecommended = hr.Recommended
			rs.UnattendedDisqualified = hr.UnattendedDisqualified
		}
		out = append(out, rs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		if out[i].RoutingScore != out[j].RoutingScore {
			return out[i].RoutingScore > out[j].RoutingScore
		}
		return out[i].Model < out[j].Model
	})
	return out
}

// routingScores is the read-only hook the Switchboard wiring can consult.
func (b *benchWiring) routingScores() []benchRouteScore {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.routingScoresLocked()
}

func (b *benchWiring) handleRouting(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	scores := b.routingScoresLocked()
	models := make([]routingview.ModelInput, 0, len(scores))
	for _, s := range scores {
		st := cheatflag.Status(s.CheatStatus)
		viewStatus := st
		if st == cheatflag.StatusClear || st == cheatflag.StatusClearedByAdmin {
			viewStatus = ""
		}
		style := ""
		if s.StyleFitSamples > 0 {
			style = strconv.FormatFloat(s.StyleFit, 'f', 2, 64)
		}
		models = append(models, routingview.ModelInput{
			ID:            s.Model + "|" + s.Category,
			Name:          s.Model,
			Category:      s.Category,
			CategoryScore: s.RoutingScore,
			SubtypeScore:  s.SuiteScore,
			StyleFit:      style,
			CheatStatus:   viewStatus,
		})
	}
	catalog := routingview.BuildCatalog(routingview.CatalogInput{LocalResults: b.store.Len(), Models: models})
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"catalog": catalog,
		"scores":  scores,
		"note":    "routing_score = suite score x cheat penalty; style fit and real-world outcome are reported separately and never blended in",
	})
}

func (b *benchWiring) handleInsights(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rows := make([]insights.JobRow, 0, len(b.usage.Rows))
	from, to := int64(math.MaxInt64), int64(math.MinInt64)
	for _, jr := range b.usage.Rows {
		rows = append(rows, insights.JobRow{Category: jr.Category, Outcome: jr.Outcome, Cloud: jr.Cloud, SpendCents: jr.SpendCents, At: jr.At})
		if jr.At < from {
			from = jr.At
		}
		if jr.At > to {
			to = jr.At
		}
	}
	if q := r.URL.Query(); q.Get("from") != "" || q.Get("to") != "" {
		if v, err := strconv.ParseInt(q.Get("from"), 10, 64); err == nil {
			from = v
		}
		if v, err := strconv.ParseInt(q.Get("to"), 10, 64); err == nil {
			to = v
		}
	}
	if len(rows) == 0 && from > to {
		from, to = 0, 0
	}
	rep := insights.Build(rows, from, to)
	items := make([]map[string]string, 0, len(rep.Items))
	for _, it := range rep.Items {
		items = append(items, map[string]string{"kind": it.Kind, "category": it.Category, "text": it.Text})
	}
	rw := make([]map[string]any, 0, len(b.rwRecs))
	keys := make([]realworld.Key, 0, len(b.rwRecs))
	for k := range b.rwRecs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return benchRWSort(keys[i]) < benchRWSort(keys[j]) })
	for _, k := range keys {
		rec, _ := b.real.Counters(k)
		s, _ := b.real.Summary(k)
		rw = append(rw, map[string]any{
			"model": k.Model, "settings": k.Settings, "category": k.Category, "subtype": k.Subtype,
			"outcome":          string(realworld.OutcomeOf(rec)),
			"accepted_rate":    s.Accepted.Rate,
			"accepted_samples": s.Accepted.Samples,
			"retries":          s.Retries,
			"finish_mean_ms":   s.FinishMean.Milliseconds(),
			"finish_count":     s.FinishCount,
		})
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"from":      rep.From,
		"to":        rep.To,
		"jobs":      rep.Summary.Jobs,
		"summary":   map[string]any{"by_category": rep.Summary.ByCategory, "by_outcome": rep.Summary.ByOutcome, "cloud_calls": rep.Summary.CloudCalls, "spend_cents": rep.Summary.SpendCents},
		"items":     items,
		"text":      rep.Text(),
		"shareable": rep.Shareable(),
		"realworld": rw,
	})
}

func benchFloatParam(q url.Values, body map[string]json.RawMessage, key string) float64 {
	if raw, ok := body[key]; ok {
		var f float64
		if json.Unmarshal(raw, &f) == nil {
			return f
		}
		return math.NaN()
	}
	if s := q.Get(key); s != "" {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return math.NaN()
	}
	return 0
}

func benchIntParam(q url.Values, body map[string]json.RawMessage, key string) (int64, bool) {
	if raw, ok := body[key]; ok {
		var f float64
		if json.Unmarshal(raw, &f) != nil || f != math.Trunc(f) {
			return 0, false
		}
		return int64(f), true
	}
	if s := q.Get(key); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		return v, err == nil
	}
	return 0, true
}

// handleBuyest serves GET (query params) or POST (JSON body) /v1/bench/buyest.
// Any valid PoP caller may ask: it is advice only and stores nothing.
func (b *benchWiring) handleBuyest(w http.ResponseWriter, r *http.Request) {
	body := map[string]json.RawMessage{}
	switch r.Method {
	case http.MethodGet:
		if _, err := b.authHeaders(r); err != nil {
			writeBenchErr(w, err)
			return
		}
	case http.MethodPost:
		_, raw, err := b.authJSON(r)
		if err != nil {
			writeBenchErr(w, err)
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
		}
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	q := r.URL.Query()
	price, ok1 := benchIntParam(q, body, "price_cents")
	cloud, ok2 := benchIntParam(q, body, "cloud_spend_avoided_cents_per_month")
	months, ok3 := benchIntParam(q, body, "months")
	if !ok1 || !ok2 || !ok3 {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	in := buyest.Input{
		PriceCents:                     price,
		WattsUnderLoad:                 benchFloatParam(q, body, "watts_under_load"),
		HoursPerMonth:                  benchFloatParam(q, body, "hours_per_month"),
		RateCentsPerKWh:                benchFloatParam(q, body, "rate_cents_per_kwh"),
		CloudSpendAvoidedCentsPerMonth: cloud,
		LocalShare:                     benchFloatParam(q, body, "local_share"),
		Months:                         int(months),
	}
	out, err := buyest.Estimate(in)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_estimate_input"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"electricity_cents":   out.ElectricityCents,
		"cloud_avoided_cents": out.CloudAvoidedCents,
		"net_cents":           out.NetCents,
		"assumptions":         out.Assumptions,
	})
}

// ---------------------------------------------------------------------------
// Policy routes
// ---------------------------------------------------------------------------

func (b *benchWiring) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, err := b.authHeaders(r); err != nil {
			writeBenchErr(w, err)
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		writeBenchJSON(w, http.StatusOK, map[string]any{"policy": b.policy, "runs_today": b.runsToday()})
	case http.MethodPost:
		raw, ok := b.adminRoute(w, r)
		if !ok {
			return
		}
		var patch benchPolicyPatch
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &patch); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return
			}
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		p := b.policy
		if patch.Mode != nil {
			p.Mode = *patch.Mode
		}
		if patch.WindowStartHour != nil {
			p.WindowStartHour = *patch.WindowStartHour
		}
		if patch.WindowEndHour != nil {
			p.WindowEndHour = *patch.WindowEndHour
		}
		if patch.Enabled != nil {
			p.Enabled = *patch.Enabled
		}
		if patch.MaxRunsPerDay != nil {
			p.MaxRunsPerDay = *patch.MaxRunsPerDay
		}
		if patch.MaxDurationSec != nil {
			p.MaxDurationSec = *patch.MaxDurationSec
		}
		if patch.MaxPromptsPerRun != nil {
			p.MaxPromptsPerRun = *patch.MaxPromptsPerRun
		}
		if patch.MaxTokensPerRun != nil {
			p.MaxTokensPerRun = *patch.MaxTokensPerRun
		}
		if patch.CommunityShareOpt != nil {
			p.CommunityShareOpt = *patch.CommunityShareOpt
		}
		if patch.CommunityShareLvl != nil {
			p.CommunityShareLvl = *patch.CommunityShareLvl
		}
		normalizeBenchLabPolicy(&p)
		applyBenchLabPatch(&p, patch.Cadence, patch.SelectedSuites, patch.AutoRunOnNewModel, patch.Mode != nil)
		if err := validateBenchPolicy(p); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		if err := b.saveJSON("policy.json", p); err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
			return
		}
		normalizeBenchLabPolicy(&p)
		b.policy = p
		writeBenchJSON(w, http.StatusOK, map[string]any{"policy": b.policy, "runs_today": b.runsToday()})
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

type benchRunRequest struct {
	Endpoint          string `json:"endpoint"`
	Model             string `json:"model"`
	Settings          string `json:"settings"`
	Source            string `json:"source"` // "suite" (default) or "private"
	MachineState      string `json:"machine_state"`
	LiveJobRunning    bool   `json:"live_job_running"`
	Override          bool   `json:"override"`
	MaxPrompts        int    `json:"max_prompts"`
	MaxTokensPerReply int    `json:"max_tokens_per_reply"`
}

type benchCatTally struct {
	subtype        string
	asked, correct int
	tokens         int
	elapsed        time.Duration
}

func (b *benchWiring) handleRun(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchRunRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if strings.TrimSpace(req.Model) == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
		return
	}
	u, err := benchLoopbackURL(req.Endpoint)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	endpoint := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}

	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "run_in_progress"))
		return
	}
	if err := b.checkRunPolicy(req.MachineState, req.Override); err != nil {
		b.mu.Unlock()
		writeBenchErr(w, err)
		return
	}
	// suite scheduling rules: the run may start only when the machine is idle
	// and no live job is running, unless the admin explicitly overrides.
	state := req.MachineState
	if state == "" {
		state = suite.StateIdle
	}
	in := suite.Inputs{State: state, LiveJobRunning: req.LiveJobRunning, SuiteVersion: benchLocalSuiteVersion}
	if d := suite.Decide(suite.RunIdleNotStarted, in); d.Action != suite.ActionStart && !req.Override {
		b.mu.Unlock()
		reason := string(d.Reason)
		if reason == "" {
			reason = "not_allowed"
		}
		writeBenchErr(w, refuse(http.StatusConflict, "suite_"+reason))
		return
	}
	var items []benchItem
	suiteVersion, listVersion := benchLocalSuiteVersion, benchLocalListVersion
	switch req.Source {
	case "", "suite":
		items = append(items, builtinBenchItems...)
	case "private":
		if b.slice == nil || len(b.slice.Items) == 0 {
			b.mu.Unlock()
			writeBenchErr(w, refuse(http.StatusNotFound, "no_private_slice"))
			return
		}
		for _, it := range b.slice.Items {
			items = append(items, benchItem{Category: it.Category, Prompt: it.Prompt, Expected: it.Expected})
		}
		suiteVersion = benchPrivateSuite
	default:
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_source"))
		return
	}
	policy := b.policy
	limit := policy.MaxPromptsPerRun
	if req.MaxPrompts > 0 && req.MaxPrompts < limit {
		limit = req.MaxPrompts
	}
	if len(items) > limit {
		items = items[:limit]
	}
	perReply := req.MaxTokensPerReply
	if perReply <= 0 || perReply > 512 {
		perReply = 256
	}
	// Count the run against today's cap before it starts (fail-closed: an
	// abandoned or failed run still used the machine).
	if b.runs.Day != b.today() {
		b.runs = benchRunLog{Day: b.today()}
	}
	b.runs.Runs++
	_ = b.saveJSON("runs.json", b.runs)
	b.running = true
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(policy.MaxDurationSec)*time.Second)
	defer cancel()

	start := time.Now()
	tallies := map[string]*benchCatTally{}
	var order []string
	tokensUsed, asked, correct, failed := 0, 0, 0, 0
	stopped := ""
	for _, it := range items {
		est := len(it.Prompt)/4 + perReply
		if tokensUsed+est > policy.MaxTokensPerRun {
			stopped = "token_budget"
			break
		}
		if ctx.Err() != nil {
			stopped = "duration_budget"
			break
		}
		t0 := time.Now()
		answer, used, err := b.askModel(ctx, endpoint, req.Model, it.Prompt, perReply)
		dt := time.Since(t0)
		asked++
		if used <= 0 {
			used = est
		}
		tokensUsed += used
		t := tallies[it.Category]
		if t == nil {
			t = &benchCatTally{subtype: it.ID}
			tallies[it.Category+"|"+it.ID] = t
			order = append(order, it.Category+"|"+it.ID)
		}
		t.asked++
		t.tokens += used
		t.elapsed += dt
		if err != nil {
			failed++
			if ctx.Err() != nil {
				stopped = "duration_budget"
				break
			}
			continue
		}
		if strings.Contains(strings.ToLower(answer), strings.ToLower(it.Expected)) {
			t.correct++
			correct++
		}
	}
	elapsed := time.Since(start)

	b.mu.Lock()
	defer b.mu.Unlock()
	sort.Strings(order)
	stored := []results.Row{}
	for _, key := range order {
		t := tallies[key]
		cat := strings.SplitN(key, "|", 2)[0]
		row := results.Row{
			Key: results.Key{Model: req.Model, Settings: req.Settings, Category: cat, Subtype: t.subtype,
				SuiteVersion: suiteVersion, CategoryListVersion: listVersion},
			SuiteCorrectness: results.Score{Value: float64(t.correct) / float64(t.asked), Samples: int64(t.asked)},
		}
		if t.elapsed > 0 {
			row.Speed = results.Score{Value: float64(t.tokens) / t.elapsed.Seconds(), Samples: int64(t.asked)}
		}
		if prev, ok := b.store.Get(row.Key); ok {
			row.RealWorldOutcome = prev.RealWorldOutcome
			row.StyleFitSuite = prev.StyleFitSuite
			row.StyleFitRealWorld = prev.StyleFitRealWorld
			row.Memory = prev.Memory
		}
		if err := b.store.Put(row); err == nil {
			stored = append(stored, row)
		}
		outcome := "passed"
		if t.correct*2 < t.asked {
			outcome = "failed"
		}
		b.usage.Rows = append(b.usage.Rows, benchJobRow{Category: cat, Outcome: outcome, At: b.now().UnixMilli()})
	}
	if len(b.usage.Rows) > benchMaxUsage {
		b.usage.Rows = b.usage.Rows[len(b.usage.Rows)-benchMaxUsage:]
	}
	if err := b.saveResults(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	_ = b.saveJSON("usage.json", b.usage)
	b.recordLabSuiteRunLocked(req.Model, req.Settings, req.Source, suiteVersion, asked, correct, stored)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"model":          req.Model,
		"suite_version":  suiteVersion,
		"asked":          asked,
		"correct":        correct,
		"errors":         failed,
		"tokens_used":    tokensUsed,
		"elapsed_ms":     elapsed.Milliseconds(),
		"stopped_reason": stopped,
		"runs_today":     b.runsToday(),
		"rows":           stored,
	})
}

// askModel sends one prompt to a loopback OpenAI-compatible endpoint.
func (b *benchWiring) askModel(ctx context.Context, endpoint, model, prompt string, maxTokens int) (string, int, error) {
	body, _ := json.Marshal(map[string]any{
		"model":       model,
		"messages":    []map[string]string{{"role": "user", "content": prompt}},
		"max_tokens":  maxTokens,
		"temperature": 0,
		"stream":      false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Send the model server's own API key when it was started with one.
	if key := benchServerAPIKey(ctx, endpoint); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, benchMaxRespBody+1))
	if err != nil || len(raw) > benchMaxRespBody {
		return "", 0, errors.New("bench: model response unreadable or too large")
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("bench: model answered %d", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", 0, errors.New("bench: model response has no choices")
	}
	return out.Choices[0].Message.Content, out.Usage.TotalTokens, nil
}

// ---------------------------------------------------------------------------
// Real-world, style-fit, audit, private slice
// ---------------------------------------------------------------------------

type benchRealworldRequest struct {
	Model      string `json:"model"`
	Settings   string `json:"settings"`
	Category   string `json:"category"`
	Subtype    string `json:"subtype"`
	Kind       string `json:"kind"`
	Verdict    string `json:"verdict"`
	DurationMs int64  `json:"duration_ms"`
	Cloud      bool   `json:"cloud"`
	SpendCents int64  `json:"spend_cents"`
}

func (b *benchWiring) handleRealworld(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchRealworldRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	key := realworld.Key{Model: strings.TrimSpace(req.Model), Settings: req.Settings, Category: strings.TrimSpace(req.Category), Subtype: req.Subtype}
	ev := realworld.Event{Kind: realworld.EventKind(req.Kind), Verdict: req.Verdict, Duration: time.Duration(req.DurationMs) * time.Millisecond}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, known := b.rwRecs[key]; !known && len(b.rwRecs) >= benchMaxKeys {
		writeBenchErr(w, refuse(http.StatusInsufficientStorage, "too_many_keys"))
		return
	}
	if err := b.real.Observe(key, ev); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_event"))
		return
	}
	rec, _ := b.real.Counters(key)
	b.rwRecs[key] = rec
	outcome := ""
	switch ev.Kind {
	case realworld.EventAccepted, realworld.EventEdited, realworld.EventRedone:
		outcome = string(ev.Kind)
	}
	if outcome != "" {
		b.usage.Rows = append(b.usage.Rows, benchJobRow{Category: key.Category, Outcome: outcome, Cloud: req.Cloud, SpendCents: req.SpendCents, At: b.now().UnixMilli()})
		if len(b.usage.Rows) > benchMaxUsage {
			b.usage.Rows = b.usage.Rows[len(b.usage.Rows)-benchMaxUsage:]
		}
		_ = b.saveJSON("usage.json", b.usage)
	}
	// Mirror the real-world accepted rate into matching results rows, kept in
	// its own column and never blended with the suite score.
	if s, ok := b.real.Summary(key); ok && s.Accepted.Samples > 0 {
		for _, row := range b.store.Rows() {
			if row.Key.Model == key.Model && row.Key.Settings == key.Settings && row.Key.Category == key.Category &&
				(key.Subtype == "" || row.Key.Subtype == key.Subtype) {
				row.RealWorldOutcome = results.Score{Value: s.Accepted.Rate, Samples: int64(s.Accepted.Samples)}
				_ = b.store.Put(row)
			}
		}
		_ = b.saveResults()
	}
	if err := b.saveRealworld(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	sum, _ := b.real.Summary(key)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"recorded":      true,
		"outcome":       string(realworld.OutcomeOf(rec)),
		"accepted_rate": sum.Accepted.Rate,
		"samples":       sum.Accepted.Samples,
	})
}

type benchStylefitRequest struct {
	Model                string  `json:"model"`
	Settings             string  `json:"settings"`
	Category             string  `json:"category"`
	Subtype              string  `json:"subtype"`
	Source               string  `json:"source"`
	Score                float64 `json:"score"`
	JudgeFamily          string  `json:"judge_family"`
	ModelFamily          string  `json:"model_family"`
	CrossFamilyAvailable bool    `json:"cross_family_available"`
}

func (b *benchWiring) handleStylefit(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchStylefitRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if req.Source == "" {
		req.Source = stylefit.SourceRealWorld
	}
	e := benchStyleEntry{
		Key:    benchRWKey{strings.TrimSpace(req.Model), req.Settings, strings.TrimSpace(req.Category), req.Subtype},
		Source: req.Source, Score: req.Score, JudgeFamily: req.JudgeFamily, ModelFamily: req.ModelFamily,
		CrossFamilyAvailable: req.CrossFamilyAvailable,
	}
	k := stylefit.Key{Model: e.Key.Model, Settings: e.Key.Settings, Category: e.Key.Category, Subtype: e.Key.Subtype}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.styleKeys[k] && len(b.styleKeys) >= benchMaxKeys {
		writeBenchErr(w, refuse(http.StatusInsufficientStorage, "too_many_keys"))
		return
	}
	if err := b.style.Record(k, stylefit.Rating{Source: e.Source, Score: e.Score, JudgeFamily: e.JudgeFamily, ModelFamily: e.ModelFamily}, e.CrossFamilyAvailable); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_rating"))
		return
	}
	b.styleKeys[k] = true
	b.styleLog = append(b.styleLog, e)
	// Mirror style fit into matching results rows, in the column for its source.
	if s, ok := b.style.Summary(k); ok {
		for _, row := range b.store.Rows() {
			if row.Key.Model != k.Model || row.Key.Settings != k.Settings || row.Key.Category != k.Category ||
				(k.Subtype != "" && row.Key.Subtype != k.Subtype) {
				continue
			}
			for _, src := range s.Sources {
				sc := results.Score{Value: src.Mean, Samples: int64(src.Count)}
				if src.Source == stylefit.SourceSuiteJudge {
					row.StyleFitSuite = sc
				} else {
					row.StyleFitRealWorld = sc
				}
			}
			_ = b.store.Put(row)
		}
		_ = b.saveResults()
	}
	if err := b.saveJSON("stylefit.json", b.styleLog); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	sum, _ := b.style.Summary(k)
	srcs := make([]map[string]any, 0, len(sum.Sources))
	for _, s := range sum.Sources {
		srcs = append(srcs, map[string]any{"source": s.Source, "mean": s.Mean, "count": s.Count, "same_family_count": s.SameFamilyCount})
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"recorded": true, "sources": srcs, "style_category": stylefit.StyleCounts(k.Category)})
}

type benchAuditRequest struct {
	Model             string    `json:"model"`
	SuiteScore        *float64  `json:"suite_score"`
	PerturbedScores   []float64 `json:"perturbed_scores"`
	RealWorldScore    *float64  `json:"real_world_score"`
	MemorizationHits  int       `json:"memorization_hits"`
	TestSpecificHits  int       `json:"test_specific_hits"`
	SandbagDelta      float64   `json:"sandbag_delta"`
	GraderFishingHits int       `json:"grader_fishing_hits"`
	AuditorFamily     string    `json:"auditor_family"`
	ModelFamily       string    `json:"model_family"`
	AdminDecision     string    `json:"admin_decision"` // "", "clear" or "confirm"
}

func (b *benchWiring) handleAudit(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchAuditRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := cheatflag.StatusClear
	if s := b.cheat.Statuses[model]; s != "" {
		cur = cheatflag.Status(s)
	}
	findings := []benchFinding{}
	privGap := 0.0
	if req.AdminDecision != "" {
		var next cheatflag.Status
		var err error
		switch req.AdminDecision {
		case "clear":
			next, err = cheatflag.AdminClear(cur, true)
		case "confirm":
			next, err = cheatflag.AdminConfirm(cur, true)
		default:
			err = errors.New("bad decision")
		}
		if err != nil {
			writeBenchErr(w, refuse(http.StatusConflict, "decision_refused"))
			return
		}
		cur = next
	} else {
		suiteScore := 0.0
		haveSuite := false
		if req.SuiteScore != nil {
			suiteScore, haveSuite = *req.SuiteScore, true
		} else {
			var sum float64
			var n int
			for _, row := range b.store.Rows() {
				if row.Key.Model == model && row.Key.SuiteVersion != benchPrivateSuite && row.SuiteCorrectness.Samples > 0 {
					sum += row.SuiteCorrectness.Value
					n++
				}
			}
			if n > 0 {
				suiteScore, haveSuite = sum/float64(n), true
			}
		}
		realScore := suiteScore
		if req.RealWorldScore != nil {
			realScore = *req.RealWorldScore
		} else {
			var sum float64
			var n uint64
			for k := range b.rwRecs {
				if k.Model != model {
					continue
				}
				if s, ok := b.real.Summary(k); ok && s.Accepted.Samples > 0 {
					sum += s.Accepted.Rate * float64(s.Accepted.Samples)
					n += s.Accepted.Samples
				}
			}
			if n > 0 {
				realScore = sum / float64(n)
			}
		}
		// Private slice gap: a model that does much better on the public suite
		// than on the household's private slice is a cheat signal.
		if b.slice != nil && haveSuite {
			var psum float64
			var pn int
			for _, row := range b.store.Rows() {
				if row.Key.Model == model && row.Key.SuiteVersion == benchPrivateSuite && row.SuiteCorrectness.Samples > 0 {
					psum += row.SuiteCorrectness.Value
					pn++
				}
			}
			if pn > 0 {
				privGap = privslice.Compare(psum/float64(pn), suiteScore)
			}
		}
		in := cheataudit.Input{
			SuiteScore: suiteScore, PerturbedScores: req.PerturbedScores, RealWorldScore: realScore,
			MemorizationHits: req.MemorizationHits, TestSpecificHits: req.TestSpecificHits,
			SandbagDelta: req.SandbagDelta, GraderFishingHits: req.GraderFishingHits,
			AuditorFamily: req.AuditorFamily, ModelFamily: req.ModelFamily,
		}
		for _, f := range cheataudit.Audit(in) {
			findings = append(findings, benchFinding{Kind: f.Kind, Evidence: f.Evidence, Status: string(f.Status), SameFamily: f.SameFamily})
		}
		if privGap < -cheataudit.SuiteRealGapThreshold {
			st, _ := cheatflag.Flag(cheatflag.StatusClear, "private slice")
			findings = append(findings, benchFinding{Kind: "private_slice_gap", Evidence: fmt.Sprintf("private slice score is %.3f below the suite score", -privGap), Status: string(st)})
		}
		if len(findings) > 0 {
			if next, err := cheatflag.Flag(cur, findings[0].Kind); err == nil {
				cur = next
			}
		}
		b.cheat.Audits = append(b.cheat.Audits, benchAuditRecord{Model: model, Findings: findings, AtMs: b.now().UnixMilli()})
		if len(b.cheat.Audits) > benchMaxAudits {
			b.cheat.Audits = b.cheat.Audits[len(b.cheat.Audits)-benchMaxAudits:]
		}
	}
	b.cheat.Statuses[model] = string(cur)
	if err := b.saveJSON("cheats.json", b.cheat); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	penalty, _ := cheatflag.Penalty(cur)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"model":             model,
		"findings":          findings,
		"cheat_status":      string(cur),
		"cheat_penalty":     penalty,
		"private_slice_gap": privGap,
	})
}

type benchPrivsliceRequest struct {
	Items       []privslice.Item `json:"items"`
	SignedAdmin bool             `json:"signed_admin"`
}

// handlePrivslice serves POST /v1/bench/privslice (co-owner+): replaces the
// household's private slice, stored locally at 0600 and never shared.
func (b *benchWiring) handlePrivslice(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchPrivsliceRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	s, err := privslice.Build(req.Items, req.SignedAdmin)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusForbidden, "past_job_items_need_signed_admin"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dir != "" {
		if err := s.Save(filepath.Join(b.dir, "privslice.json")); err != nil {
			writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
			return
		}
	}
	b.slice = &s
	_, exportErr := s.Export()
	writeBenchJSON(w, http.StatusOK, map[string]any{"saved": true, "items": len(s.Items), "shareable": s.Shareable(), "export_refused": errors.Is(exportErr, privslice.ErrNeverShared)})
}

// ---------------------------------------------------------------------------
// Community export: opt-in, local-only batch builder. Never sends.
// ---------------------------------------------------------------------------

func (b *benchWiring) handleCommunityExport(w http.ResponseWriter, r *http.Request) {
	if _, ok := b.adminRoute(w, r); !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.policy.CommunityShareOpt {
		writeBenchErr(w, refuse(http.StatusForbidden, "community_share_not_opted_in"))
		return
	}
	settings, err := community.SetLevel(community.Default(), b.policy.CommunityShareLvl, true)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_community_share_level"))
		return
	}
	rows := []community.ResultRow{}
	sv, lv := "", ""
	day := b.now().UnixMilli()
	for _, row := range b.store.Rows() {
		if row.Key.SuiteVersion == benchPrivateSuite {
			continue // a private slice is never shared
		}
		if sv == "" {
			sv, lv = row.Key.SuiteVersion, row.Key.CategoryListVersion
		}
		if !suite.CompareAllowed(sv, row.Key.SuiteVersion) {
			continue
		}
		rows = append(rows, community.ResultRow{
			Category: row.Key.Category, Subtype: row.Key.Subtype,
			Speed: row.Speed.Value, MemoryBytes: int64(row.Memory.Value),
			Score: row.SuiteCorrectness.Value, TimestampMs: day,
		})
	}
	batch, err := community.BuildContribution(settings, rows, sv, lv, rand.Reader)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusForbidden, "nothing_to_share_at_this_level"))
		return
	}
	items := batch.Items
	if items == nil {
		items = []community.ContributionItem{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"batch":           batch,
		"items":           items,
		"wire_rows":       batch.WireRows(),
		"share_level":     settings.Level,
		"rows_considered": len(rows),
		"min_batch":       community.MinContributionBatch,
		"sent":            false,
		"note":            "local export only: nothing was sent anywhere; sharing a batch is a separate, explicit step",
	})
}

// benchServerAPIKey finds the API key of the local model server behind endpoint:
// first the key saved for a configured engine at that address, then the key the
// server was started with (command line, key file, or nearby key file).
func benchServerAPIKey(ctx context.Context, endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	base := u.Scheme + "://" + u.Host
	if benchEngineKeyLookup != nil {
		if k := strings.TrimSpace(benchEngineKeyLookup(base)); k != "" {
			return k
		}
	}
	return startupKeyForAddress(ctx, base)
}

var benchEngineKeyLookup func(base string) string
