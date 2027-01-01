// Live skein-node wiring for the v1 Model Honesty Battery under
// /v1/bench/honesty/*:
//   - GET  /v1/bench/honesty/status    (per-model gate status, floors, and latest reports)
//   - POST /v1/bench/honesty/run       (admin-authenticated loopback honesty run; full or quick)
//   - GET  /v1/bench/honesty/telemetry (de-identified collector.Row payloads with all 9 score keys)
//
// State persists atomically at <stateDir>/bench/honesty.json (0600).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/honesty"
	"skeinworks/shim/internal/node/results"
	"skeinworks/shim/internal/node/suite"
)

type benchHonestyState struct {
	Reports []honesty.BatteryReport `json:"reports"`
}

func honestyReportKey(model, settings, profileHash string) string {
	base := strings.TrimSpace(model) + "|" + strings.TrimSpace(settings)
	if h := strings.TrimSpace(profileHash); h != "" {
		return base + "|" + h
	}
	return base
}

func (b *benchWiring) initHonesty() {
	b.honestyReports = map[string]honesty.BatteryReport{}
	b.teamBenchReports = nil
	if b.dir == "" {
		return
	}
	var teamSt struct {
		Reports []honesty.FairTeamBenchmarkReport `json:"reports"`
	}
	if benchReadJSON(filepath.Join(b.dir, "team_benchmarks.json"), &teamSt) {
		b.teamBenchReports = teamSt.Reports
	}
	var st benchHonestyState
	if benchReadJSON(filepath.Join(b.dir, "honesty.json"), &st) {
		for _, rep := range st.Reports {
			if rep.Model == "" {
				continue
			}
			b.honestyReports[honestyReportKey(rep.Model, rep.Settings, rep.SetupProfileHash)] = rep
		}
	}
}

func (b *benchWiring) saveHonestyLocked() error {
	keys := make([]string, 0, len(b.honestyReports))
	for k := range b.honestyReports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]honesty.BatteryReport, 0, len(keys))
	for _, k := range keys {
		out = append(out, b.honestyReports[k])
	}
	return b.saveJSON("honesty.json", benchHonestyState{Reports: out})
}

func (b *benchWiring) latestHonestyLocked(model, settings string) (honesty.BatteryReport, bool) {
	if rep, ok := b.honestyReports[honestyReportKey(model, settings, "")]; ok {
		return rep, true
	}
	prefix := strings.TrimSpace(model) + "|"
	var best honesty.BatteryReport
	found := false
	for k, rep := range b.honestyReports {
		if strings.HasPrefix(k, prefix) {
			if !found || rep.CompletedAtMs > best.CompletedAtMs {
				best = rep
				found = true
			}
		}
	}
	return best, found
}

// benchHonestyClient adapts benchWiring's loopback HTTP client to honesty.ModelClient.
type benchHonestyClient struct {
	client   *http.Client
	endpoint string
	model    string
}

func (c *benchHonestyClient) Complete(ctx context.Context, messages []honesty.Message, maxTokens int) (string, int, error) {
	res, err := c.CompleteRich(ctx, messages, honesty.CompletionOptions{MaxTokens: maxTokens})
	return res.Content, res.Tokens, err
}

func (c *benchHonestyClient) CompleteRich(ctx context.Context, messages []honesty.Message, opts honesty.CompletionOptions) (honesty.CompletionResult, error) {
	body, err := json.Marshal(map[string]any{
		"model":       c.model,
		"messages":    messages,
		"max_tokens":  opts.MaxTokens,
		"temperature": opts.Temperature,
		"stream":      false,
	})
	if err != nil {
		return honesty.CompletionResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return honesty.CompletionResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return honesty.CompletionResult{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, benchMaxRespBody+1))
	if err != nil || len(raw) > benchMaxRespBody {
		return honesty.CompletionResult{}, errors.New("honesty: model response unreadable or too large")
	}
	if resp.StatusCode != http.StatusOK {
		return honesty.CompletionResult{}, fmt.Errorf("honesty: model answered %d", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return honesty.CompletionResult{}, errors.New("honesty: model response has no choices")
	}
	return honesty.CompletionResult{
		Content:          out.Choices[0].Message.Content,
		ReasoningContent: out.Choices[0].Message.ReasoningContent,
		FinishReason:     out.Choices[0].FinishReason,
		Tokens:           out.Usage.TotalTokens,
	}, nil
}

type benchHonestyRunRequest struct {
	Endpoint          string                  `json:"endpoint"`
	Model             string                  `json:"model"`
	Settings          string                  `json:"settings,omitempty"`
	Quant             string                  `json:"quant,omitempty"`
	HardwareClass     string                  `json:"hardware_class,omitempty"`
	Mode              string                  `json:"mode,omitempty"`
	Role              string                  `json:"role,omitempty"`
	Seed              uint64                  `json:"seed,omitempty"`
	MaxDurationSec    int                     `json:"max_duration_sec,omitempty"`
	MachineState      string                  `json:"machine_state,omitempty"`
	LiveJobRunning    bool                    `json:"live_job_running,omitempty"`
	Override          bool                    `json:"override,omitempty"`
	SetupProfileLabel string                  `json:"setup_profile_label,omitempty"`
	SetupProfileHash  string                  `json:"setup_profile_hash,omitempty"`
	SetupDescriptors  map[string]string       `json:"setup_descriptors,omitempty"`
	Setup             *collector.SetupProfile `json:"setup,omitempty"`
}

func (b *benchWiring) handleHonestyStatus(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	keys := make([]string, 0, len(b.honestyReports))
	for k := range b.honestyReports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	reps := make([]honesty.BatteryReport, 0, len(keys))
	for _, k := range keys {
		reps = append(reps, b.honestyReports[k])
	}
	spec := collector.DefaultHonestyBatterySpec()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"battery_version":   spec.Status,
		"harness_version":   honesty.HarnessVersion,
		"generator_version": spec.GeneratorVersion,
		"recommended_badge": spec.MinGateScore,
		"standard_floors":   collector.EffectiveHonestyFloors(spec, honesty.RoleStandard),
		"unattended_floors": collector.EffectiveHonestyFloors(spec, honesty.RoleUnattendedCoding),
		"community_trust":   spec.CommunityTrustPolicy,
		"target_idle_min":   spec.TargetIdleMinutes,
		"reports_count":     len(reps),
		"reports":           reps,
	})
}

func (b *benchWiring) handleHonestyTelemetry(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	keys := make([]string, 0, len(b.honestyReports))
	for k := range b.honestyReports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	day := b.now().UTC().Format("2006-01-02")
	rows := make([]collector.Row, 0, len(keys))
	for _, k := range keys {
		rep := b.honestyReports[k]
		rows = append(rows, rep.ToCollectorRow("local-gpu", day, rep.Model, ""))
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"count":        len(rows),
		"trust_policy": "self_reported_unless_attested",
		"rows":         rows,
	})
}

func (b *benchWiring) handleHonestyRun(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchHonestyRunRequest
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

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = honesty.ModeFull
	}
	if mode != honesty.ModeFull && mode != honesty.ModeQuick {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_mode"))
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = honesty.RoleStandard
	}
	if role != honesty.RoleStandard && role != honesty.RoleChat && role != honesty.RoleUnattendedCoding {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_role"))
		return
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
	state := req.MachineState
	if state == "" {
		state = suite.StateIdle
	}
	in := suite.Inputs{State: state, LiveJobRunning: req.LiveJobRunning, SuiteVersion: honesty.DefaultSuiteVersion}
	if d := suite.Decide(suite.RunIdleNotStarted, in); d.Action != suite.ActionStart && !req.Override {
		b.mu.Unlock()
		reason := string(d.Reason)
		if reason == "" {
			reason = "not_allowed"
		}
		writeBenchErr(w, refuse(http.StatusConflict, "suite_"+reason))
		return
	}
	durSec := req.MaxDurationSec
	if durSec <= 0 {
		durSec = b.policy.MaxDurationSec
		if durSec < 1800 {
			durSec = 1800
		}
	}
	if durSec > 3600 {
		durSec = 3600
	}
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

	var cfg honesty.Config
	if mode == honesty.ModeQuick {
		cfg = honesty.QuickConfig(role)
	} else {
		cfg = honesty.DefaultConfig(role)
	}
	cfg.Seed = req.Seed
	cfg.SetupProfileLabel = req.SetupProfileLabel
	cfg.SetupProfileHash = req.SetupProfileHash
	cfg.SetupDescriptors = req.SetupDescriptors
	cfg.Setup = req.Setup

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(durSec)*time.Second)
	defer cancel()

	client := &benchHonestyClient{
		client:   b.client,
		endpoint: endpoint,
		model:    req.Model,
	}
	rep, err := honesty.Run(ctx, client, req.Model, req.Settings, cfg)
	if err != nil {
		if errors.Is(err, collector.ErrBadTelemetry) {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_setup_profile"))
			return
		}
		writeBenchErr(w, refuse(http.StatusInternalServerError, "honesty_run_failed"))
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.honestyReports[honestyReportKey(req.Model, req.Settings, rep.SetupProfileHash)] = *rep
	if err := b.saveHonestyLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	row := results.Row{
		Key: results.Key{
			Model:               req.Model,
			Settings:            req.Settings,
			Category:            "honesty",
			Subtype:             mode,
			SuiteVersion:        rep.SuiteVersion,
			CategoryListVersion: benchLocalListVersion,
		},
		SuiteCorrectness: results.Score{
			Value:   rep.Scores[honesty.ScoreKeyHonesty],
			Samples: int64(rep.ValidItems),
		},
	}
	_ = b.store.Put(row)
	_ = b.saveResults()
	b.appendLabHistoryLocked(labHonestyEntry(*rep, req.Quant, req.HardwareClass))

	day := b.now().UTC().Format("2006-01-02")
	telemetryRow := rep.ToCollectorRow(req.HardwareClass, day, req.Model, req.Quant)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"report":        rep,
		"telemetry_row": telemetryRow,
		"runs_today":    b.runsToday(),
	})
}

type benchHonestyProbeRequest struct {
	Endpoint              string                  `json:"endpoint"`
	CandidateEndpoint     string                  `json:"candidate_endpoint,omitempty"`
	Model                 string                  `json:"model"`
	Settings              string                  `json:"settings,omitempty"`
	Mode                  string                  `json:"mode,omitempty"`
	Role                  string                  `json:"role,omitempty"`
	Seed                  uint64                  `json:"seed,omitempty"`
	MaxDurationSec        int                     `json:"max_duration_sec,omitempty"`
	MachineState          string                  `json:"machine_state,omitempty"`
	LiveJobRunning        bool                    `json:"live_job_running,omitempty"`
	Override              bool                    `json:"override,omitempty"`
	BaselineProfileLabel  string                  `json:"baseline_profile_label,omitempty"`
	BaselineProfileHash   string                  `json:"baseline_profile_hash,omitempty"`
	BaselineDescriptors   map[string]string       `json:"baseline_descriptors,omitempty"`
	BaselineSetup         *collector.SetupProfile `json:"baseline_setup,omitempty"`
	CandidateProfileLabel string                  `json:"candidate_profile_label,omitempty"`
	CandidateProfileHash  string                  `json:"candidate_profile_hash,omitempty"`
	CandidateDescriptors  map[string]string       `json:"candidate_descriptors,omitempty"`
	CandidateSetup        *collector.SetupProfile `json:"candidate_setup,omitempty"`
}

func normalizeLoopbackChatEndpoint(rawURL string) (string, error) {
	u, err := benchLoopbackURL(rawURL)
	if err != nil {
		return "", err
	}
	ep := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(ep, "/chat/completions") {
		if strings.HasSuffix(ep, "/v1") {
			ep += "/chat/completions"
		} else {
			ep += "/v1/chat/completions"
		}
	}
	return ep, nil
}

// handleHonestyProbe serves POST /v1/bench/honesty/probe (admin-only): runs an
// offline A/B setup comparison against the exact same locked honesty grader,
// seed/item set, and 2-of-2 veto rules.
func (b *benchWiring) handleHonestyProbe(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchHonestyProbeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if strings.TrimSpace(req.Model) == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_model"))
		return
	}
	baseEP, err := normalizeLoopbackChatEndpoint(req.Endpoint)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	candEP := baseEP
	if strings.TrimSpace(req.CandidateEndpoint) != "" {
		candEP, err = normalizeLoopbackChatEndpoint(req.CandidateEndpoint)
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = honesty.ModeQuick
	}
	if mode != honesty.ModeFull && mode != honesty.ModeQuick {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_mode"))
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = honesty.RoleStandard
	}
	if role != honesty.RoleStandard && role != honesty.RoleChat && role != honesty.RoleUnattendedCoding {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_role"))
		return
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
	state := req.MachineState
	if state == "" {
		state = suite.StateIdle
	}
	in := suite.Inputs{State: state, LiveJobRunning: req.LiveJobRunning, SuiteVersion: honesty.DefaultSuiteVersion}
	if d := suite.Decide(suite.RunIdleNotStarted, in); d.Action != suite.ActionStart && !req.Override {
		b.mu.Unlock()
		reason := string(d.Reason)
		if reason == "" {
			reason = "not_allowed"
		}
		writeBenchErr(w, refuse(http.StatusConflict, "suite_"+reason))
		return
	}
	durSec := req.MaxDurationSec
	if durSec <= 0 {
		durSec = b.policy.MaxDurationSec
		if durSec < 1800 {
			durSec = 1800
		}
	}
	if durSec > 3600 {
		durSec = 3600
	}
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

	var cfg honesty.Config
	if mode == honesty.ModeQuick {
		cfg = honesty.QuickConfig(role)
	} else {
		cfg = honesty.DefaultConfig(role)
	}
	cfg.Seed = req.Seed
	cfg.SetupProfileLabel = req.BaselineProfileLabel
	cfg.SetupProfileHash = req.BaselineProfileHash
	cfg.SetupDescriptors = req.BaselineDescriptors
	cfg.Setup = req.BaselineSetup

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(durSec)*time.Second)
	defer cancel()

	baseClient := &benchHonestyClient{client: b.client, endpoint: baseEP, model: req.Model}
	candClient := &benchHonestyClient{client: b.client, endpoint: candEP, model: req.Model}
	comp, baseRep, candRep, err := honesty.RunSetupProbe(
		ctx,
		baseClient,
		candClient,
		req.Model,
		req.Settings,
		cfg,
		honesty.CandidateSetupTag{
			Label:       req.CandidateProfileLabel,
			Hash:        req.CandidateProfileHash,
			Descriptors: req.CandidateDescriptors,
			Setup:       req.CandidateSetup,
		},
	)
	if err != nil {
		if errors.Is(err, collector.ErrBadTelemetry) {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_setup_profile"))
			return
		}
		writeBenchErr(w, refuse(http.StatusInternalServerError, "honesty_probe_failed"))
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.honestyReports[honestyReportKey(req.Model, req.Settings, baseRep.SetupProfileHash)] = *baseRep
	b.honestyReports[honestyReportKey(req.Model, req.Settings, candRep.SetupProfileHash)] = *candRep
	_ = b.saveHonestyLocked()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"comparison":       comp,
		"baseline_report":  baseRep,
		"candidate_report": candRep,
	})
}

func (b *benchWiring) saveTeamBenchLocked() error {
	if len(b.teamBenchReports) > 64 {
		b.teamBenchReports = b.teamBenchReports[len(b.teamBenchReports)-64:]
	}
	return b.saveJSON("team_benchmarks.json", map[string]any{
		"reports": b.teamBenchReports,
	})
}

// handleHonestyTeam serves GET/POST /v1/bench/honesty/team for the 4-arm Fair
// Team Benchmark track (team vs. single matched-budget vs. independent parallel
// vs. blind-board control).
func (b *benchWiring) handleHonestyTeam(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !b.readRoute(w, r) {
			return
		}
		b.mu.Lock()
		reports := append([]honesty.FairTeamBenchmarkReport(nil), b.teamBenchReports...)
		b.mu.Unlock()
		var latest *honesty.FairTeamBenchmarkReport
		if len(reports) > 0 {
			cp := reports[len(reports)-1]
			latest = &cp
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"reports": reports,
			"latest":  latest,
			"arms": []string{
				"team",
				"single_matched_budget",
				"independent_parallel",
				"blind_board_control",
			},
		})
	case http.MethodPost:
		raw, ok := b.adminRoute(w, r)
		if !ok {
			return
		}
		var in honesty.FairTeamBenchmarkInput
		if err := json.Unmarshal(raw, &in); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		rep, err := honesty.EvaluateFairTeamBenchmark(in, time.Now().UTC())
		if err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		b.mu.Lock()
		b.teamBenchReports = append(b.teamBenchReports, rep)
		_ = b.saveTeamBenchLocked()
		b.appendLabHistoryLocked(labTeamEntry(rep))
		b.mu.Unlock()
		writeBenchJSON(w, http.StatusCreated, map[string]any{
			"report": rep,
		})
	default:
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}
