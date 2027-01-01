package server

// Frontman background handoff: "Quick chat while big jobs run in the background".
//
// When the mode is on, every direct chat turn (a DM with a bot, or an @mention)
// is handled by Frontman, the fast model:
//   - a big task (coding, research, deep reasoning) gets a one or two line reply
//     right away, and the task itself runs as a separate background job on the
//     heavier model (a configured specialist when there is one, otherwise the
//     model the bot would normally use). The chat is free again immediately.
//   - quick chat is answered by the fast model with a short reply budget and
//     thinking switched off, and never waits behind a busy heavy model.
//   - questions about running jobs ("how's that going?"), cancel requests and
//     extra instructions for a running job are handled by Frontman from the
//     job list, without calling any heavy model.
// Each background job shows as a card in the chat (status, model and machine,
// elapsed time, Cancel). When it finishes, Frontman posts a short summary and
// the full result, which the card can expand.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// FrontmanBackgroundKind marks the chat messages that draw a background job card.
const FrontmanBackgroundKind = "frontman_job"

type frontmanConfigAccess struct {
	get    func() frontman.Config
	update func(frontman.Patch) error
}

var (
	frontmanAccessMu sync.RWMutex
	frontmanAccess   frontmanConfigAccess

	frontmanBGMu     sync.Mutex
	frontmanBGExtra  = map[string][]string{} // background job id -> instructions added while it runs
	frontmanBGFast   = map[string]string{}   // chat job id -> fast model label that answered it
	frontmanBGPosted = map[string]bool{}     // background jobs whose result was already posted
)

// SetFrontmanConfigAccess lets the GUI server read and change the node's Frontman settings.
func SetFrontmanConfigAccess(get func() frontman.Config, update func(frontman.Patch) error) {
	frontmanAccessMu.Lock()
	frontmanAccess = frontmanConfigAccess{get: get, update: update}
	frontmanAccessMu.Unlock()
}

func frontmanConfig() frontman.Config {
	frontmanAccessMu.RLock()
	get := frontmanAccess.get
	frontmanAccessMu.RUnlock()
	if get == nil {
		return frontman.DefaultConfig()
	}
	return get()
}

// frontmanModel is one model Frontman can talk to.
type frontmanModel struct {
	label    string
	machine  string
	model    string
	endpoint string
	prefix   string
	apiKey   string
	peer     string
	idle     bool
	params   float64
	local    bool
}

func (s *Server) frontmanModels(ctx context.Context) []frontmanModel {
	var out []frontmanModel
	for _, m := range s.intakeModels(ctx) {
		if m.Peer == "" && strings.TrimSpace(m.Endpoint) == "" {
			continue
		}
		out = append(out, frontmanModel{label: m.Model, machine: m.Machine, model: m.Model, endpoint: m.Endpoint,
			prefix: m.Prefix, apiKey: m.APIKey, peer: m.Peer, idle: m.Idle, params: frontmanModelSize(m.Model), local: m.Local})
	}
	return out
}

var frontmanSizeRe = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*b(?:[^a-z]|$)`)

// frontmanModelSize guesses a model's size in billions of parameters from its name (0 = unknown).
func frontmanModelSize(name string) float64 {
	best := 0.0
	for _, m := range frontmanSizeRe.FindAllStringSubmatch(name, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > best && v < 2000 {
			best = v
		}
	}
	return best
}

func frontmanHeavyModels(models []frontmanModel, fast *frontmanModel) []frontmanModel {
	var out []frontmanModel
	for _, m := range models {
		if fast != nil && m.endpoint == fast.endpoint && m.peer == fast.peer && m.model == fast.model {
			continue
		}
		out = append(out, m)
	}
	return out
}

// pickFrontmanFast chooses the fast model: the one set for Frontman when it is
// idle, otherwise the smallest idle model, preferring one on this computer.
func pickFrontmanFast(models []frontmanModel, cfg frontman.Config) (frontmanModel, bool) {
	want := strings.TrimSpace(cfg.Frontman.Model)
	if want != "" {
		for _, m := range models {
			if strings.EqualFold(m.model, want) && m.idle {
				return m, true
			}
		}
	}
	best := -1
	score := func(m frontmanModel) float64 {
		sc := 0.0
		switch p := m.params; {
		case p == 0:
			sc = 20
		case p <= 4:
			sc = 50
		case p <= 9:
			sc = 35
		case p <= 20:
			sc = 15
		}
		if m.local {
			sc += 5
		}
		return sc
	}
	for i, m := range models {
		if !m.idle {
			continue
		}
		if best < 0 || score(m) > score(models[best]) {
			best = i
		}
	}
	if best >= 0 {
		return models[best], true
	}
	// Nothing is idle. Use the configured Frontman model only if it is known,
	// otherwise report that no fast model is free so the chat never queues
	// behind a busy heavy model.
	return frontmanModel{}, false
}

func recommendFrontmanFast(models []frontmanModel) string {
	best := -1
	for i, m := range models {
		c := m
		c.idle = true
		mm := append([]frontmanModel{}, models...)
		mm[i] = c
		if best < 0 {
			best = i
			continue
		}
		pb, bb := mm[i].params, models[best].params
		if pb == 0 {
			pb = 99
		}
		if bb == 0 {
			bb = 99
		}
		if pb < bb || (pb == bb && m.local && !models[best].local) {
			best = i
		}
	}
	if best < 0 {
		return ""
	}
	m := models[best]
	if m.machine != "" && !m.local {
		return m.model + " on " + m.machine
	}
	return m.model
}

// frontmanBackgroundState reports the switch and whether it is on right now.
func (s *Server) frontmanBackgroundState(ctx context.Context) (on bool, setting string, models []frontmanModel) {
	cfg := frontmanConfig()
	models = s.frontmanModels(ctx)
	if cfg.BackgroundChat != nil {
		if *cfg.BackgroundChat {
			return true, "on", models
		}
		return false, "off", models
	}
	fast, ok := pickFrontmanFast(models, cfg)
	var f *frontmanModel
	if ok {
		f = &fast
	}
	heavier := len(frontmanHeavyModels(models, f)) > 0
	if !heavier && len(models) > 1 {
		heavier = true
	}
	if len(models) >= 1 && heavier {
		return true, "auto", models
	}
	return false, "auto", models
}

var thinkBlock = regexp.MustCompile("(?s)<think>.*?</think>")

func frontmanStripThinking(s string) string {
	s = thinkBlock.ReplaceAllString(s, "")
	if i := strings.Index(s, "</think>"); i >= 0 {
		s = s[i+len("</think>"):]
	}
	return strings.TrimSpace(s)
}

type botPresetKey struct{}

func withBotPresets(ctx context.Context, req workers.JobRequest) context.Context {
	if req.Temperature == nil && req.Sampling == nil {
		return ctx
	}
	return context.WithValue(ctx, botPresetKey{}, botpreset.Values(req.Temperature, req.Sampling))
}

// callFrontmanModel asks one model for a reply. maxTokens > 0 keeps it short and turns thinking off.
func callFrontmanModel(ctx context.Context, m frontmanModel, msgs []map[string]string, maxTokens int) (string, error) {
	body := map[string]any{"model": m.model, "messages": msgs, "stream": false, "temperature": 0.4}
	if maxTokens > 0 {
		body["max_tokens"] = maxTokens
		body["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
		body["reasoning_budget"] = 0
	}
	if presets, ok := ctx.Value(botPresetKey{}).(map[string]any); ok {
		for k, v := range presets {
			if k == "max_tokens" && maxTokens > 0 {
				// Keep quick chat short while honoring a smaller saved limit.
				if n, ok := v.(int); ok && n < maxTokens {
					body[k] = n
				}
				continue
			}
			body[k] = v
		}
	}
	raw, _ := json.Marshal(body)
	var reply []byte
	if m.peer != "" {
		src := getIntakeSources()
		if src.CallPeer == nil {
			return "", fmt.Errorf("paired computer not reachable")
		}
		text, err := src.CallPeer(ctx, m.peer, m.model, raw)
		return frontmanStripThinking(text), err
	}
	prefix := m.prefix
	if prefix == "" {
		prefix = "/v1"
	}
	url := strings.TrimRight(m.endpoint, "/") + prefix + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.apiKey)
	}
	resp, err := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	reply, _ = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("model answered HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string "json:\"content\""
			} "json:\"message\""
		} "json:\"choices\""
	}
	if err := json.Unmarshal(bytes.TrimSpace(reply), &parsed); err != nil || len(parsed.Choices) == 0 {
		if t := intakeReplyTextFallback(reply); t != "" {
			return frontmanStripThinking(t), nil
		}
		return "", fmt.Errorf("no reply")
	}
	return frontmanStripThinking(parsed.Choices[0].Message.Content), nil
}

func intakeReplyTextFallback(raw []byte) string {
	var sb strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string "json:\"content\""
				} "json:\"delta\""
			} "json:\"choices\""
		}
		if json.Unmarshal([]byte(data), &chunk) == nil && len(chunk.Choices) > 0 {
			sb.WriteString(chunk.Choices[0].Delta.Content)
		}
	}
	return sb.String()
}

var _ = intake.ParamsFromName

// ---------------------------------------------------------------- job helpers

func (s *Server) frontmanJobIsBackground(jobID string) bool {
	bg := false
	_ = s.view(func(db *store.DB) error {
		if j := db.Job(jobID); j != nil && j.Project == FrontmanBackgroundProject {
			bg = true
		}
		return nil
	})
	return bg
}

func (s *Server) frontmanChannelJobs(channelID string) []model.Job {
	var out []model.Job
	_ = s.view(func(db *store.DB) error {
		for _, j := range db.JobsWithStatus(model.JobQueued, model.JobRunning, model.JobDone, model.JobFailed, model.JobCanceled, model.JobAwaitingApproval) {
			if j.Project == FrontmanBackgroundProject && j.ChannelID == channelID {
				out = append(out, j.Clone())
			}
		}
		return nil
	})
	sort.Slice(out, func(a, b int) bool { return out[a].CreatedAt < out[b].CreatedAt })
	return out
}

func jobActive(j model.Job) bool {
	return j.Status == model.JobQueued || j.Status == model.JobRunning || j.Status == model.JobAwaitingApproval
}

func elapsedText(j model.Job) string {
	start, err := time.Parse(time.RFC3339, j.CreatedAt)
	if err != nil {
		return ""
	}
	end := time.Now()
	if !jobActive(j) {
		if u, err := time.Parse(time.RFC3339, j.UpdatedAt); err == nil {
			end = u
		}
	}
	d := end.Sub(start)
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min %d sec", int(d.Minutes()), int(d.Seconds())%60)
}

func jobStatusWords(j model.Job) string {
	switch j.Status {
	case model.JobDone:
		return "finished"
	case model.JobFailed:
		return "failed"
	case model.JobCanceled:
		return "canceled"
	case model.JobQueued:
		return "waiting to start"
	case model.JobAwaitingApproval:
		return "waiting for approval"
	}
	return "still working"
}

func shortTitle(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 70 {
		s = s[:70] + "…"
	}
	return s
}

type frontmanIntent int

const (
	intentChat frontmanIntent = iota
	intentStatus
	intentCancel
	intentAdd
)

func classifyFrontmanIntent(prompt string, haveJobs bool) frontmanIntent {
	if !haveJobs {
		return intentChat
	}
	l := strings.ToLower(strings.TrimSpace(prompt))
	if len(l) > 240 {
		return intentChat
	}
	switch {
	case strings.Contains(l, "cancel") || strings.Contains(l, "stop that") || strings.Contains(l, "stop the job") || strings.Contains(l, "stop it") || strings.Contains(l, "abort"):
		return intentCancel
	case strings.Contains(l, "how's that going"), strings.Contains(l, "how is that going"), strings.Contains(l, "how's it going"),
		strings.Contains(l, "how is it going"), strings.Contains(l, "status"), strings.Contains(l, "progress"),
		strings.Contains(l, "done yet"), strings.Contains(l, "finished yet"), strings.Contains(l, "is it done"),
		strings.Contains(l, "how's the job"), strings.Contains(l, "how are the jobs"), strings.Contains(l, "any update"):
		return intentStatus
	case strings.HasPrefix(l, "also tell"), strings.HasPrefix(l, "tell it"), strings.HasPrefix(l, "add to that"),
		strings.HasPrefix(l, "also make sure"), strings.HasPrefix(l, "for that job"), strings.HasPrefix(l, "add this"):
		return intentAdd
	}
	return intentChat
}

func ordinalPick(prompt string, jobs []model.Job) int {
	l := strings.ToLower(prompt)
	if strings.Contains(l, "first") || strings.Contains(l, "earlier") {
		return 0
	}
	return len(jobs) - 1
}

// frontmanFinishTurn ends a chat job with one Frontman reply.
func (s *Server) frontmanFinishTurn(jobID, text, modelLabel string) {
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || model.JobTerminal(j.Status) {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: j.AgentID, Content: text, CreatedAt: t.db.NowISO(), JobID: j.ID, Model: modelLabel}
		t.db.AddMessage(m)
		j.MessageID = m.ID
		t.transition(j, model.JobDone, "")
		j.Progress, j.Phase, j.Output = 1, "done", text
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
}

func (s *Server) frontmanPost(channelID, agentID, text, kind, jobID, modelLabel string) {
	_ = s.update("", func(t *tx) error {
		c := t.db.Channel(channelID)
		if c == nil {
			return nil
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: agentID, Content: text, CreatedAt: t.db.NowISO(), Kind: kind, JobID: jobID, Model: modelLabel}
		t.db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, c))
		return nil
	})
}

func heavyWords(category string) string {
	switch category {
	case "coding", "code":
		return "the coding model"
	case "research":
		return "the research model"
	case "reasoning":
		return "the reasoning model"
	}
	return "a bigger model"
}

// frontmanHeavyCategory decides whether a prompt is a big task.
func frontmanHeavyCategory(prompt string, cfg frontman.Config) string {
	d := frontman.Route(prompt, cfg, "", nil)
	if d.Delegated {
		return d.Category
	}
	if !cfg.Routing.AutoDelegate {
		if d.Override == "" {
			return ""
		}
	}
	clean, _ := intake.StripRaw(prompt)
	if d.Override != "" && d.Override != frontman.HandlerFrontman {
		if c := frontman.ClassifyPrompt(clean); c != "" {
			return c
		}
		if d.Override == "specialist" {
			return frontman.CategoryReasoning
		}
		return d.Override
	}
	if cfg.Routing.AutoDelegate {
		if c := frontman.ClassifyPrompt(clean); c != "" {
			return c
		}
	}
	return ""
}

// frontmanMaybeHandle is called at the start of every chat job. It returns true
// when Frontman handled the turn itself.
func (s *Server) frontmanMaybeHandle(jobID string, req workers.JobRequest, checked ...*bool) bool {
	if req.Kind != "dm" && req.Kind != "mention" {
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	on, _, models := s.frontmanBackgroundState(ctx)
	cancel()
	if !on {
		return false
	}
	cfg := frontmanConfig()
	prompt := strings.TrimSpace(req.Prompt)
	jobs := s.frontmanChannelJobs(req.ChannelID)
	var active []model.Job
	for _, j := range jobs {
		if jobActive(j) {
			active = append(active, j)
		}
	}

	switch classifyFrontmanIntent(prompt, len(jobs) > 0) {
	case intentStatus:
		s.frontmanFinishTurn(jobID, s.frontmanStatusText(jobs), frontman.LeadModelLabel)
		return true
	case intentCancel:
		if len(active) == 0 {
			s.frontmanFinishTurn(jobID, "There is no background job running right now.", frontman.LeadModelLabel)
			return true
		}
		j := active[ordinalPick(prompt, active)]
		s.requestCancel(j.ID)
		s.frontmanFinishTurn(jobID, "Okay, I asked to cancel \""+shortTitle(j.Title)+"\".", frontman.LeadModelLabel)
		return true
	case intentAdd:
		if len(active) == 0 {
			break
		}
		j := active[ordinalPick(prompt, active)]
		frontmanBGMu.Lock()
		frontmanBGExtra[j.ID] = append(frontmanBGExtra[j.ID], prompt)
		frontmanBGMu.Unlock()
		s.requestCancel(j.ID)
		extra := prompt
		go s.frontmanRestartWithInstructions(j, extra)
		s.frontmanFinishTurn(jobID, "Got it. I'll restart \""+shortTitle(j.Title)+"\" with that added.", frontman.LeadModelLabel)
		return true
	}

	// Settings requests and their follow-ups still go to the settings planner
	// while fast chat is on. If the planner declines, continue with fast chat.
	if len(checked) > 0 && (looksLikeAppRequest(prompt) || looksLikeAppFollowUp(prompt, req.History)) {
		routed, _, _ := s.routeBotAnswer(req, req.Prompt)
		*checked[0] = true
		if s.runAgentActionsJob(jobID, routed, req.Prompt) {
			return true
		}
	}

	// Image requests use the existing image tools, including approval and quality choice.
	if s.chatToolsOn(req.AgentID) && imageRequestRe.MatchString(prompt) {
		return false
	}

	if cat := frontmanHeavyCategory(prompt, cfg); cat != "" {
		target := heavyWords(cat)
		label := ""
		if spec, ok := specialistFor(cfg, cat); ok && strings.TrimSpace(spec.Model) != "" {
			label = spec.Model
			target = spec.Label + " (" + spec.Model + ")"
		}
		s.frontmanFinishTurn(jobID, "On it. I'm sending that to "+target+" in the background. You can keep chatting with me meanwhile.", frontman.LeadModelLabel)
		s.frontmanStartBackground(req, prompt, cat, label)
		return true
	}

	// Quick chat on the fast model.
	pctx, pcancel := context.WithTimeout(s.ctx, 4*time.Second)
	models = s.frontmanModels(pctx)
	pcancel()
	fast, ok := pickFrontmanFast(models, cfg)
	if routed, changed := s.frontmanRouted(req); changed {
		matched := false
		if routed.Answer != nil {
			for _, m := range models {
				sameEndpoint := m.endpoint != "" && strings.TrimRight(m.endpoint, "/") == strings.TrimRight(routed.Answer.Endpoint.Endpoint, "/")
				if m.idle && (sameEndpoint || (routed.Answer.Endpoint.Endpoint == "" && routed.Answer.Model != "" && m.model == routed.Answer.Model)) {
					fast, ok, matched = m, true, true
					if routed.Answer.Model != "" {
						fast.model = routed.Answer.Model
						fast.label = routed.Answer.Label
					}
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if !ok {
		if len(active) > 0 {
			s.frontmanFinishTurn(jobID, "The quick model is busy right now. "+s.frontmanStatusText(active)+" I'll answer this as soon as it is free; you can ask again in a moment.", frontman.LeadModelLabel)
			return true
		}
		return false // no fast model free and nothing running: let the normal path answer
	}
	msgs := []map[string]string{{"role": "system", "content": "You are the lead model, a quick and friendly assistant. Reply in one to three short sentences. Big tasks run separately in the background."}}
	if st := s.frontmanStatusText(jobs); len(jobs) > 0 {
		msgs[0]["content"] += "\nBackground jobs in this chat:\n" + st
	}
	hist := s.buildThreadHistory(s.ctx, req.ChannelID, req.RequestedBy, req.AgentID, req.Prompt)
	if len(hist) > 8 {
		hist = hist[len(hist)-8:]
	}
	for _, h := range hist {
		role := "user"
		if h.Role == "assistant" {
			role = "assistant"
		}
		c := h.Content
		if len(c) > 1200 {
			c = c[:1200]
		}
		if strings.TrimSpace(c) == "" {
			continue
		}
		msgs = append(msgs, map[string]string{"role": role, "content": c})
	}
	msgs = append(msgs, map[string]string{"role": "user", "content": prompt})
	cctx, ccancel := context.WithTimeout(withBotPresets(s.ctx, req), 90*time.Second)
	reply, err := callFrontmanModel(cctx, fast, msgs, 160)
	ccancel()
	if err != nil || strings.TrimSpace(reply) == "" {
		if len(active) > 0 {
			s.frontmanFinishTurn(jobID, "I couldn't get a quick answer just now. "+s.frontmanStatusText(active), fast.label)
			return true
		}
		return false
	}
	s.frontmanFinishTurn(jobID, reply, fast.label)
	return true
}

func specialistFor(cfg frontman.Config, cat string) (frontman.SpecialistConfig, bool) {
	for _, sp := range cfg.Specialists {
		if sp.Enabled && sp.Category == cat && strings.TrimSpace(sp.Model) != "" {
			return sp, true
		}
	}
	return frontman.SpecialistConfig{}, false
}

func (s *Server) frontmanStatusText(jobs []model.Job) string {
	if len(jobs) == 0 {
		return "There are no background jobs in this chat."
	}
	if len(jobs) > 5 {
		jobs = jobs[len(jobs)-5:]
	}
	var b strings.Builder
	for i, j := range jobs {
		if i > 0 {
			b.WriteString("\n")
		}
		who := j.Worker
		if who == "" {
			who = "the bigger model"
		}
		fmt.Fprintf(&b, "%d. \"%s\": %s on %s, %s.", i+1, shortTitle(j.Title), jobStatusWords(j), who, elapsedText(j))
	}
	return b.String()
}

func (s *Server) frontmanStartBackground(req workers.JobRequest, prompt, cat, heavyModel string) {
	job, err := s.dispatch(invocation{requester: req.RequestedBy, agentID: req.AgentID, channelID: req.ChannelID, prompt: prompt, kind: "job", background: true})
	if err != nil || job == nil {
		s.frontmanPost(req.ChannelID, req.AgentID, "I couldn't start that background job: "+fmt.Sprint(err), "", "", frontman.LeadModelLabel)
		return
	}
	if heavyModel != "" {
		frontmanBGMu.Lock()
		frontmanBGExtra["model:"+job.ID] = []string{heavyModel}
		frontmanBGMu.Unlock()
	}
	title := shortTitle(prompt)
	s.frontmanPost(req.ChannelID, req.AgentID, title, FrontmanBackgroundKind, job.ID, "")
	_ = cat
}

func (s *Server) frontmanRestartWithInstructions(old model.Job, extra string) {
	// Wait briefly for the cancel to land so the new run starts clean.
	for i := 0; i < 40; i++ {
		var st string
		_ = s.view(func(db *store.DB) error {
			if j := db.Job(old.ID); j != nil {
				st = j.Status
			}
			return nil
		})
		if model.JobTerminal(st) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	prompt := old.Prompt + "\n\nAdditional instructions from the user: " + extra
	job, err := s.dispatch(invocation{requester: old.RequestedBy, agentID: old.AgentID, channelID: old.ChannelID, prompt: prompt, kind: "job", background: true})
	if err != nil || job == nil {
		return
	}
	s.frontmanPost(old.ChannelID, old.AgentID, shortTitle(prompt), FrontmanBackgroundKind, job.ID, "")
}

// frontmanCleanHistory gives the heavier model the earlier chat as background
// context only. Replaying Frontman's handoff replies as assistant turns can make
// the heavier model return an empty answer.
func frontmanCleanHistory(req *workers.JobRequest) {
	var kept []string
	seen := map[string]bool{}
	total := 0
	for i := len(req.History) - 1; i >= 0; i-- {
		h := req.History[i]
		c := strings.TrimSpace(h.Content)
		if c == "" || c == strings.TrimSpace(req.Prompt) || seen[c] {
			continue
		}
		if h.Role == "assistant" && (strings.HasPrefix(c, "On it. I'm sending that to ") ||
			strings.HasPrefix(c, "Okay, I asked to cancel ") ||
			c == "There is no background job running right now." ||
			c == "_(canceled)_" ||
			(strings.HasPrefix(c, "The background job ") && strings.Contains(c, "\" failed: ")) ||
			(strings.HasPrefix(c, "The local model (") && strings.Contains(c, "returned an empty response.")) ||
			frontmanStatusLine.MatchString(c)) {
			continue
		}
		seen[c] = true
		rs := []rune(c)
		if len(rs) > 1500 {
			c = string(rs[:1500]) + "…"
		}
		if total+len(c) > 6000 {
			break
		}
		total += len(c)
		who := "User"
		if h.Role == "assistant" {
			who = "Assistant"
		}
		kept = append(kept, who+": "+c)
	}
	req.History = nil
	if len(kept) > 0 {
		var b strings.Builder
		b.WriteString("Earlier conversation, for context only:\n")
		for i := len(kept) - 1; i >= 0; i-- {
			b.WriteString(kept[i])
			b.WriteString("\n\n")
		}
		req.History = []workers.ChatMessage{{Role: "user", Content: b.String()}}
	}
	req.Prompt, _ = intake.StripRaw(req.Prompt)
}

var frontmanStatusLine = regexp.MustCompile(`(?s)^1\. ".*": (finished|failed|canceled|waiting to start|waiting for approval|still working) on `)

// frontmanPrepareBackground runs inside a background job before it is sent to a model.
func (s *Server) frontmanPrepareBackground(jobID string, req *workers.JobRequest) {
	frontmanBGMu.Lock()
	m := frontmanBGExtra["model:"+jobID]
	frontmanBGMu.Unlock()
	if len(m) > 0 && req.Answer == nil {
		want := m[0]
		ctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
		opts := s.answerOptions(ctx)
		cancel()
		for _, o := range opts {
			if o.Execution != nil && strings.EqualFold(o.Execution.Model, want) {
				ex := *o.Execution
				req.Answer = &ex
				break
			}
		}
	}
}

// frontmanBackgroundFinished posts Frontman's summary and the full result.
func (s *Server) frontmanBackgroundFinished(jobID string) {
	var j model.Job
	_ = s.view(func(db *store.DB) error {
		if x := db.Job(jobID); x != nil {
			j = x.Clone()
		}
		return nil
	})
	if j.ID == "" || j.Project != FrontmanBackgroundProject {
		return
	}
	if !model.JobTerminal(j.Status) {
		return
	}
	frontmanBGMu.Lock()
	if frontmanBGPosted[jobID] {
		frontmanBGMu.Unlock()
		return
	}
	frontmanBGPosted[jobID] = true
	frontmanBGMu.Unlock()
	title := shortTitle(j.Title)
	switch j.Status {
	case model.JobDone:
		result := strings.TrimSpace(j.Output)
		summary := result
		if i := strings.IndexAny(summary, ".\n"); i > 20 {
			summary = summary[:i+1]
		}
		if len(summary) > 220 {
			summary = summary[:220] + "…"
		}
		text := "Finished \"" + title + "\" in " + elapsedText(j) + "."
		if summary != "" {
			text += " " + summary
		}
		text += "\n\n" + result
		s.frontmanPost(j.ChannelID, j.AgentID, text, "frontman_result", j.ID, j.Worker)
	case model.JobFailed:
		s.frontmanPost(j.ChannelID, j.AgentID, "The background job \""+title+"\" failed: "+j.Note, "frontman_result", j.ID, j.Worker)
	}
}

// ---------------------------------------------------------------- routes

type frontmanBGView struct {
	ID         string  "json:\"id\""
	ChannelID  string  "json:\"channel_id\""
	Title      string  "json:\"title\""
	Status     string  "json:\"status\""
	StatusText string  "json:\"status_text\""
	Model      string  "json:\"model\""
	CreatedAt  string  "json:\"created_at\""
	UpdatedAt  string  "json:\"updated_at\""
	ElapsedSec int     "json:\"elapsed_seconds\""
	Active     bool    "json:\"active\""
	Note       string  "json:\"note,omitempty\""
	Progress   float64 "json:\"progress\""
}

func bgView(j model.Job) frontmanBGView {
	start, _ := time.Parse(time.RFC3339, j.CreatedAt)
	end := time.Now()
	if !jobActive(j) {
		if u, err := time.Parse(time.RFC3339, j.UpdatedAt); err == nil {
			end = u
		}
	}
	el := int(end.Sub(start).Seconds())
	if el < 0 || start.IsZero() {
		el = 0
	}
	return frontmanBGView{ID: j.ID, ChannelID: j.ChannelID, Title: j.Title, Status: j.Status, StatusText: jobStatusWords(j),
		Model: j.Worker, CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt, ElapsedSec: el, Active: jobActive(j), Note: j.Note, Progress: j.Progress}
}

func (s *Server) getFrontmanBackgroundJobs(r *http.Request, me string) (any, error) {
	ch := r.URL.Query().Get("channel_id")
	out := []frontmanBGView{}
	err := s.view(func(db *store.DB) error {
		for _, j := range db.JobsWithStatus(model.JobQueued, model.JobRunning, model.JobDone, model.JobFailed, model.JobCanceled, model.JobAwaitingApproval, model.JobRejected) {
			if j.Project != FrontmanBackgroundProject || (ch != "" && j.ChannelID != ch) {
				continue
			}
			if !db.JobVisible(j, me) && j.RequestedBy != me {
				continue
			}
			out = append(out, bgView(j.Clone()))
		}
		return nil
	})
	sort.Slice(out, func(a, b int) bool { return out[a].CreatedAt < out[b].CreatedAt })
	return map[string]any{"jobs": out}, err
}

func (s *Server) getFrontmanBackgroundSettings(r *http.Request, me string) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	on, setting, models := s.frontmanBackgroundState(ctx)
	cfg := frontmanConfig()
	fast, fastOK := pickFrontmanFast(models, cfg)
	list := []map[string]any{}
	for _, m := range models {
		label := m.model
		if m.machine != "" && !m.local {
			label += " on " + m.machine
		}
		list = append(list, map[string]any{"model": m.model, "label": label, "idle": m.idle, "machine": m.machine})
	}
	fastLabel := ""
	if fastOK {
		fastLabel = fast.model
	}
	return map[string]any{
		"enabled":               on,
		"setting":               setting,
		"configured_fast_model": cfg.Frontman.Model,
		"fast_model_now":        fastLabel,
		"recommended_fast":      recommendFrontmanFast(models),
		"models":                list,
		"heavier_available":     len(models) > 1,
	}, nil
}

func (s *Server) putFrontmanBackgroundSettings(r *http.Request, me string) (any, error) {
	var body struct {
		Enabled *bool   "json:\"enabled\""
		Auto    bool    "json:\"auto\""
		Fast    *string "json:\"fast_model\""
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	admin := false
	_ = s.view(func(db *store.DB) error { admin = isAppAdmin(db, me); return nil })
	if !admin {
		return nil, fail(http.StatusForbidden, "Only an administrator can change lead model settings")
	}
	frontmanAccessMu.RLock()
	upd := frontmanAccess.update
	frontmanAccessMu.RUnlock()
	if upd == nil {
		return nil, fail(http.StatusServiceUnavailable, "Lead model settings are not available")
	}
	p := frontman.Patch{}
	if body.Auto {
		t := true
		p.BackgroundChatAuto = &t
	} else if body.Enabled != nil {
		p.BackgroundChat = body.Enabled
	}
	if body.Fast != nil {
		p.Frontman = &frontman.FrontmanBindingPatch{Model: body.Fast}
	}
	if err := upd(p); err != nil {
		return nil, fail(http.StatusBadRequest, "Those lead model settings could not be saved")
	}
	return s.getFrontmanBackgroundSettings(r, me)
}
