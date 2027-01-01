package server

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// The dispatch path. Every agent invocation (a mention in a room, a DM, an explicit POST /api/jobs) goes:
//
//	plan (workers.Plan) → guardrails.CheckAgentJob → one of
//	  refused  → job "rejected", audited as blocked, the agent posts the refusal; nothing reaches a worker
//	  held     → job "awaiting_approval" + an approval routed to the one person allowed to decide; nothing reaches
//	             a worker until that person approves (decideApproval → resumeJob)
//	  allowed  → job "queued", audited "job.dispatch", then runJob hands it to the Adapter
//
// runJob persists every stream event (status, tool calls, text, progress) in the store and mirrors it to the gateway
// as JOB_UPDATE / MESSAGE_* events. A worker may only use the tools in the job's plan: anything else is recorded as
// blocked, audited, and the job is cancelled.

type invocation struct {
	requester, agentID, channelID, prompt, kind string
	sourceMsg                                   string // the user's message that started this job, when there is one
	background                                  bool   // a big job Frontman handed off to run in the background
}

// FrontmanBackgroundProject marks jobs that Frontman handed off to run in the background.
const FrontmanBackgroundProject = "Lead model background"

func projectFor(inv invocation) string {
	if inv.background {
		return FrontmanBackgroundProject
	}
	return "Agent jobs"
}

// worldsFor: the workspace(s) an invocation is judged in. A room → its workspace. A DM → every workspace both parties
// share, in id order.
func worldsFor(db *store.DB, c *model.Channel, requester, agentID string) []guardrails.World {
	var out []guardrails.World
	if c.Kind != "dm" {
		if c.GuildID != nil {
			if w := db.World(*c.GuildID); w != nil {
				out = append(out, *w)
			}
		}
		return out
	}
	for _, id := range db.SharedGuildIDs(requester, agentID) {
		out = append(out, *db.World(id))
	}
	if len(out) == 0 {
		hasRequester, hasAgent := false, false
		for _, id := range c.Recipients {
			hasRequester = hasRequester || id == requester
			hasAgent = hasAgent || id == agentID
		}
		if hasRequester && hasAgent {
			if w, ok := privateDMWorld(db, requester, agentID); ok {
				out = append(out, w)
			}
		}
	}
	return out
}

func (t *tx) transition(j *model.Job, status, note string) {
	j.Status = status
	j.UpdatedAt = t.db.NowISO()
	j.History = append(j.History, model.JobTransition{Status: status, At: j.UpdatedAt, Note: note})
	switch status {
	case model.JobDone:
		t.db.SyncBotScheduleJob(j.ID, "finished", "Finished", j.UpdatedAt, true)
	case model.JobAwaitingApproval:
		t.db.SyncBotScheduleJob(j.ID, "awaiting_approval", "Waiting for approval", j.UpdatedAt, false)
	case model.JobRejected:
		sum := note
		if sum == "" {
			sum = "Blocked by current permissions"
		}
		t.db.SyncBotScheduleJob(j.ID, "blocked", sum, j.UpdatedAt, true)
	case model.JobFailed, model.JobCanceled:
		sum := note
		if sum == "" {
			sum = "Failed"
		}
		t.db.SyncBotScheduleJob(j.ID, "failed", sum, j.UpdatedAt, true)
	}
}

func (t *tx) emitJob(j *model.Job) {
	t.emit("JOB_UPDATE", j.Clone(), t.db.JobAudience(j))
}

// agentPost adds a finished (non-streamed) agent message.
func (t *tx) agentPost(c *model.Channel, agentID, content string, tools []model.ToolCall, kind, approvalID, jobID string) *model.Message {
	m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: agentID, Content: content, CreatedAt: t.db.NowISO(), ToolCalls: tools, Kind: kind, ApprovalID: approvalID, JobID: jobID}
	t.db.AddMessage(m)
	t.emit("MESSAGE_CREATE", *m, audChannel(t.db, c))
	return m
}

// invoke runs the guardrails for one invocation and records the job. It returns the job and whether to dispatch it.
// For explicit jobs a refusal is also returned as a 403 (the rejected job and the audit entry are still committed).
func (t *tx) invoke(inv invocation) (*model.Job, bool, error) {
	c := t.db.Channel(inv.channelID)
	a := t.db.User(inv.agentID)
	if c == nil || a == nil || a.AccountType != model.Agent {
		return nil, false, fail(http.StatusBadRequest, "Unknown agent or room")
	}
	t.db.EnsureChatToolsTables()
	if t.db.ChatToolPaused(inv.agentID) {
		j := &model.Job{ID: t.db.ID("job"), Title: workers.Shorten(inv.prompt, 80), Project: projectFor(inv), RequestedBy: inv.requester, CreatedAt: t.db.NowISO(),
			Kind: inv.kind, ChannelID: c.ID, AgentID: a.ID, Prompt: inv.prompt}
		j.WorkerID = &a.ID
		t.db.AddJob(j)
		t.transition(j, model.JobRejected, "bot is paused")
		t.emitJob(j)
		t.agentPost(c, a.ID, "This bot is currently paused and cannot take new turns until an adult resumes it.", nil, "default", "", j.ID)
		if inv.kind == "job" {
			return j, false, fail(http.StatusForbidden, "Bot is paused")
		}
		return j, false, nil
	}
	plan := workers.Plan(a, inv.prompt)
	need := workers.Need(plan)
	worlds := worldsFor(t.db, c, inv.requester, inv.agentID)
	d := guardrails.CheckAgentJob(worlds, inv.requester, inv.agentID, need, inv.kind == "job")
	gid := ""
	if d.World != nil && d.World.Guild.ID != privateDMWorldID {
		gid = d.World.Guild.ID
	} else if c.GuildID != nil {
		gid = *c.GuildID
	}
	j := &model.Job{ID: t.db.ID("job"), Title: workers.Shorten(inv.prompt, 80), Project: projectFor(inv), RequestedBy: inv.requester, CreatedAt: t.db.NowISO(),
		Kind: inv.kind, GuildID: gid, ChannelID: c.ID, AgentID: a.ID, Prompt: inv.prompt, Plan: plan, Need: need}
	j.WorkerID = &a.ID
	t.db.AddJob(j)
	target := fmt.Sprintf("%s → %s", j.ID, a.DisplayName)
	blocked := func(name, why string) []model.ToolCall {
		var out []model.ToolCall
		for _, p := range plan {
			out = append(out, model.ToolCall{ID: t.db.ID("tc"), Name: p.Name, Args: p.Args, Status: "blocked", Result: name + why})
		}
		return out
	}
	switch {
	case d.Verdict != nil:
		t.transition(j, model.JobRejected, d.Verdict.Error())
		j.Phase, j.Note = "refused by the guardrails", d.Verdict.Error()
		if gid != "" {
			t.audit(gid, "job.dispatch", target, d.Verdict.Error(), "blocked")
		}
		t.agentPost(c, a.ID, "I can't take that on: "+d.Verdict.Error()+".", blocked("Blocked: ", d.Verdict.Error()), "", "", j.ID)
		t.emitJob(j)
		if inv.kind == "job" {
			return j, false, fail(http.StatusForbidden, d.Verdict.Error())
		}
		return j, false, nil
	case d.Held():
		ap := &model.Approval{ID: t.db.ID("ap"), GuildID: gid, ChannelID: c.ID, RequesterID: a.ID, ApproverID: d.Approver.ID,
			Summary: fmt.Sprintf("%s for one job: \"%s\"", guardrails.Labels(need), workers.Shorten(inv.prompt, 60)), Reason: d.Why, Status: "pending", CreatedAt: t.db.NowISO()}
		t.db.AddApproval(ap)
		j.ApprovalID = ap.ID
		t.transition(j, model.JobAwaitingApproval, "held for "+d.Approver.DisplayName)
		j.Phase, j.Note = "awaiting approval", "Waiting for "+d.Approver.DisplayName+": "+d.Why
		t.audit(gid, "job.hold", target, "Awaiting "+d.Approver.DisplayName+": "+d.Why, "allowed")
		t.emit("APPROVAL_UPDATE", *ap, audGuild(t.db, gid, 0))
		t.agentPost(c, a.ID, fmt.Sprintf("I can help with that, but it needs permission first, so I have asked %s. Nothing runs until they decide.", d.Approver.DisplayName),
			blocked("Blocked until approved: ", d.Why), "approval", ap.ID, j.ID)
		t.emitJob(j)
		return j, false, nil
	default:
		t.transition(j, model.JobQueued, "passed the guardrails")
		j.Phase = "queued"
		// A routine, allowed DM between adults stays private to the DM (its history records the decision). Everything
		// else is in the audit log: room mentions, explicit jobs, any refusal, hold, resume or cancel, and EVERY job
		// in a minor's DM (a minor, or a minor's agent), recorded in each workspace the two parties share so the
		// guardians there can see it.
		switch {
		case c.Kind != "dm":
			t.audit(gid, "job.dispatch", target, fmt.Sprintf("%s job, tools: %s", inv.kind, toolNames(plan)), "allowed")
		case t.dmInvolvesMinor(inv.requester, a):
			for _, w := range worlds {
				t.audit(w.Guild.ID, "job.dispatch", target, fmt.Sprintf("minor's DM job, tools: %s", toolNames(plan)), "allowed")
			}
		}
		t.emitJob(j)
		return j, true, nil
	}
}

// dmInvolvesMinor: the requester is a minor, or the agent works for one.
func (t *tx) dmInvolvesMinor(requester string, agent *model.User) bool {
	if r := t.db.User(requester); r != nil && r.IsMinor {
		return true
	}
	if agent.OwnerID != nil {
		if o := t.db.User(*agent.OwnerID); o != nil && o.IsMinor {
			return true
		}
	}
	return false
}

func toolNames(plan []model.PlannedTool) string {
	if len(plan) == 0 {
		return "none"
	}
	var n []string
	for _, p := range plan {
		n = append(n, p.Name)
	}
	return strings.Join(n, ", ")
}

// dispatch invokes and, if allowed, starts the job in the background.
func (s *Server) dispatch(inv invocation) (*model.Job, error) {
	var job model.Job
	var run bool
	err := s.update(inv.requester, func(t *tx) error {
		j, ok, err := t.invoke(inv)
		if j != nil && inv.sourceMsg != "" {
			s.intakeNoteSource(j.ID, inv.channelID, inv.sourceMsg)
		}
		if j != nil {
			job, run = j.Clone(), ok
		}
		return err
	})
	if run {
		s.startJob(job.ID)
	}
	if job.ID == "" {
		return nil, err
	}
	return &job, err
}

// startJob runs a queued job on the adapter in the background.
func (s *Server) startJob(jobID string) {
	if s.deferBackgroundJob(jobID) {
		return // background swarm work waits while the child's companion reports swarm_run=pause
	}
	s.jobsMu.Lock()
	if s.live[jobID] {
		s.jobsMu.Unlock()
		return
	}
	s.live[jobID] = true
	s.jobsMu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { s.jobsMu.Lock(); delete(s.live, jobID); delete(s.cancelReq, jobID); s.jobsMu.Unlock() }()
		s.runJob(jobID)
	}()
}

// runJob builds the worker request, dispatches it and applies the stream.
func (s *Server) runJob(jobID string) {
	var req workers.JobRequest
	ok := false
	_ = s.view(func(db *store.DB) error {
		j := db.Job(jobID)
		if j == nil || j.Status != model.JobQueued {
			return nil
		}
		a, r := db.User(j.AgentID), db.User(j.RequestedBy)
		if a == nil || r == nil {
			return nil
		}
		req = workers.JobRequest{JobID: j.ID, Kind: j.Kind, AgentID: a.ID, AgentName: a.DisplayName, RequestedBy: r.ID, RequesterName: r.DisplayName,
			ChannelID: j.ChannelID, GuildID: j.GuildID, Prompt: j.Prompt, Tools: j.Plan, ApprovedBy: j.ApprovedBy}
		if a.Agent != nil {
			req.AgentTitle = a.Agent.Title
			req.PinnedModel = a.Agent.Model
			if meta, ok := s.botProfiles.Get(a.ID); ok {
				req.Directives = meta.Directives
				req.SoulFile = meta.SoulFile
				if meta.Temperature != nil {
					t := *meta.Temperature
					req.Temperature = &t
				}
				req.Sampling = meta.Sampling.Clone()
				req.AgentSoftware = meta.AgentSoftware
				if ids := s.botProfiles.ownLineBots(); len(ids) > 0 {
					req.LineBots = len(ids)
					if rank := lineRank(ids, a.ID); rank >= 0 && meta.OwnLine {
						req.OwnLine, req.LineRank = true, rank
					}
				}
			} else if ids := s.botProfiles.ownLineBots(); len(ids) > 0 {
				req.LineBots = len(ids)
			}
		}
		if j.Grants != 0 {
			for _, p := range perms.Catalogue {
				if j.Grants&p.Bit != 0 {
					req.Grants = append(req.Grants, p.Label)
				}
			}
		}
		ok = true
		return nil
	})
	if !ok || s.ctx.Err() != nil {
		return
	}
	if why := s.spendRefusal(req.RequestedBy); why != "" {
		s.finishJob(jobID, model.JobFailed, why)
		s.postSpendRefusal(jobID, why)
		return
	}
	signals, kid := s.promptExtras(req.ChannelID, req.AgentID, req.RequestedBy)
	req.ReactionSignals = signals
	req.RequesterIsKid = kid
	req.History = s.buildThreadHistory(s.ctx, req.ChannelID, req.RequestedBy, req.AgentID, req.Prompt)
	req.HistorySnippets = s.searchBotHistory(s.ctx, req.RequestedBy, req.AgentID, req.ChannelID, req.Prompt, 4)
	s.trimJobHistory(&req)
	// Prompt intake: read, clarify and rewrite the request before the bot gets it.
	originalPrompt := req.Prompt
	background := s.frontmanJobIsBackground(jobID)
	if background {
		defer s.frontmanBackgroundFinished(jobID)
	}
	actionsChecked := false
	if !background && s.frontmanMaybeHandle(jobID, req, &actionsChecked) {
		return
	}
	if background {
		s.frontmanPrepareBackground(jobID, &req)
	} else {
		req.Prompt = s.runIntakeForJob(jobID, &req)
	}
	routed, fallback, refused := s.routeBotAnswer(req, originalPrompt)
	req = routed
	refusal := s.refusalPlan(req, originalPrompt)
	if refused != "" {
		refusal = nil
	}
	s.refusalPrepare(refusal)
	if !background && !actionsChecked && s.runAgentActionsJob(jobID, req, originalPrompt) {
		return
	}
	// Background jobs run independently, so several can run at once and each can be canceled.
	if !background && refused == "" && ((req.Answer == nil && fallback == nil) || (req.Answer != nil && req.Answer.HouseholdRouting)) && (refusal == nil || refusal.pre == nil) && s.runChatToolsJob(jobID, req, refusal) {
		return
	}
	if background {
		frontmanCleanHistory(&req)
		if fallback != nil {
			frontmanCleanHistory(fallback)
		}
	}
	stream, err := s.dispatchRefusalChat(refusal, req, fallback, refused)
	if err != nil {
		s.finishJob(jobID, model.JobFailed, "Worker refused the job: "+err.Error())
		return
	}
	// running: the agent's reply message starts streaming
	_ = s.update(req.AgentID, func(t *tx) error {
		j := t.db.Job(jobID)
		c := t.db.Channel(j.ChannelID)
		if j == nil || c == nil {
			return nil
		}
		t.transition(j, model.JobRunning, "dispatched to "+s.adapter.Name())
		j.Adapter, j.Phase = s.adapter.Name(), "starting"
		t.emit("TYPING_START", map[string]string{"channel_id": c.ID, "user_id": j.AgentID}, audChannel(t.db, c))
		if j.MessageID != "" && t.db.Message(c.ID, j.MessageID) != nil {
			// Prompt intake already opened the reply message (to show its questions and brief).
			t.emitJob(j)
			return nil
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: j.AgentID, CreatedAt: t.db.NowISO(), Streaming: true, JobID: j.ID}
		t.db.AddMessage(m)
		j.MessageID = m.ID
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
	toolIDs := map[string]string{} // worker tool id → our tool call id
	terminal := false
	for ev := range stream {
		if ev.Type == workers.EvFailed && s.cancelRequested(jobID) {
			ev = workers.Event{Type: workers.EvCanceled} // the worker dropped the stream because we asked it to stop
		}
		if s.ctx.Err() != nil {
			return // shutting down: the job stays "running" and is marked interrupted on the next start
		}
		rogue := false
		_ = s.update(req.AgentID, func(t *tx) error {
			j := t.db.Job(jobID)
			if j == nil {
				return nil
			}
			m := t.db.Message(j.ChannelID, j.MessageID)
			c := t.db.Channel(j.ChannelID)
			if m == nil || c == nil {
				return nil
			}
			j.UpdatedAt = t.db.NowISO()
			if ev.Phase != "" {
				j.Phase = ev.Phase
			}
			if ev.Progress > 0 {
				j.Progress = min(1, ev.Progress)
			}
			if ev.TokensIn > 0 {
				j.TokensIn = ev.TokensIn
			}
			if ev.TokensOut > 0 {
				j.TokensOut = ev.TokensOut
			}
			switch ev.Type {
			case workers.EvStarted:
				j.Worker = workers.Shorten(ev.Worker, 80)
				if ev.Model != "" {
					m.Model = ev.Model
				}
			case workers.EvToolStart:
				if ev.Tool == nil {
					return nil
				}
				tc := model.ToolCall{ID: t.db.ID("tc"), Name: workers.Shorten(ev.Tool.Name, 60), Args: workers.Shorten(ev.Tool.Args, 500), Status: "running"}
				if !planned(j.Plan, ev.Tool.Name) {
					tc.Status, tc.Result = "blocked", "Blocked: not in the job's approved plan"
					t.audit(j.GuildID, "job.tool_blocked", j.ID+" → "+tc.Name, "Worker tried a tool outside the approved plan; job stopped", "blocked")
					rogue = true
				}
				toolIDs[ev.Tool.ID] = tc.ID
				m.ToolCalls = append(m.ToolCalls, tc)
				j.ToolCalls = append(j.ToolCalls, tc)
			case workers.EvToolEnd:
				if ev.Tool == nil {
					return nil
				}
				id := toolIDs[ev.Tool.ID]
				for _, list := range [][]model.ToolCall{m.ToolCalls, j.ToolCalls} {
					for k := range list {
						if list[k].ID == id && list[k].Status == "running" {
							list[k].Status = map[bool]string{true: "ok", false: "error"}[ev.Tool.Status == "ok"]
							list[k].Result, list[k].DurationMS = workers.Shorten(ev.Tool.Result, 500), ev.Tool.DurationMS
						}
					}
				}
			case workers.EvChunk:
				if ev.Model != "" && m.Model == "" {
					m.Model = ev.Model
				}
				if len(m.Content) < 64<<10 {
					m.Content += ev.Text
				}
			case workers.EvDone, workers.EvFailed, workers.EvCanceled:
				terminal = true
				if ev.Model != "" {
					m.Model = ev.Model
					j.Worker = ev.Model
				}
				s.applyTerminal(t, j, m, ev)
				return nil
			}
			t.emit("MESSAGE_UPDATE", snapshot(m), audChannel(t.db, c))
			t.emitJob(j)
			return nil
		})
		if rogue {
			s.requestCancel(jobID)
		}
	}
	if terminal {
		s.companionCheckAgentPlanDraft(jobID)
	}
	if !terminal && s.ctx.Err() == nil {
		if s.cancelRequested(jobID) {
			s.finishJob(jobID, model.JobCanceled, "")
		} else {
			s.finishJob(jobID, model.JobFailed, "Worker stream ended without a result")
		}
	}
}

func (s *Server) cancelRequested(jobID string) bool {
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	return s.cancelReq[jobID]
}

func planned(plan []model.PlannedTool, name string) bool {
	for _, p := range plan {
		if p.Name == name {
			return true
		}
	}
	return false
}

func snapshot(m *model.Message) model.Message { return m.Clone() }

// applyTerminal ends a job from its last stream event.
func (s *Server) applyTerminal(t *tx, j *model.Job, m *model.Message, ev workers.Event) {
	s.intakeRecordOutcome(j.ID, map[string]string{workers.EvDone: model.JobDone, workers.EvCanceled: model.JobCanceled}[ev.Type])
	c := t.db.Channel(j.ChannelID)
	m.Streaming = false
	stopped := func(st string) bool { return st == "running" || (ev.Type == workers.EvCanceled && st == "waiting") }
	stoppedAs := "error"
	if ev.Type == workers.EvCanceled {
		stoppedAs = "cancelled"
	}
	for k := range m.ToolCalls {
		if stopped(m.ToolCalls[k].Status) {
			m.ToolCalls[k].Status, m.ToolCalls[k].Result = stoppedAs, "Stopped"
			if stoppedAs == "error" {
				m.ToolCalls[k].Status = "error"
			}
		}
	}
	for k := range j.ToolCalls {
		if stopped(j.ToolCalls[k].Status) {
			j.ToolCalls[k].Status, j.ToolCalls[k].Result = stoppedAs, "Stopped"
		}
	}
	switch ev.Type {
	case workers.EvDone:
		t.transition(j, model.JobDone, "")
		j.Progress, j.Phase, j.Output = 1, "done", m.Content
	case workers.EvCanceled:
		t.transition(j, model.JobCanceled, "")
		j.Phase = "canceled"
		if j.Note == "" {
			j.Note = "Canceled"
		}
		m.Content = strings.TrimSpace(m.Content + "\n\n_(canceled)_")
	default:
		t.transition(j, model.JobFailed, ev.Error)
		j.Phase, j.Note = "failed", workers.Shorten(ev.Error, 300)
		shortErr := plainJobFailure(workers.Shorten(ev.Error, 200))
		if shortErr != "" && !strings.Contains(m.Content, shortErr) {
			m.Content = strings.TrimSpace(m.Content + "\n\n_(failed: " + shortErr + ")_")
		}
	}
	j.Output = m.Content
	t.emit("MESSAGE_UPDATE", snapshot(m), audChannel(t.db, c))
	t.emitJob(j)
}

// finishJob ends a job without a stream event (dispatch error, broken stream, restart recovery).
func (s *Server) finishJob(jobID, status, note string) {
	s.intakeRecordOutcome(jobID, status)
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || model.JobTerminal(j.Status) {
			return nil
		}
		if m := t.db.Message(j.ChannelID, j.MessageID); m != nil {
			ev := workers.Event{Type: workers.EvFailed, Error: note}
			if status == model.JobCanceled {
				ev.Type = workers.EvCanceled
			}
			s.applyTerminal(t, j, m, ev)
			return nil
		}
		t.transition(j, status, note)
		j.Phase, j.Note = status, note
		t.emitJob(j)
		return nil
	})
}

// requestCancel asks the adapter to stop a running job (its stream then ends with "canceled").
func (s *Server) requestCancel(jobID string) {
	s.jobsMu.Lock()
	s.cancelReq[jobID] = true
	s.jobsMu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	s.cancelChatToolsJob(jobID)
	if err := s.adapter.Cancel(ctx, jobID); err != nil {
		s.opt.Logf("cancel %s: %v", jobID, err)
	}
}

// ---------------------------------------------------------------- routes

// postJob: POST /api/jobs {agent_id, channel_id, prompt}. Needs Queue Jobs (plus everything CheckAgentJob asks).
func (s *Server) postJob(r *http.Request, me string) (any, error) {
	var body struct {
		AgentID   string `json:"agent_id"`
		ChannelID string `json:"channel_id"`
		Prompt    string `json:"prompt"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	body.Prompt = strings.TrimSpace(body.Prompt)
	if stripped, raw := intake.StripRaw(body.Prompt); raw {
		body.Prompt = stripped
		s.intakeMarkRaw(me, body.ChannelID)
	}
	if body.Prompt == "" || len([]rune(body.Prompt)) > 4000 {
		return nil, fail(http.StatusBadRequest, "A job needs a prompt (up to 4000 characters)")
	}
	err := s.view(func(db *store.DB) error {
		c := db.Channel(body.ChannelID)
		if c == nil || c.Kind == "category" {
			return fail(http.StatusNotFound, "Unknown room")
		}
		return canSee(db, c, me)
	})
	if err != nil {
		return nil, err
	}
	return s.dispatch(invocation{requester: me, agentID: body.AgentID, channelID: body.ChannelID, prompt: body.Prompt, kind: "job"})
}

// cancelJob: POST /api/jobs/{id}/cancel. The requester, the workspace owner or the agent's owner may cancel.
func (s *Server) cancelJob(r *http.Request, me string) (any, error) {
	var out model.Job
	running := false
	err := s.update(me, func(t *tx) error {
		j := t.db.Job(r.PathValue("id"))
		if j == nil || !t.db.JobVisible(j, me) || j.Kind == "" {
			return fail(http.StatusNotFound, "Unknown job")
		}
		a := t.db.User(j.AgentID)
		g := t.db.Guild(j.GuildID)
		may := j.RequestedBy == me || (g != nil && g.OwnerID == me) || (a != nil && a.OwnerID != nil && *a.OwnerID == me)
		if !may {
			return t.guard(j.GuildID, "job.cancel", j.ID, guardrails.Verdict(fmt.Errorf("Only the requester, the agent's owner or the workspace owner can cancel this job")))
		}
		if model.JobTerminal(j.Status) {
			return fail(http.StatusConflict, "This job has already finished")
		}
		t.audit(j.GuildID, "job.cancel", j.ID+" → "+agentName(t.db, j), "Canceled while "+j.Status, "allowed")
		switch j.Status {
		case model.JobRunning:
			j.Note, running = "Canceled by "+t.db.User(me).DisplayName, true
		default: // queued or awaiting approval: it never reached a worker
			if ap := t.db.Approval(j.ApprovalID); ap != nil && ap.Status == "pending" {
				ap.Status = "canceled"
				now := t.db.NowISO()
				ap.DecidedAt = &now
				t.emit("APPROVAL_UPDATE", *ap, audGuild(t.db, ap.GuildID, 0))
			}
			cancelOpenToolCalls(t, j)
			t.transition(j, model.JobCanceled, "canceled before dispatch")
			j.Phase, j.Note = "canceled", "Canceled by "+t.db.User(me).DisplayName+" before it ran"
			t.emitJob(j)
		}
		out = j.Clone()
		return nil
	})
	if err != nil {
		return nil, err
	}
	if running {
		s.requestCancel(out.ID)
	}
	return out, nil
}

func agentName(db *store.DB, j *model.Job) string {
	if a := db.User(j.AgentID); a != nil {
		return a.DisplayName
	}
	return j.AgentID
}

// workersHealth: GET /api/workers/health.
func (s *Server) workersHealth(r *http.Request, _ string) (any, error) {
	return s.adapter.Health(r.Context()), nil
}

// resumeAfterDecision is called (inside the approval's transaction) when an approval is decided: an approved held
// job is queued with the approved bits as one-off grants; a denied one is rejected. It reports whether to start it.
func (t *tx) resumeAfterDecision(ap *model.Approval, approver string) (jobID string, start bool) {
	if j := t.db.JobByApproval(ap.ID); j != nil && j.Status == model.JobAwaitingApproval {
		c := t.db.Channel(j.ChannelID)
		if ap.Status == "approved" {
			j.Grants, j.ApprovedBy = j.Need, approver
			t.transition(j, model.JobQueued, "approved by "+approver)
			j.Phase, j.Note = "queued", "Approved by "+approver
			t.audit(ap.GuildID, "job.resume", j.ID+" → "+agentName(t.db, j), "Approved by "+approver+"; dispatching", "allowed")
			t.emitJob(j)
			return j.ID, true
		}
		t.transition(j, model.JobRejected, "denied by "+approver)
		j.Phase, j.Note = "denied", "Denied by "+approver+"; it never ran"
		t.audit(ap.GuildID, "job.reject", j.ID+" → "+agentName(t.db, j), "Denied by "+approver, "allowed")
		if c != nil {
			t.agentPost(c, j.AgentID, fmt.Sprintf("Understood, %s. I won't do that; I'll help from what I already know instead.", approver), nil, "", "", j.ID)
		}
		t.emitJob(j)
		return j.ID, false
	}
	return "", false
}

// recoverJobs runs at start-up: jobs left "running" by a previous process are marked failed (the worker may or may
// not have finished; nothing is re-run silently), and queued jobs that never started are dispatched.
func (s *Server) recoverJobs() {
	var requeue []string
	_ = s.update("", func(t *tx) error {
		for _, j := range t.db.JobsWithStatus(model.JobRunning, model.JobQueued) {
			switch {
			case j.Kind == "":
			case j.Status == model.JobRunning:
				if m := t.db.Message(j.ChannelID, j.MessageID); m != nil {
					s.applyTerminal(t, j, m, workers.Event{Type: workers.EvFailed, Error: "interrupted by a server restart (not re-run automatically)"})
				} else {
					t.transition(j, model.JobFailed, "interrupted by a server restart")
				}
				t.audit(j.GuildID, "job.recover", j.ID, "Marked failed: the server restarted while it ran", "allowed")
			case j.Status == model.JobQueued:
				requeue = append(requeue, j.ID)
			}
		}
		return nil
	})
	sort.Strings(requeue)
	for _, id := range requeue {
		s.startJob(id)
	}
}

// plainJobFailure turns a dropped model connection into a sentence a person can act on.
func plainJobFailure(err string) string {
	low := strings.ToLower(err)
	if strings.Contains(low, "unexpected eof") || strings.Contains(low, "connection refused") || strings.Contains(low, "connection reset") || strings.Contains(low, "broken pipe") {
		return "the model server stopped before the reply finished. Start it again, then send the message again."
	}
	return err
}
