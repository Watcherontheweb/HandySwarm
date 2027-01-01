package server

// Prompt intake: before a bot gets a request, a small fast model reads it,
// asks up to three choice-card questions when an answer would change the
// result, and rewrites it as a brief. The brief goes on in place of the raw
// prompt, with the original kept for reference. Intake never blocks anyone:
// any failure passes the original prompt through.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// IntakeModel is one model the intake step may use.
type IntakeModel struct {
	intake.Candidate
	Endpoint string `json:"-"`
	APIKey   string `json:"-"`
	Prefix   string `json:"-"`
	// Peer, when set, sends the request to this paired computer instead of Endpoint.
	Peer string `json:"-"`
}

// IntakeSources is filled in by the node so intake can see every model in the swarm.
type IntakeSources struct {
	Models   func(ctx context.Context) []IntakeModel
	CallPeer func(ctx context.Context, peer, model string, body []byte) (string, error)
	Dir      string
}

var (
	intakeSourcesMu sync.Mutex
	intakeSources   IntakeSources
)

// SetIntakeSources tells the GUI server where the swarm's models are.
func SetIntakeSources(src IntakeSources) {
	intakeSourcesMu.Lock()
	intakeSources = src
	intakeSourcesMu.Unlock()
}

func getIntakeSources() IntakeSources {
	intakeSourcesMu.Lock()
	defer intakeSourcesMu.Unlock()
	return intakeSources
}

// IntakeQuestionTimeout is how long intake waits for answers before using the recommended defaults.
var IntakeQuestionTimeout = 5 * time.Minute

// IntakeView is what the chat shows for one message's intake.
type IntakeView struct {
	ID          string            `json:"id"`
	JobID       string            `json:"job_id,omitempty"`
	RequesterID string            `json:"requester_id"`
	AgentID     string            `json:"agent_id,omitempty"`
	ChannelID   string            `json:"channel_id"`
	Status      string            `json:"status"` // understanding | asking | done | fallback
	Original    string            `json:"original"`
	Brief       *intake.Brief     `json:"brief,omitempty"`
	BriefText   string            `json:"brief_text,omitempty"`
	Questions   []intake.Question `json:"questions,omitempty"`
	Answers     []intake.Answer   `json:"answers,omitempty"`
	Asked       bool              `json:"asked"`
	TimedOut    bool              `json:"timed_out,omitempty"`
	Defaults    bool              `json:"used_defaults,omitempty"`
	Note        string            `json:"note,omitempty"`
	Model       string            `json:"model,omitempty"`
	TaskClass   string            `json:"task_class,omitempty"`
	LatencyMS   int64             `json:"latency_ms"`
	Edited      bool              `json:"edited,omitempty"`
	EditedBrief string            `json:"edited_brief,omitempty"`
	Reason      string            `json:"reason,omitempty"`
}

type intakeRuntime struct {
	mu       sync.Mutex
	views    map[string]*IntakeView // by view id
	byMsg    map[string]string      // channel/message -> view id
	jobView  map[string]string      // job id -> view id
	msgOfJob map[string][2]string   // job id -> channel, user message id
	rawNext  map[string]bool        // requester/channel -> next message is raw
	rawMsgs  map[string]bool        // channel/message -> sent as written
	store    *intake.Store
	seq      int
}

func (s *Server) intakeRT() *intakeRuntime {
	s.intakeOnce.Do(func() {
		rt := &intakeRuntime{views: map[string]*IntakeView{}, byMsg: map[string]string{}, jobView: map[string]string{}, msgOfJob: map[string][2]string{}, rawNext: map[string]bool{}, rawMsgs: map[string]bool{}}
		dir := getIntakeSources().Dir
		if dir == "" && s.opt.BotProfilesPath != "" {
			dir = filepath.Join(filepath.Dir(s.opt.BotProfilesPath), "intake")
		}
		if dir != "" {
			if st, err := intake.OpenStore(dir); err == nil {
				rt.store = st
			}
		}
		s.intakeRun = rt
	})
	return s.intakeRun
}

// ---------------------------------------------------------------- settings

// IntakeSettings is one person's intake choices.
type IntakeSettings struct {
	Mode          string `json:"mode"`  // auto | always | off
	Model         string `json:"model"` // "auto" (follow the recommendation) or a candidate id
	Adapter       string `json:"adapter,omitempty"`
	Training      bool   `json:"training"`
	SeenRecommend string `json:"seen_recommendation,omitempty"`
}

func (s *Server) intakeSettings(db *store.DB, me string) IntakeSettings {
	out := IntakeSettings{Mode: intake.ModeAuto, Model: "auto"}
	if v, ok := db.UserPref(me, "intake_mode"); ok && (v == intake.ModeAuto || v == intake.ModeAlways || v == intake.ModeOff) {
		out.Mode = v
	}
	if v, ok := db.UserPref(me, "intake_model"); ok && v != "" {
		out.Model = v
	}
	if v, ok := db.UserPref(me, "intake_adapter"); ok {
		out.Adapter = v
	}
	if v, ok := db.UserPref(me, "intake_training"); ok {
		out.Training = v == "1"
	} else {
		out.Training = db.ServerOwner() == me // default ON for the owner, OFF for everyone else
	}
	if v, ok := db.UserPref(me, "intake_seen_rec"); ok {
		out.SeenRecommend = v
	}
	return out
}

// ---------------------------------------------------------------- models

func (s *Server) intakeModels(ctx context.Context) []IntakeModel {
	src := getIntakeSources()
	var out []IntakeModel
	if src.Models != nil {
		out = src.Models(ctx)
	}
	if len(out) == 0 {
		if llm := s.localLLM(); llm != nil {
			ep := llm.Endpoint()
			if ep.Endpoint != "" && !ep.Paid {
				name := ep.ID
				if name == "" {
					name = "local model"
				}
				out = append(out, IntakeModel{Candidate: intake.Candidate{ID: "this computer|" + name, Machine: "this computer", Model: name, Local: true,
					Idle: !engines.ProbeSlotsBusy(ctx, ep.Endpoint), ParamsB: intake.ParamsFromName(name)}, Endpoint: ep.Endpoint, APIKey: ep.APIKey, Prefix: ep.Prefix})
			}
		}
	}
	return out
}

// chooseIntakeModel picks the model for this person: their own choice when it
// is idle, otherwise the recommended idle model, otherwise any idle model.
// A busy model is never queued behind, so a single-slot model busy with
// someone's chat is left alone.
func chooseIntakeModel(models []IntakeModel, set IntakeSettings) (IntakeModel, string, bool) {
	cands := make([]intake.Candidate, 0, len(models))
	for _, m := range models {
		cands = append(cands, m.Candidate)
	}
	rec, _ := intake.Recommend(cands)
	find := func(id string) (IntakeModel, bool) {
		for _, m := range models {
			if m.ID == id {
				return m, true
			}
		}
		return IntakeModel{}, false
	}
	if set.Model != "" && set.Model != "auto" {
		if m, ok := find(set.Model); ok && m.Idle {
			return m, "your chosen intake model", true
		}
	}
	if m, ok := find(rec.ID); ok && m.Idle {
		return m, "recommended for your setup", true
	}
	var idle []IntakeModel
	for _, m := range models {
		if m.Idle {
			idle = append(idle, m)
		}
	}
	if len(idle) > 0 {
		ic := make([]intake.Candidate, 0, len(idle))
		for _, m := range idle {
			ic = append(ic, m.Candidate)
		}
		r, _ := intake.Recommend(ic)
		if m, ok := find(r.ID); ok {
			return m, "an idle model", true
		}
	}
	return IntakeModel{}, "no idle model", false
}

func chatReplyText(raw []byte) (string, error) {
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if len(resp.Choices) == 0 {
		return "", fmt.Errorf("no reply")
	}
	return resp.Choices[0].Message.Content, nil
}

func intakeBody(modelName, adapter, system, user string) []byte {
	body := map[string]any{
		"model": modelName,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.1,
		// Reasoning models spend part of the reply budget on hidden thinking, so a
		// small cap cut the JSON off ("no JSON object in reply"). Ask for no thinking
		// and leave room in case the model server ignores that.
		"max_tokens":           3000,
		"chat_template_kwargs": map[string]any{"enable_thinking": false},
		"response_format":      map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "intake", "strict": true, "schema": intake.ResponseSchema}},
		"stream":               false,
	}
	if adapter != "" {
		body["lora"] = []map[string]any{{"name": adapter, "scale": 1.0}}
	}
	b, _ := json.Marshal(body)
	return b
}

func (s *Server) intakeModelFunc(m IntakeModel, adapter string) intake.ModelFunc {
	return func(ctx context.Context, system, user string) (string, error) {
		body := intakeBody(m.Model, adapter, system, user)
		if m.Peer != "" {
			src := getIntakeSources()
			if src.CallPeer == nil {
				return "", fmt.Errorf("paired computer not reachable")
			}
			return src.CallPeer(ctx, m.Peer, m.Model, body)
		}
		prefix := m.Prefix
		if prefix == "" {
			prefix = "/v1"
		}
		url := strings.TrimRight(m.Endpoint, "/") + prefix + "/chat/completions"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if m.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+m.APIKey)
		}
		resp, err := (&http.Client{Timeout: intake.ModelTimeout}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("intake model HTTP %d", resp.StatusCode)
		}
		return chatReplyText(raw)
	}
}

// ---------------------------------------------------------------- chat hook

// runIntakeForJob runs intake for one queued chat job. It returns the prompt to send on.
func (s *Server) runIntakeForJob(jobID string, req *workers.JobRequest) string {
	prompt := req.Prompt
	clean, raw := intake.StripRaw(prompt)
	rt := s.intakeRT()
	rt.mu.Lock()
	key := req.RequestedBy + "/" + req.ChannelID
	if rt.rawNext[key] {
		raw = true
		delete(rt.rawNext, key)
	}
	src := rt.msgOfJob[jobID]
	if src[1] != "" && rt.rawMsgs[src[0]+"/"+src[1]] {
		raw = true
	}
	rt.mu.Unlock()
	var set IntakeSettings
	_ = s.view(func(db *store.DB) error { set = s.intakeSettings(db, req.RequestedBy); return nil })
	run, why := intake.ShouldRun(set.Mode, clean, raw, false)
	if !run {
		if raw || set.Mode == intake.ModeOff {
			s.recordIntakeExample(set, intake.Example{UserID: req.RequestedBy, JobID: jobID, Kind: "chat", Original: clean, Skipped: true})
		}
		return clean
	}
	view := &IntakeView{JobID: jobID, RequesterID: req.RequestedBy, AgentID: req.AgentID, ChannelID: req.ChannelID, Status: "understanding", Original: clean, Reason: why}
	rt.mu.Lock()
	rt.seq++
	view.ID = fmt.Sprintf("in-%d-%d", time.Now().UnixNano(), rt.seq)
	rt.views[view.ID] = view
	rt.jobView[jobID] = view.ID
	if src[1] != "" {
		rt.byMsg[src[0]+"/"+src[1]] = view.ID
	}
	rt.mu.Unlock()

	replyID := s.intakeOpenReply(jobID, view)
	ctx := s.ctx
	m, _, ok := chooseIntakeModel(s.intakeModels(ctx), set)
	var d intake.Decision
	if !ok {
		d = intake.Decision{Ran: true, Fallback: true, Error: "no idle model"}
	} else {
		view.Model = m.Model
		d = intake.Run(ctx, s.intakeModelFunc(m, set.Adapter), clean, nil)
	}
	view.LatencyMS = d.LatencyMS
	ex := intake.Example{ID: view.ID, UserID: req.RequestedBy, JobID: jobID, CreatedAtMs: time.Now().UnixMilli(), Kind: "chat", Original: clean, Model: m.Model, LatencyMS: d.LatencyMS}
	if d.Fallback || d.Result == nil {
		view.Status, view.Note = "fallback", "Could not rewrite this request, so it was sent as written."
		ex.Fallback = true
		s.intakeAudit(req, jobID, fmt.Sprintf("intake ran (%s) but fell back to the original prompt: %s; %d ms", why, d.Error, d.LatencyMS))
		s.recordIntakeExample(set, ex)
		s.intakeShowView(jobID, view)
		return clean
	}
	res := d.Result
	view.TaskClass = res.TaskClass
	var answers []intake.Answer
	if !res.Clear && len(res.Questions) > 0 && replyID != "" {
		view.Questions = res.Questions
		answers = s.intakeAsk(jobID, replyID, view, res.Questions, req.RequestedBy)
		ex.Asked = true
		ex.Questions = res.Questions
		ex.TimedOut = view.TimedOut
		if m2, _, ok2 := chooseIntakeModel(s.intakeModels(ctx), set); ok2 {
			// Rebuild the brief from the original prompt plus the answers.
			d2 := intake.Run(ctx, s.intakeModelFunc(m2, set.Adapter), clean, answers)
			view.LatencyMS += d2.LatencyMS
			if !d2.Fallback && d2.Result != nil {
				res = d2.Result
			}
		}
	}
	req.IntakeClass = res.TaskClass
	view.TaskClass = res.TaskClass
	brief := res.Brief
	view.Brief = &brief
	view.Answers = answers
	view.BriefText = intake.RenderBrief(clean, brief, answers)
	view.Status = "done"
	ex.Answers = answers
	ex.Brief = &brief
	ex.FinalBrief = view.BriefText
	ex.LatencyMS = view.LatencyMS
	s.intakeAudit(req, jobID, fmt.Sprintf("intake ran (%s) on %s; asked=%v; %d ms", why, m.Model, ex.Asked, view.LatencyMS))
	s.recordIntakeExample(set, ex)
	s.intakeShowView(jobID, view)
	return view.BriefText
}

func (s *Server) recordIntakeExample(set IntakeSettings, ex intake.Example) {
	if !set.Training {
		return
	}
	rt := s.intakeRT()
	if rt.store == nil {
		return
	}
	if ex.CreatedAtMs == 0 {
		ex.CreatedAtMs = time.Now().UnixMilli()
	}
	if err := rt.store.Append(ex); err != nil {
		s.opt.Logf("intake: could not save training example: %v", err)
	}
}

func (s *Server) intakeAudit(req *workers.JobRequest, jobID, detail string) {
	_ = s.update(req.AgentID, func(t *tx) error {
		t.audit(req.GuildID, "intake", jobID, detail, "allowed")
		return nil
	})
	s.opt.Logf("intake %s: %s", jobID, detail)
}

// intakeOpenReply creates the bot's reply message early so questions and the brief can show on it.
func (s *Server) intakeOpenReply(jobID string, view *IntakeView) string {
	replyID := ""
	_ = s.update(view.AgentID, func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || j.Status != model.JobQueued {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		if j.MessageID != "" {
			replyID = j.MessageID
			return nil
		}
		m := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: j.AgentID, CreatedAt: t.db.NowISO(), Streaming: true, JobID: j.ID}
		t.db.AddMessage(m)
		j.MessageID = m.ID
		j.Phase = "understanding your request"
		replyID = m.ID
		t.emit("MESSAGE_CREATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
	if replyID != "" {
		rt := s.intakeRT()
		rt.mu.Lock()
		rt.byMsg[view.ChannelID+"/"+replyID] = view.ID
		rt.mu.Unlock()
	}
	return replyID
}

func (s *Server) intakeShowView(jobID string, view *IntakeView) {
	_ = s.update(view.AgentID, func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		m := t.db.Message(j.ChannelID, j.MessageID)
		if c == nil || m == nil {
			return nil
		}
		t.emit("MESSAGE_UPDATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		return nil
	})
}

// intakeAttachMsg adds the intake view to a bot message copy sent to the interface.
func (s *Server) intakeAttachMsg(m model.Message) model.Message {
	if s.intakeRun == nil {
		return m
	}
	rt := s.intakeRun
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if id, ok := rt.byMsg[m.ChannelID+"/"+m.ID]; ok {
		if v := rt.views[id]; v != nil {
			cp := *v
			m.Intake = &cp
		}
	}
	return m
}

func intakeCardArgs(q intake.Question) string {
	args, _ := json.Marshal(map[string]any{"question": q.Question, "options": q.Options, "allow_custom": true, "recommended": q.Recommended, "intake": true})
	return string(args)
}

// intakeAsk shows the questions as choice cards and waits for the answers.
func (s *Server) intakeAsk(jobID, replyID string, view *IntakeView, qs []intake.Question, requester string) []intake.Answer {
	broker := s.chatTools().loop.Ask
	ids := make([]string, len(qs))
	chans := make([]<-chan chatloop.AskAnswer, len(qs))
	for i, q := range qs {
		ids[i] = fmt.Sprintf("intake-%d", i+1)
		broker.Hold(jobID, ids[i], requester, chatloop.AskUserArgs{Question: q.Question, Options: q.Options, AllowCustom: true})
		chans[i], _ = broker.Chan(jobID, ids[i])
	}
	view.Status, view.Asked = "asking", true
	_ = s.update(view.AgentID, func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		m := t.db.Message(j.ChannelID, replyID)
		if c == nil || m == nil {
			return nil
		}
		for i, q := range qs {
			tc := model.ToolCall{ID: ids[i], Name: chatloop.ToolAskUser, Args: intakeCardArgs(q), Status: "waiting", RequesterID: requester, JobID: jobID}
			m.ToolCalls = append(m.ToolCalls, tc)
			j.ToolCalls = append(j.ToolCalls, tc)
		}
		j.Phase = "waiting for your answers"
		t.emit("MESSAGE_UPDATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
	deadline := time.NewTimer(IntakeQuestionTimeout)
	defer deadline.Stop()
	answers := make([]intake.Answer, len(qs))
	done := make([]bool, len(qs))
	remaining := len(qs)
	timedOut, dismissed := false, false
	for remaining > 0 && !dismissed {
		merged := make(chan indexedAnswer, len(qs))
		stop := make(chan struct{})
		for i := range qs {
			if done[i] {
				continue
			}
			go func(i int, ch <-chan chatloop.AskAnswer) {
				select {
				case a := <-ch:
					merged <- indexedAnswer{i, a}
				case <-stop:
				}
			}(i, chans[i])
		}
		select {
		case ia := <-merged:
			close(stop)
			i := ia.i
			if done[i] {
				continue
			}
			done[i] = true
			remaining--
			q := qs[i]
			status, result := "finished", ""
			if ia.a.Cancel {
				dismissed = true
				answers[i] = intake.Answer{Question: q.Question, Answer: q.Options[q.Recommended], Default: true}
				status, result = "cancelled", "dismissed"
			} else {
				answers[i] = intake.Answer{Question: q.Question, Answer: ia.a.Text, Typed: ia.a.Option < 0}
				r, _ := json.Marshal(map[string]any{"answered": true, "answer": ia.a.Text, "option": ia.a.Option, "typed": ia.a.Option < 0})
				result = string(r)
			}
			s.intakeCloseCard(replyID, view, ids[i], status, result)
		case <-deadline.C:
			close(stop)
			timedOut = true
			remaining = 0
		case <-s.ctx.Done():
			close(stop)
			remaining = 0
		}
	}
	for i, q := range qs {
		if !done[i] {
			answers[i] = intake.Answer{Question: q.Question, Answer: q.Options[q.Recommended], Default: true}
			_ = broker.Answer(jobID, ids[i], chatloop.AskAnswer{Cancel: true})
			s.intakeCloseCard(replyID, view, ids[i], "expired", "")
		}
	}
	if timedOut || dismissed {
		view.Defaults = true
		view.TimedOut = timedOut
		if timedOut {
			view.Note = "No answer within 5 minutes, so the recommended choices were used."
		} else {
			view.Note = "The questions were dismissed, so the recommended choices were used."
		}
	}
	return answers
}

type indexedAnswer struct {
	i int
	a chatloop.AskAnswer
}

func (s *Server) intakeCloseCard(replyID string, view *IntakeView, callID, status, result string) {
	_ = s.update(view.AgentID, func(t *tx) error {
		j := t.db.Job(view.JobID)
		if j == nil {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		m := t.db.Message(j.ChannelID, replyID)
		if c == nil || m == nil {
			return nil
		}
		for _, list := range [][]model.ToolCall{m.ToolCalls, j.ToolCalls} {
			for k := range list {
				if list[k].ID == callID {
					list[k].Status, list[k].Result = status, result
				}
			}
		}
		t.emit("MESSAGE_UPDATE", s.intakeAttachMsg(snapshot(m)), audChannel(t.db, c))
		t.emitJob(j)
		return nil
	})
}

// intakeRewrote reports whether content is the user's message that intake rewrote for this job.
func (s *Server) intakeRewrote(jobID, content string) bool {
	if s.intakeRun == nil {
		return false
	}
	rt := s.intakeRun
	rt.mu.Lock()
	defer rt.mu.Unlock()
	id, ok := rt.jobView[jobID]
	if !ok {
		return false
	}
	v := rt.views[id]
	return v != nil && strings.TrimSpace(v.Original) == strings.TrimSpace(content)
}

// intakeNoteSource remembers which user message started a job.
func (s *Server) intakeNoteSource(jobID, channelID, msgID string) {
	rt := s.intakeRT()
	rt.mu.Lock()
	rt.msgOfJob[jobID] = [2]string{channelID, msgID}
	rt.mu.Unlock()
}

// intakeMarkRaw marks the next message from me in a room as "send as written".
func (s *Server) intakeMarkRaw(me, channelID string) {
	rt := s.intakeRT()
	rt.mu.Lock()
	rt.rawNext[me+"/"+channelID] = true
	rt.mu.Unlock()
}

// intakeNoteRawMessage ties a "send as written" mark to the message that was just stored.
func (s *Server) intakeNoteRawMessage(me, channelID, msgID string) {
	rt := s.intakeRT()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	key := me + "/" + channelID
	if rt.rawNext[key] {
		delete(rt.rawNext, key)
		rt.rawMsgs[channelID+"/"+msgID] = true
	}
}

// intakeViewFor returns the intake view attached to a message, if any.
func (s *Server) intakeViewFor(channelID, msgID string) *IntakeView {
	if s.intakeRun == nil {
		return nil
	}
	rt := s.intakeRun
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if id, ok := rt.byMsg[channelID+"/"+msgID]; ok {
		if v := rt.views[id]; v != nil {
			cp := *v
			return &cp
		}
	}
	return nil
}

// intakeRecordOutcome notes how a job ended, as a quality signal for the stored example.
func (s *Server) intakeRecordOutcome(jobID, status string) {
	if s.intakeRun == nil {
		return
	}
	rt := s.intakeRun
	rt.mu.Lock()
	id, ok := rt.jobView[jobID]
	var v *IntakeView
	if ok {
		v = rt.views[id]
	}
	rt.mu.Unlock()
	if v == nil || rt.store == nil {
		return
	}
	outcome := "failed"
	switch status {
	case model.JobDone:
		outcome = "succeeded"
	case model.JobCanceled:
		outcome = "canceled"
	}
	_ = rt.store.Update(v.RequesterID, func(e *intake.Example) bool { return e.ID == v.ID && e.JobID == jobID }, func(e *intake.Example) {
		if e.Outcome != "" {
			e.Retries++
		}
		e.Outcome = outcome
	})
}

// IntakeModelFuncFor returns a model caller for one intake model (used by swarm job intake).
func (s *Server) IntakeModelFuncFor(m IntakeModel) intake.ModelFunc {
	return s.intakeModelFunc(m, "")
}

// ChooseIntakeModelAuto picks the recommended idle intake model.
func ChooseIntakeModelAuto(models []IntakeModel) (IntakeModel, string, bool) {
	return chooseIntakeModel(models, IntakeSettings{Model: "auto"})
}
