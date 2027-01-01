package server

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/swarmdecomp"
	"skeinworks/shim/internal/node/webbots"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// AnswerOption is one choice in a bot's "Answers with" list.
type AnswerOption struct {
	ID          string `json:"id"`
	Group       string `json:"group"` // local, paired, api, web
	Label       string `json:"label"`
	Busy        bool   `json:"busy,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`

	Execution *workers.AnswerExecution `json:"-"`
	Paid      bool                     `json:"-"`
	AdminOnly bool                     `json:"-"`
	AdultOnly bool                     `json:"-"`
}

type BotAnswers struct {
	Main  string            `json:"main"`
	Tasks map[string]string `json:"tasks"`
}

var (
	answerSourcesMu sync.RWMutex
	answerSources   func(context.Context) []AnswerOption
)

// SetAnswerSources is called by the node to list its models, paired computers and API agents.
func SetAnswerSources(fn func(context.Context) []AnswerOption) {
	answerSourcesMu.Lock()
	answerSources = fn
	answerSourcesMu.Unlock()
}

// Existing intake classes, followed by additional classes from the router.
func answerClasses() []string {
	return []string{"chat", "code", "writing", "research", "analysis", "reasoning", "image", "audio", "planning", "summarization", "translation", "other"}
}

func canonicalAnswerClass(c string) string {
	switch c {
	case "coding":
		return "code"
	case "general_chat", "quick", "general":
		return "chat"
	case "review", "review_analysis", "table":
		return "analysis"
	case "prose":
		return "writing"
	case "long_doc_summary":
		return "summarization"
	case "math":
		return "reasoning"
	}
	for _, k := range answerClasses() {
		if c == k {
			return c
		}
	}
	return "other"
}

// answerClass reuses intake's classification. Without intake, the router's
// existing classifiers decide.
func answerClass(intakeClass, prompt string) string {
	if strings.TrimSpace(intakeClass) != "" {
		return canonicalAnswerClass(strings.TrimSpace(intakeClass))
	}
	heavy := frontman.ClassifyPrompt(prompt)
	if heavy == "coding" {
		return "code"
	}
	if k := swarmdecomp.DetectTaskClassFromObjective(prompt); k != "" {
		return canonicalAnswerClass(string(k))
	}
	if heavy != "" {
		return canonicalAnswerClass(heavy)
	}
	return canonicalAnswerClass(workers.TaskKind(prompt))
}

func (s *Server) answerOptions(ctx context.Context) []AnswerOption {
	answerSourcesMu.RLock()
	fn := answerSources
	answerSourcesMu.RUnlock()
	out := []AnswerOption{}
	if fn != nil {
		out = append(out, fn(ctx)...)
	} else {
		for _, m := range s.intakeModels(ctx) {
			if m.Peer != "" {
				continue
			}
			out = append(out, AnswerOption{ID: "local:" + m.ID, Group: "local", Label: m.Model, Busy: !m.Idle,
				Execution: &workers.AnswerExecution{Label: m.Model, Endpoint: workers.EngineEndpoint{ID: m.Model, Endpoint: m.Endpoint, Prefix: m.Prefix, APIKey: m.APIKey}, Model: m.Model}})
		}
	}
	for _, c := range s.webBots().List() {
		out = append(out, AnswerOption{ID: "web:" + c.ID, Group: "web", Label: c.Name, AdultOnly: true})
	}
	return out
}

func validAnswerChoice(c string) bool {
	if c == "" || routingModeName(c) != "" {
		return true
	}
	if len(c) > 600 {
		return false
	}
	kind, id, ok := strings.Cut(c, ":")
	if !ok || id == "" {
		return false
	}
	switch kind {
	case "agent":
		_, ok := workers.NormalizeAgent(id)
		return ok
	case "local", "peer", "api", "custom", "web":
		return true
	}
	return false
}

func externalAnswerChoice(c string) bool {
	return strings.HasPrefix(c, "web:") || strings.HasPrefix(c, "custom:")
}

func (s *Server) saveBotAnswers(t *tx, me string, meta *BotProfileMeta, in *BotAnswers) error {
	if !validAnswerChoice(in.Main) {
		return fail(http.StatusBadRequest, "Unknown answer choice")
	}
	tasks := map[string]string{}
	known := map[string]bool{}
	for _, c := range answerClasses() {
		known[c] = true
	}
	for c, v := range in.Tasks {
		if !known[c] {
			return fail(http.StatusBadRequest, "Unknown question type")
		}
		if !validAnswerChoice(v) {
			return fail(http.StatusBadRequest, "Unknown answer choice")
		}
		if v != "" {
			tasks[c] = v
		}
	}
	needsAdmin := externalAnswerChoice(in.Main) && in.Main != meta.AnswerWith
	for c, v := range tasks {
		if externalAnswerChoice(v) && v != meta.TaskAnswers[c] {
			needsAdmin = true
		}
	}
	if needsAdmin && !isAppAdmin(t.db, me) {
		return fail(http.StatusForbidden, "Only an administrator can choose a web bot or a custom agent")
	}
	meta.AnswerWith = in.Main
	if strings.HasPrefix(in.Main, "agent:") {
		a, _ := workers.NormalizeAgent(strings.TrimPrefix(in.Main, "agent:"))
		meta.AgentSoftware = a
		meta.AnswerWith = ""
	} else if in.Main != "" {
		meta.AgentSoftware = ""
	}
	if meta.AnswerWith != "" && !strings.HasPrefix(meta.AnswerWith, "local:") {
		meta.OwnLine = false
	}
	if len(tasks) == 0 {
		meta.TaskAnswers = nil
	} else {
		meta.TaskAnswers = tasks
	}
	return nil
}

func adultAnswerEditor(db *store.DB, me string) bool {
	u := db.User(me)
	return u != nil && u.AccountType == model.Human && !u.IsMinor && accountProfile(db, u) != "kid"
}

func (s *Server) getAnswerOptions(r *http.Request, me string) (any, error) {
	ok, admin := false, false
	_ = s.view(func(db *store.DB) error {
		ok = adultAnswerEditor(db, me)
		admin = isAppAdmin(db, me)
		return nil
	})
	if !ok {
		return nil, fail(http.StatusForbidden, "Only adult members can edit bots")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	opts := s.answerOptions(ctx)
	for i := range opts {
		if externalAnswerChoice(opts[i].ID) && !admin {
			opts[i].Unavailable = true
		}
	}
	return map[string]any{"options": opts, "classes": answerClasses()}, nil
}

func (s *Server) getBotAnswers(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	out := BotAnswers{Tasks: map[string]string{}}
	err := s.view(func(db *store.DB) error {
		if !adultAnswerEditor(db, me) {
			return fail(http.StatusForbidden, "Only adult members can edit bots")
		}
		u := db.User(id)
		if u == nil || u.AccountType != model.Agent || s.botProfiles.isDeleted(id) {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		m, _ := s.botProfiles.Get(id)
		out.Main = m.AnswerWith
		for k, v := range m.TaskAnswers {
			out.Tasks[k] = v
		}
		return nil
	})
	return out, err
}

type answerError string

func (e answerError) Error() string { return string(e) }

// resolvedAnswer applies a choice to a copy of the request. ok is false when
// the choice cannot answer now.
func (s *Server) resolvedAnswer(req workers.JobRequest, choice string, opts *[]AnswerOption, skipBusy bool) (workers.JobRequest, bool) {
	req.Answer = nil
	if routingModeName(choice) != "" {
		if choice == "mode:auto" {
			return req, true
		}
		return s.routingCandidate(req, choice, opts)
	}
	if strings.HasPrefix(choice, "model:") {
		return s.routingCandidate(req, choice, opts)
	}
	if strings.HasPrefix(choice, "agent:") {
		id, ok := workers.NormalizeAgent(strings.TrimPrefix(choice, "agent:"))
		if !ok {
			return req, false
		}
		req.AgentSoftware = id
		if id == "" {
			if skipBusy {
				if llm := s.localLLM(); llm != nil {
					if engines.ProbeSlotsBusy(s.ctx, llm.EndpointForModel(req.PinnedModel).Endpoint) {
						return req, false
					}
				}
			}
			return req, true
		}
		router, isRouter := s.adapter.(*workers.Router)
		if !isRouter {
			return req, !skipBusy
		}
		if id == workers.AgentOpenClaw {
			return req, false
		}
		runner, ok := router.Agent(id)
		if !ok {
			return req, false
		}
		if skipBusy {
			ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
			defer cancel()
			if !runner.Status(ctx).Connected {
				return req, false
			}
		}
		req.OwnLine = req.OwnLine && ownLineAllowed(id)
		return req, true
	}
	if strings.HasPrefix(choice, "web:") {
		if req.RequesterIsKid || s.localLLM() == nil {
			return req, false
		}
		id := strings.TrimPrefix(choice, "web:")
		for _, c := range s.webBots().List() {
			if c.ID != id {
				continue
			}
			c := c
			req.AgentSoftware = ""
			req.OwnLine = false
			req.Answer = &workers.AnswerExecution{Label: c.Name, NoAppActions: true, Call: func(ctx context.Context, _ []byte) (*http.Response, error) {
				// Web bots receive only this message, as with an @mention.
				out := s.webBots().Send(ctx, c.ID, webbots.Message{Machine: webBotMachine(), User: s.userName(req.RequestedBy), Text: req.Prompt, ConversationID: req.ChannelID, Source: "chat"})
				if !out.OK {
					return nil, answerError("Not sent to " + c.Name + ": " + out.Detail)
				}
				if out.Reply != "" {
					return workers.TextAnswerResponse(out.Reply), nil
				}
				if out.Status == "sent" {
					return workers.TextAnswerResponse("Sent to " + c.Name + "."), nil
				}
				return nil, answerError(c.Name + " returned no reply")
			}}
			return req, true
		}
		return req, false
	}
	if *opts == nil {
		ctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
		*opts = s.answerOptions(ctx)
		cancel()
		if *opts == nil {
			*opts = []AnswerOption{}
		}
	}
	for _, o := range *opts {
		if o.ID != choice {
			continue
		}
		if o.Unavailable || o.Execution == nil || (skipBusy && o.Busy) {
			return req, false
		}
		admin, allowed := false, false
		_ = s.view(func(db *store.DB) error {
			admin = isAppAdmin(db, req.RequestedBy)
			allowed = maySpendCredits(db, req.RequestedBy)
			return nil
		})
		if (o.AdminOnly && !admin) || (o.AdultOnly && req.RequesterIsKid) || (o.Paid && !allowed) {
			return req, false
		}
		ex := *o.Execution
		if skipBusy && ex.Call == nil && engines.ProbeSlotsBusy(s.ctx, ex.Endpoint.Endpoint) {
			return req, false
		}
		req.Answer = &ex
		req.AgentSoftware = ""
		if !strings.HasPrefix(choice, "local:") {
			req.OwnLine = false
		}
		return req, true
	}
	return req, false
}

// routeBotAnswer chooses the answer target after intake. The returned fallback
// is the main choice when a per-question choice is being tried.
func (s *Server) routeBotAnswer(req workers.JobRequest, original string) (workers.JobRequest, *workers.JobRequest, string) {
	meta, ok := s.botProfiles.Get(req.AgentID)
	if !ok || (meta.AnswerWith == "" && len(meta.TaskAnswers) == 0) {
		if out, routed := s.routeHouseholdAnswer(req, original); routed {
			fallback := req
			return out, &fallback, ""
		}
		return req, nil, ""
	}
	var opts []AnswerOption
	main := req
	mainErr := ""
	if meta.AnswerWith != "" {
		var available bool
		main, available = s.resolvedAnswer(req, meta.AnswerWith, &opts, false)
		if !available {
			mainErr = "This bot's chosen answer source is unavailable. Open the bot's settings and choose another option."
		}
	}
	if len(meta.TaskAnswers) > 0 {
		class := answerClass(req.IntakeClass, original)
		if choice := meta.TaskAnswers[class]; choice != "" {
			if alt, available := s.resolvedAnswer(req, choice, &opts, true); available {
				fb := main
				if mainErr != "" {
					fb.Answer = &workers.AnswerExecution{Label: "unavailable", Call: func(context.Context, []byte) (*http.Response, error) {
						return nil, answerError(mainErr)
					}}
				}
				return alt, &fb, ""
			}
		}
	}
	// A bot's own main choice remains its primary choice; otherwise use household routing.
	if meta.AnswerWith == "" {
		if out, routed := s.routeHouseholdAnswer(req, original); routed {
			fallback := req
			return out, &fallback, ""
		}
	}
	return main, nil, mainErr
}

// dispatchBotAnswer falls back to the main choice if the per-question choice
// fails before producing any reply.
func (s *Server) dispatchBotAnswer(req workers.JobRequest, fallback *workers.JobRequest, refused string) (<-chan workers.Event, error) {
	if refused != "" {
		return workers.FailedAnswer(refused), nil
	}
	stream, err := s.adapter.Dispatch(s.ctx, req)
	if fallback == nil {
		return stream, err
	}
	if err != nil {
		return s.adapter.Dispatch(s.ctx, *fallback)
	}
	out := make(chan workers.Event, 16)
	go func() {
		defer close(out)
		send := func(e workers.Event) bool {
			select {
			case out <- e:
				return true
			case <-s.ctx.Done():
				return false
			}
		}
		var pending []workers.Event
		committed := false
		canceled := false
	loop:
		for e := range stream {
			if committed {
				if !send(e) {
					return
				}
				continue
			}
			switch {
			case e.Type == workers.EvFailed:
				pending = append(pending, e)
				break loop
			case e.Type == workers.EvCanceled:
				canceled = true
				pending = append(pending, e)
				break loop
			case e.Type == workers.EvProgress:
				if !send(e) {
					return
				}
			case e.Type == workers.EvStarted || (e.Type == workers.EvChunk && e.Phase == "error"):
				pending = append(pending, e)
			default:
				committed = true
				for _, p := range pending {
					if !send(p) {
						return
					}
				}
				pending = nil
				if !send(e) {
					return
				}
			}
		}
		if !committed && !canceled && !s.cancelRequested(req.JobID) && s.ctx.Err() == nil {
			for range stream {
			}
			next, err := s.adapter.Dispatch(s.ctx, *fallback)
			if err != nil {
				send(workers.Event{Type: workers.EvFailed, Phase: "failed", Error: "Worker refused the job: " + err.Error()})
				return
			}
			for e := range next {
				if !send(e) {
					return
				}
			}
			return
		}
		for _, p := range pending {
			if !send(p) {
				return
			}
		}
	}()
	return out, nil
}
