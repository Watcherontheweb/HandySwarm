package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/chatwire"
	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/chattools"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/refusalroute"
	"skeinworks/shim/internal/node/turn"
	"skeinworks/shim/internal/node/winsandbox"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// Chat bot tools in the real app (slice S6).

type chatToolsRuntime struct {
	loop     *chatloop.Loop
	settings *profileSettings
	leases   *turn.Table

	mu    sync.Mutex
	gates map[string]chan struct{}

	cancelMu sync.Mutex
	cancels  map[string]context.CancelFunc
}

type memLeaseStore struct{}

func (memLeaseStore) Load() (map[string]uint64, error) { return map[string]uint64{}, nil }
func (memLeaseStore) Save(map[string]uint64) error     { return nil }

// profileSettings adapts the bot profile store to chatloop.Settings. A pause
// is stored in the database, so a restart does not clear it.
type profileSettings struct {
	s *Server
}

func (p *profileSettings) ToolsEnabled(botID string) bool {
	m, ok := p.s.botProfiles.Get(botID)
	return ok && m.ToolsEnabled
}

func (p *profileSettings) Paused(botID string) bool {
	paused := false
	_ = p.s.opt.Store.View(func(db *store.DB) error {
		paused = db.ChatToolPaused(botID)
		return nil
	})
	return paused
}

func (p *profileSettings) Pause(botID string) {
	_ = p.s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolSetPaused(botID, true, time.Now().UnixMilli())
		return nil
	})
}

func (s *Server) chatTools() *chatToolsRuntime {
	s.chatToolsOnce.Do(func() {
		state := ""
		if s.opt.BotProfilesPath != "" {
			state = filepath.Dir(s.opt.BotProfilesPath)
		}
		var mgr *chattools.Manager
		if state != "" {
			mgr, _ = chattools.NewManager(state)
		}
		db := s.opt.Store
		settings := &profileSettings{s: s}
		leases, _ := turn.NewTable(memLeaseStore{})
		loop := &chatloop.Loop{
			Ask:              chatloop.NewAskBroker(),
			SignedPermission: s.chatSignedPermission,
			Exec:             &imageExec{inner: chatwire.NewExecutor(mgr, nil), s: s},
			Approvals:        unavailableApprovals{},
			Audit:            chatwire.StoreAudit{DB: db},
			Journal:          chatwire.StoreJournal{DB: db},
			Counters:         chatwire.StoreCounters{DB: db},
			Settings:         settings,
		}
		s.chatToolsRT = &chatToolsRuntime{loop: loop, settings: settings, leases: leases, gates: map[string]chan struct{}{}, cancels: map[string]context.CancelFunc{}}
		chatwire.ClearStalePending(db)
		chatloop.RecoverAfterRestart(loop.Journal, loop.Audit)
	})
	return s.chatToolsRT
}

func (s *Server) chatToolsOn(botID string) bool {
	m, ok := s.botProfiles.Get(botID)
	return ok && m.ToolsEnabled
}

// acquireConversation serializes turns in one conversation. The existing
// conversation lease table issues the lease token for the turn.
func (rt *chatToolsRuntime) acquireConversation(ctx context.Context, conv, holder string) (func(), error) {
	rt.mu.Lock()
	g, ok := rt.gates[conv]
	if !ok {
		g = make(chan struct{}, 1)
		rt.gates[conv] = g
	}
	rt.mu.Unlock()
	select {
	case g <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if _, err := rt.leases.Grant(conv, holder); err != nil {
		<-g
		return nil, err
	}
	return func() { <-g }, nil
}

func chatToolDefs() []engines.ToolDef {
	return []engines.ToolDef{
		engines.NewToolDef(chatloop.ToolReadFile, "Read a text file in your workspace folder.", json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)),
		engines.NewToolDef(chatloop.ToolListDir, "List the files in a folder in your workspace. Use this instead of a dir or ls command.", json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)),
		engines.NewToolDef(chatloop.ToolSearchFiles, "Search files in your workspace for a literal text.", json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"path":{"type":"string"}},"required":["query"]}`)),
		engines.NewToolDef(chatloop.ToolWriteFile, "Write a text file in your workspace folder. Needs approval.", json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"},"mode":{"type":"string","enum":["overwrite","append"]}},"required":["path","content"]}`)),
		engines.NewToolDef(chatloop.ToolRunCommand, "Run one program with arguments in your workspace. Never a shell string.", json.RawMessage(`{"type":"object","properties":{"argv":{"type":"array","items":{"type":"string"}},"cwd":{"type":"string"}},"required":["argv"]}`)),
		engines.NewToolDef(chatloop.ToolGenerateImage, "Make an image from a description. Needs approval. The image is shown in the chat.", json.RawMessage(`{"type":"object","properties":{"prompt":{"type":"string"},"negative_prompt":{"type":"string"},"width":{"type":"integer"},"height":{"type":"integer"},"steps":{"type":"integer"},"seed":{"type":"integer"}},"required":["prompt"]}`)),
		engines.NewToolDef(chatloop.ToolAskUser, "Ask the person a multiple-choice question and wait for their answer. Give a question and 2 to 6 options; set allow_custom to also let them type their own answer. Use this instead of listing choices in plain text when you need the person to decide.", json.RawMessage(chatloop.AskUserSchema)),
	}
}

// decorateAgent fills the chat tool fields of a bot for the screens.
func (s *Server) decorateAgent(u *model.User) {
	if u == nil || u.Agent == nil {
		return
	}
	s.applyChatContext(u)
	m, _ := s.botProfiles.Get(u.ID)
	u.Agent.ToolsEnabled = m.ToolsEnabled
	paused := false
	_ = s.opt.Store.View(func(db *store.DB) error {
		paused = db.ChatToolPaused(u.ID)
		return nil
	})
	if paused {
		u.Agent.Paused = true
		if m.ToolsEnabled {
			u.Agent.PausedReason = "tainted_blocks"
		} else {
			u.Agent.PausedReason = "manual"
		}
	}
	if !m.ToolsEnabled {
		return
	}
	if llm := s.localLLM(); llm != nil {
		if ep := llm.Endpoint(); ep.Endpoint != "" {
			u.Agent.ToolsUnsupported = s.cachedToolSupport(ep.Endpoint) == chatwire.ToolSupportNo
		}
	}
}

// cachedToolSupport remembers the /props answer for a minute.
func (s *Server) cachedToolSupport(endpoint string) string {
	s.toolSupportMu.Lock()
	defer s.toolSupportMu.Unlock()
	if s.toolSupportAt.Add(time.Minute).After(time.Now()) && s.toolSupportFor == endpoint {
		return s.toolSupport
	}
	s.toolSupport = chatwire.DetectToolSupport(context.Background(), endpoint)
	s.toolSupportAt, s.toolSupportFor = time.Now(), endpoint
	return s.toolSupport
}

func (s *Server) decorateReady(r *model.ReadyPayload) {
	if r == nil {
		return
	}
	for i := range r.Users {
		if r.Users[i].AccountType == model.Agent && r.Users[i].Agent != nil {
			ag := *r.Users[i].Agent
			r.Users[i].Agent = &ag
			s.decorateAgent(&r.Users[i])
		}
	}
}

// getToolCapabilities: GET /api/tools/capabilities
func (s *Server) getToolCapabilities(r *http.Request, me string) (any, error) {
	rt := s.chatTools()
	out := map[string]any{"workspace_files": false, "commands_available": false, "blockers": []string{}}
	if ex, ok := rt.loop.Exec.(*chatwire.Executor); ok {
		c := ex.Capabilities()
		out["workspace_files"] = c.FileTools
		out["commands_available"] = c.RunCommand
		if !c.RunCommand {
			reason := c.CommandsReason
			if reason == "" {
				reason = "sandbox_unavailable"
			}
			out["commands_reason"] = reason
		}
		if b := ex.CommandBlockers(); len(b) > 0 {
			out["blockers"] = b
			for _, x := range b {
				if x == "no_prlimit" {
					out["commands_reason"] = "resource_limits_unavailable"
				}
			}
		}
	}
	return out, nil
}

// postPause: POST /api/agents/{id}/pause. Same adult administrator or
// owner check as the tools switch and postUnpause. Work already in progress
// finishes its current step; new chat turns and scheduled tasks are held until resumed.
func (s *Server) postPause(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var out model.User
	err := s.update(me, func(t *tx) error {
		u := t.db.User(id)
		if u == nil || u.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		if !s.chatToolsWorldsAllow(t.db, me, id) {
			return fail(http.StatusForbidden, "Only an adult administrator or the bot's adult owner may pause this bot")
		}
		t.db.EnsureChatToolsTables()
		t.db.ChatToolSetPaused(id, true, time.Now().UnixMilli())
		copyU := *u
		if u.Agent != nil {
			ag := *u.Agent
			copyU.Agent = &ag
		}
		s.botProfiles.applyToUser(&copyU)
		s.decorateAgent(&copyU)
		if copyU.Agent != nil {
			copyU.Agent.Paused = true
			copyU.Agent.PausedReason = "manual"
		}
		out = copyU
		aud := map[string]bool{me: true}
		for _, g := range t.db.GuildsOf(id) {
			for _, uid := range t.db.MembersOf(g.ID) {
				aud[uid] = true
			}
		}
		t.emit("USER_UPDATE", copyU, aud)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// postUnpause: POST /api/agents/{id}/unpause. Same adult administrator or
// owner check as the tools switch.
func (s *Server) postUnpause(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var out model.User
	err := s.update(me, func(t *tx) error {
		u := t.db.User(id)
		if u == nil || u.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		if !s.chatToolsWorldsAllow(t.db, me, id) {
			return fail(http.StatusForbidden, "Only an adult administrator or the bot's adult owner may resume this bot")
		}
		t.db.EnsureChatToolsTables()
		t.db.ChatToolSetPaused(id, false, time.Now().UnixMilli())
		copyU := *u
		if u.Agent != nil {
			ag := *u.Agent
			copyU.Agent = &ag
		}
		s.botProfiles.applyToUser(&copyU)
		s.decorateAgent(&copyU)
		if copyU.Agent != nil {
			copyU.Agent.Paused = false
			copyU.Agent.PausedReason = ""
		}
		out = copyU
		aud := map[string]bool{me: true}
		for _, g := range t.db.GuildsOf(id) {
			for _, uid := range t.db.MembersOf(g.ID) {
				aud[uid] = true
			}
		}
		t.emit("USER_UPDATE", copyU, aud)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// localLLM returns the local model adapter behind the server adapter.
func (s *Server) localLLM() *workers.LLM {
	switch a := s.adapter.(type) {
	case *workers.LLM:
		return a
	case *workers.Router:
		return a.Direct()
	}
	return nil
}

// runChatToolsJob runs a tool-enabled bot's job through the turn loop.
// It returns false when the job should use the plain path instead, in
// which case nothing has been changed.
func (s *Server) runChatToolsJob(jobID string, req workers.JobRequest, refusals ...*chatRefusal) bool {
	if !s.chatToolsOn(req.AgentID) {
		return false
	}
	if req.AgentSoftware != "" && req.AgentSoftware != "direct" {
		return false
	}
	llm := s.localLLM()
	if llm == nil {
		return false
	}
	ep := llm.EndpointForModel(req.PinnedModel)
	household := req.Answer != nil && req.Answer.HouseholdRouting
	if household {
		ep = req.Answer.Endpoint
	}
	// With no local engine configured, a paired computer can still answer,
	// exactly as it does for ordinary chat; only with neither is this plain chat.
	if ep.Endpoint == "" && llm.PeerChatFallback() == nil {
		return false
	}
	// The app connects to a model server someone else started. If that
	// server says it cannot do tools, answer as plain chat.
	if chatwire.DetectToolSupport(s.ctx, ep.Endpoint) == chatwire.ToolSupportNo {
		return false
	}
	rt := s.chatTools()
	s.wrapWebBotExec(rt)
	noteWebBotTurn(req.AgentID, req.ChannelID, req.RequestedBy)

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	runCtx := context.WithValue(ctx, imageTurnKey{}, jobID)
	rt.cancelMu.Lock()
	rt.cancels[jobID] = cancel
	rt.cancelMu.Unlock()
	defer func() {
		rt.cancelMu.Lock()
		delete(rt.cancels, jobID)
		rt.cancelMu.Unlock()
	}()

	release, err := rt.acquireConversation(ctx, req.ChannelID, jobID)
	if err != nil {
		s.finishJob(jobID, model.JobCanceled, "canceled")
		return true
	}
	defer release()

	_ = s.update(req.AgentID, func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		t.transition(j, model.JobRunning, "dispatched to chat tools")
		j.Adapter, j.Phase = "chat-tools", "starting"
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

	var worlds []guardrails.World
	agents := map[string]bool{}
	_ = s.view(func(db *store.DB) error {
		if c := db.Channel(req.ChannelID); c != nil {
			worlds = worldsFor(db, c, req.RequestedBy, req.AgentID)
		}
		return nil
	})
	rows := s.collectChannelMessages(ctx, req.ChannelID, req.RequestedBy)
	if n := len(rows); n > 0 && rows[n-1].AuthorID == req.RequestedBy && (strings.TrimSpace(rows[n-1].Content) == strings.TrimSpace(req.Prompt) || s.intakeRewrote(jobID, rows[n-1].Content)) {
		rows = rows[:n-1]
	}
	if len(rows) > 20 {
		rows = rows[len(rows)-20:]
	}
	// Keep the tool bot's conversation inside the real context window of its model.
	rows = s.fitToolRows(req, rows)
	_ = s.view(func(db *store.DB) error {
		for _, r := range rows {
			if u := db.User(r.AuthorID); u != nil && u.AccountType == model.Agent {
				agents[r.AuthorID] = true
			}
		}
		return nil
	})
	sys := "You are a helpful bot. You have workspace tools: list_dir, read_file, search_files, write_file, run_command and generate_image. When the person asks you to make, draw or generate a picture or image, call generate_image. When the person asks about files in your folder, call these tools instead of saying you cannot. Use list_dir to list folders. Always use paths relative to your folder, such as notes.txt or . , never paths starting with a slash."
	if runtime.GOOS == "windows" {
		sys += " " + chatwire.ListingHint
		for _, lim := range winsandbox.CommandLimits() {
			sys += " " + lim.Reason
		}
	}
	if d := strings.TrimSpace(req.Directives); d != "" {
		sys += "\n" + d
	}
	if sf := strings.TrimSpace(req.SoulFile); sf != "" {
		sys += "\n\nPersonality & Soul File:\n" + sf
	}
	if req.RequesterIsKid {
		sys += "\n\n" + workers.KidSafetyPrompt()
	}
	if names := s.webBots().Names(); len(names) > 0 {
		sys += " You can send a message to these saved web bots with the send_to_webbot tool (it asks the person for approval first): " + strings.Join(names, ", ") + "."
	}
	msgs := []chatloop.Message{{Role: "system", Content: sys}}
	earlierReal := len(req.HistorySnippets) > 0
	for _, r := range rows {
		for _, tc := range r.ToolCalls {
			if tc.Status == "finished" || tc.Status == "ok" || (tc.Status == "failed" && tc.Result != "") {
				earlierReal = true
			}
		}
	}
	for _, r := range rows {
		m := chatloop.Message{Role: "user", Content: r.Content, AuthorID: r.AuthorID}
		switch {
		case r.AuthorID == req.AgentID:
			m.Role = "assistant"
		case agents[r.AuthorID]:
			m.Source, m.AuthorIsAgent = chatloop.SourceOtherAgent, true
		case r.AuthorID != req.RequestedBy:
			m.Source = chatloop.SourceOtherHuman
		}
		msgs = append(msgs, m)
	}
	if rs := strings.TrimSpace(req.ReactionSignals); rs != "" {
		msgs = append(msgs, chatloop.Message{Role: "user", Content: "Reactions people left on your messages (short signals; respond to them naturally):\n" + rs, Source: chatloop.SourceOtherHuman})
	}
	if len(req.HistorySnippets) > 0 {
		var b strings.Builder
		b.WriteString("Relevant excerpts from earlier chats (use only if helpful to answer the question):\n")
		for _, sn := range req.HistorySnippets {
			content := strings.TrimSpace(sn.Content)
			if len(content) > 300 {
				content = content[:300] + "..."
			}
			fmt.Fprintf(&b, "- [%s] %s: %s\n", sn.CreatedAt, sn.Author, content)
		}
		// Excerpts can be written by other people, so they count as outside text.
		msgs = append(msgs, chatloop.Message{Role: "user", Content: b.String(), Source: chatloop.SourceOtherHuman})
	}
	msgs = append(msgs, chatloop.Message{Role: "user", Content: req.Prompt, AuthorID: req.RequestedBy})

	modelID := req.PinnedModel
	if household && req.Answer.Model != "" {
		modelID = req.Answer.Model
	}
	if modelID == "" || modelID == "auto" {
		if models, err := engines.ListModelsPrefixWithKey(ctx, ep.Endpoint, ep.Prefix, ep.APIKey, 4*time.Second); err == nil && len(models) > 0 {
			modelID = models[0]
		}
	}

	var peer chatwire.PeerChat
	if llm := s.localLLM(); llm != nil {
		peer = llm.PeerChatFallback()
	}
	rt.loop.SetTurnDeps(s.chatApprovals(), s.chatToolProgress, chatwire.RoutedModel{Local: chatwire.EngineModel{Endpoint: ep.Endpoint, Prefix: ep.Prefix, APIKey: ep.APIKey, Temperature: req.Temperature, Sampling: req.Sampling}, Peer: peer})
	res, err := rt.loop.RunTurn(runCtx, chatloop.TurnInput{
		TurnID: jobID, ConversationID: req.ChannelID, BotID: req.AgentID, RequesterID: req.RequestedBy, TriggeredBy: req.RequestedBy,
		BotDisplayName:        s.botDisplayName(req.AgentID),
		EarlierRealToolResult: earlierReal,
		Model:                 modelID, Messages: msgs, Tools: append(chatToolDefs(), webBotToolDefs()...), Worlds: worlds, WorkspaceTrusted: true,
	})
	if s.cancelRequested(jobID) {
		res.Canceled = true
	}
	if len(refusals) > 0 && refusals[0] != nil && err == nil && !res.Canceled && !res.Paused && !res.Interrupted && len(res.Calls) == 0 {
		p := refusals[0]
		if p.chunk.CurrentModel == "" || p.chunk.CurrentModel == "auto" {
			p.chunk.CurrentModel = modelID
		}
		if d := refusalroute.DecideFallback(p.cfg, p.chunk, res.Text, false, p.rank); d.RouteToSlot {
			if next, label, ok := s.refusalTarget(p); ok {
				if events, good := s.runRefusalFallback(p, d, next, label, false); good && !refusalCanceled(s, p) {
					var b strings.Builder
					for _, e := range events {
						if e.Type == workers.EvChunk {
							b.WriteString(e.Text)
						}
					}
					res.Text = b.String()
					modelID = label
				}
			}
		}
	}
	s.chatToolsFinish(jobID, modelID, res, err)
	return true
}

func (s *Server) cancelChatToolsJob(jobID string) {
	if s.chatToolsRT == nil {
		return
	}
	rt := s.chatToolsRT
	rt.cancelMu.Lock()
	c := rt.cancels[jobID]
	rt.cancelMu.Unlock()
	if c != nil {
		c()
	}
}

func (s *Server) chatToolsFinish(jobID, modelID string, res chatloop.TurnResult, err error) {
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || model.JobTerminal(j.Status) {
			return nil
		}
		m := t.db.Message(j.ChannelID, j.MessageID)
		c := t.db.Channel(j.ChannelID)
		if m == nil || c == nil {
			return nil
		}
		if modelID != "" {
			m.Model = modelID
		}
		reqName := ""
		if u := t.db.User(j.RequestedBy); u != nil {
			reqName = u.DisplayName
		}
		for _, cr := range res.Calls {
			tc := chatToolCallOf(cr, j, reqName)
			m.ToolCalls = upsertToolCall(m.ToolCalls, tc)
			j.ToolCalls = upsertToolCall(j.ToolCalls, tc)
		}
		if res.ToolsUnsupported {
			m.ToolsUnsupported = true
		}
		m.Content = res.Text
		if res.Notice != "" && !strings.Contains(m.Content, res.Notice) {
			m.Content = strings.TrimSpace(m.Content + "\n\n_(" + res.Notice + ")_")
		}
		ev := workers.Event{Type: workers.EvDone}
		switch {
		case res.Canceled:
			ev.Type = workers.EvCanceled
		case err != nil:
			ev = workers.Event{Type: workers.EvFailed, Error: err.Error()}
		}
		s.applyTerminal(t, j, m, ev)
		if imgs := s.takeGeneratedImages(j.AgentID); len(imgs) > 0 {
			s.attachGeneratedImages(t, j.ChannelID, m.ID, j.AgentID, imgs)
			row := messageRow{ID: m.ID, ChannelID: m.ChannelID, AuthorID: m.AuthorID, Content: m.Content, CreatedAt: m.CreatedAt, Model: m.Model, ToolCalls: m.ToolCalls, JobID: m.JobID}
			row.Attachments = t.db.AttachmentsOf(j.ChannelID)[m.ID]
			for k := range row.Attachments {
				row.Attachments[k].URL = "/api/attachments/" + row.Attachments[k].ID
			}
			t.emit("MESSAGE_UPDATE", row, audChannel(t.db, c))
		}
		t.emit("CHAT_TOOL_TURN", map[string]any{
			"job_id": jobID, "channel_id": j.ChannelID, "message_id": m.ID, "bot_id": j.AgentID,
			"calls": res.Calls, "paused": res.Paused, "tools_unsupported": res.ToolsUnsupported, "notice": res.Notice,
		}, audChannel(t.db, c))
		return nil
	})
}

// ---------------------------------------------------------------- settings routes

type chatToolsSettings struct {
	BotID          string `json:"bot_id"`
	ToolsEnabled   bool   `json:"tools_enabled"`
	Paused         bool   `json:"paused"`
	CanChange      bool   `json:"can_change"`
	Commands       bool   `json:"commands_available"`
	CommandsReason string `json:"commands_reason,omitempty"`
	Platform       string `json:"platform"`
	ToolSupport    string `json:"tool_support"`
	ApprovalsReady bool   `json:"approvals_ready"`
}

func (s *Server) chatToolsWorldsAllow(db *store.DB, me, botID string) bool {
	for _, g := range db.SharedGuildIDs(me, botID) {
		if w := db.World(g); w != nil && chatloop.CanChangeTools(*w, me, botID) {
			return true
		}
	}
	// The bot's owner may also be allowed in a workspace the bot belongs to.
	if u := db.User(botID); u != nil && u.OwnerID != nil && *u.OwnerID == me {
		for _, g := range db.GuildsOf(botID) {
			if w := db.World(g.ID); w != nil && chatloop.CanChangeTools(*w, me, botID) {
				return true
			}
		}
	}
	return false
}

func (s *Server) chatToolsState(me, botID string) (chatToolsSettings, error) {
	var out chatToolsSettings
	err := s.view(func(db *store.DB) error {
		u := db.User(botID)
		if u == nil || u.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		out.CanChange = s.chatToolsWorldsAllow(db, me, botID)
		return nil
	})
	if err != nil {
		return out, err
	}
	rt := s.chatTools()
	m, _ := s.botProfiles.Get(botID)
	out.BotID, out.ToolsEnabled = botID, m.ToolsEnabled
	out.Paused = rt.settings.Paused(botID)
	if ex, ok := rt.loop.Exec.(*chatwire.Executor); ok {
		c := ex.Capabilities()
		out.Commands, out.CommandsReason, out.Platform = c.RunCommand, c.CommandsReason, c.Platform
	}
	out.ToolSupport = chatwire.ToolSupportUnknown
	if llm := s.localLLM(); llm != nil {
		if ep := llm.Endpoint(); ep.Endpoint != "" {
			out.ToolSupport = chatwire.DetectToolSupport(context.Background(), ep.Endpoint)
		}
	}
	return out, nil
}

// getChatTools: GET /api/agents/{id}/tools
func (s *Server) getChatTools(r *http.Request, me string) (any, error) {
	return s.chatToolsState(me, r.PathValue("id"))
}

// putChatTools: PUT /api/agents/{id}/tools {"tools_enabled": bool}
// Only an adult administrator, workspace owner or the bot's adult owner.
func (s *Server) putChatTools(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var body struct {
		ToolsEnabled *bool `json:"tools_enabled"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.ToolsEnabled == nil {
		return nil, fail(http.StatusBadRequest, "tools_enabled is required")
	}
	allowed := false
	err := s.view(func(db *store.DB) error {
		u := db.User(id)
		if u == nil || u.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		allowed = s.chatToolsWorldsAllow(db, me, id)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fail(http.StatusForbidden, "Only an adult administrator or the bot's adult owner may change workspace tools")
	}
	meta, _ := s.botProfiles.Get(id)
	meta.ToolsEnabled = *body.ToolsEnabled
	if err := s.botProfiles.Set(id, meta); err != nil {
		return nil, botProfileSaveFailed()
	}
	_ = s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		return nil
	})
	return s.chatToolsState(me, id)
}

var _ = errors.New

// chatToolCallOf maps a loop call record onto the card shape the screens use.
func chatToolCallOf(cr chatloop.CallRecord, j *model.Job, requesterName string) model.ToolCall {
	status := cr.Status
	switch cr.Status {
	case "ok":
		status = "finished"
	case "error":
		status = "failed"
	case "interrupted":
		status = "cancelled"
	}
	if cr.Reason == "approval_expired" || cr.Reason == chatloop.CodeExpired {
		status = "expired"
	}
	tc := model.ToolCall{ID: cr.ID, Name: cr.Tool, Args: cr.Arguments, Status: status, Detail: cr.Reason,
		RequesterID: j.RequestedBy, RequesterName: requesterName, AgentID: j.AgentID, JobID: j.ID,
		ForMinor: cr.Minor, OutsideInfluence: cr.Tainted, ProposalID: cr.ProposalID}
	if cr.Minor {
		tc.GuardianID = cr.ApproverID
	}
	tc.ActionPreview = actionPreview(cr.Tool, cr.Arguments)
	tc.Result = cr.Result
	return tc
}

func actionPreview(tool, args string) string {
	var a struct {
		Path    string   `json:"path"`
		Content string   `json:"content"`
		Mode    string   `json:"mode"`
		Query   string   `json:"query"`
		Argv    []string `json:"argv"`
		Cwd     string   `json:"cwd"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	switch tool {
	case chatloop.ToolWriteFile:
		verb := "Save"
		if a.Mode == "append" {
			verb = "Add to the end of"
		}
		return fmt.Sprintf("%s %s (%d bytes) inside this bot's workspace folder.", verb, a.Path, len(a.Content))
	case chatloop.ToolRunCommand:
		return "Run " + strings.Join(a.Argv, " ") + " inside this bot's workspace folder."
	case chatloop.ToolReadFile:
		return "Read " + a.Path + " in this bot's workspace folder."
	case chatloop.ToolListDir:
		p := a.Path
		if p == "" {
			p = "."
		}
		return "List folder " + p + " in this bot's workspace folder."
	case chatloop.ToolSearchFiles:
		return "Search this bot's workspace folder for " + a.Query + "."
	}
	return ""
}

// cancelOpenToolCalls moves a job's open tool calls to cancelled and tells
// the screens through JOB_UPDATE and MESSAGE_UPDATE.
func cancelOpenToolCalls(t *tx, j *model.Job) {
	open := func(st string) bool { return st == "running" || st == "waiting" }
	for k := range j.ToolCalls {
		if open(j.ToolCalls[k].Status) {
			j.ToolCalls[k].Status = "cancelled"
		}
	}
	c := t.db.Channel(j.ChannelID)
	if m := t.db.Message(j.ChannelID, j.MessageID); m != nil && c != nil {
		for k := range m.ToolCalls {
			if open(m.ToolCalls[k].Status) {
				m.ToolCalls[k].Status = "cancelled"
			}
		}
		t.emit("MESSAGE_UPDATE", snapshot(m), audChannel(t.db, c))
	}
	t.emitJob(j)
}

// chatToolProgress keeps the live card for one call on the job and its
// message, and tells open screens through JOB_UPDATE and MESSAGE_UPDATE.
func (s *Server) chatToolProgress(in chatloop.TurnInput, rec chatloop.CallRecord) {
	_ = s.update("", func(t *tx) error {
		j := t.db.Job(in.TurnID)
		if j == nil || model.JobTerminal(j.Status) {
			return nil
		}
		c := t.db.Channel(j.ChannelID)
		if c == nil {
			return nil
		}
		reqName := ""
		if u := t.db.User(j.RequestedBy); u != nil {
			reqName = u.DisplayName
		}
		tc := chatToolCallOf(rec, j, reqName)
		upsert := func(list []model.ToolCall) []model.ToolCall {
			for k := range list {
				if list[k].ID == tc.ID {
					if tc.ProposalID == "" {
						tc.ProposalID = list[k].ProposalID
					}
					list[k] = tc
					return list
				}
			}
			return append(list, tc)
		}
		j.ToolCalls = upsert(j.ToolCalls)
		if m := t.db.Message(j.ChannelID, j.MessageID); m != nil {
			m.ToolCalls = upsert(m.ToolCalls)
			t.emit("MESSAGE_UPDATE", snapshot(m), audChannel(t.db, c))
		}
		t.emitJob(j)
		return nil
	})
}

func upsertToolCall(list []model.ToolCall, tc model.ToolCall) []model.ToolCall {
	for k := range list {
		if list[k].ID == tc.ID {
			if tc.ProposalID == "" {
				tc.ProposalID = list[k].ProposalID
			}
			list[k] = tc
			return list
		}
	}
	return append(list, tc)
}

// botDisplayName returns a bot's display name, or "" when unknown.
func (s *Server) botDisplayName(botID string) string {
	name := ""
	_ = s.view(func(db *store.DB) error {
		if u := db.User(botID); u != nil {
			name = u.DisplayName
		}
		return nil
	})
	return name
}
