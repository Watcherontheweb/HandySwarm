package server

import (
	"regexp"
	"strings"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// Scripted agent speech that is not an invocation: the greeting when a new agent chat opens, and the -demo
// cross-talk replay. Real answers are jobs (jobs.go): planned, checked by the guardrails, run by the worker adapter.

var tokenRE = regexp.MustCompile(`\s+|\S+`)

func (s *Server) sleep(ms int) bool {
	d := time.Duration(float64(ms)*s.opt.AgentDelay) * time.Millisecond
	select {
	case <-s.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// agentSay streams one agent message in the background. done (if any) is closed when it finishes.
func (s *Server) agentSay(channelID, agentID, text string, tools []model.ToolCall, delayMs int) <-chan struct{} {
	done := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(done)
		s.agentSaySync(channelID, agentID, text, tools, delayMs)
	}()
	return done
}

func (s *Server) agentSaySync(channelID, agentID, text string, tools []model.ToolCall, delayMs int) {
	if s.ctx.Err() != nil {
		return
	}
	var msg *model.Message
	_ = s.update(agentID, func(t *tx) error {
		c := t.db.Channel(channelID)
		if c == nil {
			return nil
		}
		t.emit("TYPING_START", map[string]string{"channel_id": channelID, "user_id": agentID}, audChannel(t.db, c))
		return nil
	})
	if !s.sleep(delayMs) {
		return
	}
	_ = s.update(agentID, func(t *tx) error {
		c := t.db.Channel(channelID)
		if c == nil {
			return nil
		}
		msg = &model.Message{ID: t.db.ID("m"), ChannelID: channelID, AuthorID: agentID, CreatedAt: t.db.NowISO(), Streaming: true}
		for _, tc := range tools {
			msg.ToolCalls = append(msg.ToolCalls, model.ToolCall{ID: t.db.ID("tc"), Name: tc.Name, Args: tc.Args, Status: "running"})
		}
		t.db.AddMessage(msg)
		t.emit("MESSAGE_CREATE", *msg, audChannel(t.db, c))
		return nil
	})
	if msg == nil {
		return
	}
	words := tokenRE.FindAllString(text, -1)
	if !s.sleep(120) {
		return
	}
	for i := 0; ; {
		i = min(len(words), i+3)
		finished := i >= len(words)
		_ = s.update(agentID, func(t *tx) error {
			content := strings.Join(words[:i], "")
			msg.Content = content
			if stored := t.db.Message(channelID, msg.ID); stored != nil {
				stored.Content = content
				if finished {
					stored.Streaming = false
				}
			}
			if finished {
				msg.Streaming = false
				for k := range msg.ToolCalls {
					msg.ToolCalls[k].Status, msg.ToolCalls[k].Result, msg.ToolCalls[k].DurationMS = tools[k].Status, tools[k].Result, tools[k].DurationMS
				}
			}
			snap := *msg
			snap.ToolCalls = append([]model.ToolCall(nil), msg.ToolCalls...)
			t.emit("MESSAGE_UPDATE", snap, audChannel(t.db, t.db.Channel(channelID)))
			return nil
		})
		if finished || !s.sleep(45) {
			return
		}
	}
}

// maybeAgentsRespond: agents answer DMs, and @mentions in rooms they belong to. Each answer is a job that goes
// through the guardrails and the worker adapter (jobs.go); nothing here talks to a worker directly.
func (s *Server) maybeAgentsRespond(ch model.Channel, msg model.Message) {
	if !s.opt.AgentReplies {
		return
	}
	s.healOwnedAgentMembership(ch, msg)
	var agents []string
	var explain []string // bots mentioned in a room whose workspace they are not in
	var refused []string // bots a chat-only person mentioned but is not permitted to talk with
	_ = s.view(func(db *store.DB) error {
		if a := db.User(msg.AuthorID); a == nil || a.AccountType != model.Human {
			return nil
		}
		if ch.Kind == "dm" {
			for _, u := range ch.Recipients {
				if x := db.User(u); x != nil && x.AccountType == model.Agent {
					agents = append(agents, x.ID)
				}
			}
		} else if ch.GuildID != nil {
			limited := chatOnly(db, msg.AuthorID)
			for _, uid := range db.MembersOf(*ch.GuildID) {
				if x := db.User(uid); x.AccountType == model.Agent && strings.Contains(msg.Content, "@"+x.DisplayName) {
					if limited && !botAllowedForChatOnly(db, x.ID, msg.AuthorID) {
						refused = append(refused, x.ID)
						continue
					}
					agents = append(agents, x.ID)
				}
			}
			// A mentioned bot that is not in this room's workspace used to be ignored silently. Say why instead.
			inRoom := map[string]bool{}
			for _, id := range agents {
				inRoom[id] = true
			}
			for id, x := range db.AllUsers() {
				if x.AccountType == model.Agent && !inRoom[id] && mentionsName(msg.Content, x.DisplayName) &&
					!(limited && !botAllowedForChatOnly(db, id, msg.AuthorID)) {
					explain = append(explain, id)
				}
			}
		}
		return nil
	})
	for _, a := range explain {
		s.explainMissingAgent(ch, a)
	}
	for _, a := range refused {
		s.explainUnpermittedAgent(ch, a)
	}
	kind := map[bool]string{true: "dm", false: "mention"}[ch.Kind == "dm"]
	for _, a := range agents {
		if _, err := s.dispatch(invocation{requester: msg.AuthorID, agentID: a, channelID: ch.ID, prompt: msg.Content, kind: kind, sourceMsg: msg.ID}); err != nil {
			s.opt.Logf("dispatch to %s: %v", a, err)
		}
	}
}

// crossTalk is the mock gateway's scripted demo in #m6-gui-spike, played once per server run when Demo is on.
func (s *Server) crossTalk() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if !s.sleep(1500) {
			return
		}
		const room = "c-m6-spike"
		s.agentSaySync(room, "a-coordinator", "@Coder One where are we on the member-list split for the spike?", nil, 400)
		s.agentSaySync(room, "a-coder-1", "Done in the mock: `account_type` is fixed on every user, and the list renders **Humans** and **Agents** as separate sections with a divider. Type-check is green.",
			[]model.ToolCall{{Name: "run_tests", Args: "npm run typecheck && npm run build", Status: "ok", Result: "tsc --strict: 0 errors · vite build: ok", DurationMS: 5200}}, 600)
		s.agentSaySync(room, "a-checker", "Checked the diff. No `dangerouslySetInnerHTML` outside highlight.js output, no third-party URLs. Passing it to Aide.",
			[]model.ToolCall{{Name: "review_diff", Args: "spike/member-list", Status: "ok", Result: "0 findings", DurationMS: 900}}, 500)
		s.agentSaySync(room, "a-aide", "Approved. Owner, the roles editor is next: templates and guardrails are ready for you to try.", nil, 500)
	}()
}

// mentionsName reports whether content contains @Name as a whole mention (not @NameExtra).
func mentionsName(content, name string) bool {
	if name == "" {
		return false
	}
	needle := "@" + name
	for i := 0; ; {
		j := strings.Index(content[i:], needle)
		if j < 0 {
			return false
		}
		end := i + j + len(needle)
		if end >= len(content) || !isNameChar(content[end]) {
			return true
		}
		i = i + j + 1
	}
}

func isNameChar(b byte) bool {
	return b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// explainMissingAgent posts a short note in the room, as the mentioned bot, saying it is not in this workspace.
func (s *Server) explainMissingAgent(ch model.Channel, agentID string) {
	_ = s.update(agentID, func(t *tx) error {
		a := t.db.User(agentID)
		c := t.db.Channel(ch.ID)
		if a == nil || c == nil {
			return nil
		}
		where := "this workspace"
		if c.GuildID != nil {
			if g := t.db.Guild(*c.GuildID); g != nil {
				where = g.Name
			}
		}
		t.agentPost(c, a.ID, a.DisplayName+" is not in "+where+" yet, so it cannot answer here. Its owner can add it from "+where+"'s settings, under Members & roles.", nil, "", "", "")
		return nil
	})
}

// healOwnedAgentMembership: a bot its owner talks to (its DM, or an @mention in a room) that is in none of the
// owner's workspaces is added to them, so bots made before this rule can answer their owner. If the owner has no
// workspace at all, none is created: the owner and the bot still talk in their direct chat. Only the bot's own owner triggers this.
func (s *Server) healOwnedAgentMembership(ch model.Channel, msg model.Message) {
	_ = s.update(msg.AuthorID, func(t *tx) error {
		me := t.db.User(msg.AuthorID)
		if me == nil || me.AccountType != model.Human {
			return nil
		}
		var targets []string
		for id, u := range t.db.AllUsers() {
			if u.AccountType != model.Agent || u.OwnerID == nil || *u.OwnerID != me.ID {
				continue
			}
			if ch.Kind == "dm" {
				for _, r := range ch.Recipients {
					if r == id {
						targets = append(targets, id)
					}
				}
			} else if mentionsName(msg.Content, u.DisplayName) {
				targets = append(targets, id)
			}
		}
		for _, id := range targets {
			if len(t.db.SharedGuildIDs(me.ID, id)) > 0 {
				continue
			}
			mine := t.db.GuildsOf(me.ID)
			for _, g := range mine {
				t.addOwnedAgents(g.ID, me.ID)
			}
		}
		return nil
	})
}

// explainUnpermittedAgent posts a short note in the room, as the mentioned bot, when a chat-only person mentions a
// bot an administrator did not permit them to talk with.
func (s *Server) explainUnpermittedAgent(ch model.Channel, agentID string) {
	_ = s.update(agentID, func(t *tx) error {
		a := t.db.User(agentID)
		c := t.db.Channel(ch.ID)
		if a == nil || c == nil {
			return nil
		}
		t.agentPost(c, a.ID, "You are not permitted to talk with "+a.DisplayName+". An administrator can allow it in this workspace's settings, under Chat access.", nil, "", "", "")
		return nil
	})
}
