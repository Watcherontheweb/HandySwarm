package server

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// BotThreadSummary describes one past or active chat thread with a Bot.
type BotThreadSummary struct {
	ChannelID     string `json:"channel_id"`
	Title         string `json:"title"`
	MessageCount  int    `json:"message_count"`
	LastMessageAt string `json:"last_message_at"`
	Preview       string `json:"preview"`
}

// BotHistoryMatch is one matching message from a Bot's past threads.
type BotHistoryMatch struct {
	ChannelID  string `json:"channel_id"`
	MessageID  string `json:"message_id"`
	AuthorID   string `json:"author_id"`
	AuthorName string `json:"author_name"`
	Content    string `json:"content"`
	CreatedAt  string `json:"created_at"`
}

// BotHistoryResponse is returned by GET /api/bots/{id}/history.
type BotHistoryResponse struct {
	BotID   string             `json:"bot_id"`
	Query   string             `json:"query,omitempty"`
	Threads []BotThreadSummary `json:"threads"`
	Matches []BotHistoryMatch  `json:"matches"`
}

// patchAgent lets an adult rename a Bot, update its role/persona, or switch its model binding
// (Dynamic Swarm Routing "auto" vs a specific pinned model ID).
func (s *Server) patchAgent(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	var body struct {
		DisplayName   *string     `json:"display_name"`
		Title         *string     `json:"title"`
		Model         *string     `json:"model"`
		AvatarColor   *string     `json:"avatar_color"`
		AvatarIcon    *string     `json:"avatar_icon"`
		Directives    *string     `json:"directives"`
		SoulFile      *string     `json:"soul_file"`
		Voice         *string     `json:"voice"`
		ApprovalLevel *string     `json:"approval_level"`
		Archived      *bool       `json:"archived"`
		AgentSoftware *string     `json:"agent_software"`
		OwnLine       *bool       `json:"own_line"`
		ToolsEnabled  *bool       `json:"tools_enabled"`
		Answers       *BotAnswers `json:"answers"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	newAgent := ""
	if body.AgentSoftware != nil {
		a, ok := workers.NormalizeAgent(*body.AgentSoftware)
		if !ok {
			return nil, fail(http.StatusBadRequest, "Unknown agent choice. Pick the local model, Hermes, OpenCode or OpenClaw.")
		}
		newAgent = a
	}
	var updated model.User
	err := s.update(me, func(t *tx) error {
		actor := t.db.User(me)
		if actor == nil || actor.AccountType != model.Human || actor.IsMinor {
			return fail(http.StatusForbidden, "Only adult members can edit bots")
		}
		u := t.db.User(id)
		if u == nil || u.AccountType != model.Agent || s.botProfiles.isDeleted(id) {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		if body.DisplayName != nil {
			name := strings.TrimSpace(*body.DisplayName)
			if name == "" || len(name) > 40 {
				return fail(http.StatusBadRequest, "Bot name must be 1-40 characters")
			}
			u.DisplayName = name
		}
		if body.AvatarColor != nil {
			c := strings.TrimSpace(*body.AvatarColor)
			if len(c) >= 4 && len(c) <= 16 && strings.HasPrefix(c, "#") {
				u.AvatarColor = c
			}
		}
		if u.Agent == nil {
			u.Agent = &model.AgentInfo{Title: "Personal Assistant", Model: "auto", Host: "local-node", ContextWindow: 32768, OutputReservation: 4096}
		}
		if body.Title != nil {
			title := strings.TrimSpace(*body.Title)
			if len(title) > 60 {
				title = title[:60]
			}
			if title != "" {
				u.Agent.Title = title
			}
		}
		if body.Model != nil {
			m := strings.TrimSpace(*body.Model)
			if m == "" {
				m = "auto"
			}
			if len(m) > 120 {
				m = m[:120]
			}
			u.Agent.Model = m
		}
		meta, _ := s.botProfiles.Get(id)
		if body.Directives != nil {
			d := strings.TrimSpace(*body.Directives)
			if len(d) > 4000 {
				d = d[:4000]
			}
			meta.Directives = d
		}
		if body.SoulFile != nil {
			sf := strings.TrimSpace(*body.SoulFile)
			if len(sf) > 8000 {
				sf = sf[:8000]
			}
			meta.SoulFile = sf
		}
		if body.Voice != nil {
			v := strings.TrimSpace(*body.Voice)
			if len(v) > 1024 {
				v = v[:1024]
			}
			meta.Voice = v
		}
		if body.AvatarIcon != nil {
			ic := strings.TrimSpace(*body.AvatarIcon)
			if len(ic) > 32 {
				ic = ic[:32]
			}
			meta.AvatarIcon = ic
		}
		if body.ApprovalLevel != nil {
			al := strings.TrimSpace(*body.ApprovalLevel)
			if al == "ask" || al == "auto-safe" || al == "strict" || al == "" {
				meta.ApprovalLevel = al
			}
		}
		if body.Archived != nil {
			meta.Archived = *body.Archived
		}
		if body.AgentSoftware != nil {
			meta.AgentSoftware = newAgent
			if !ownLineAllowed(newAgent) && (body.OwnLine == nil || !*body.OwnLine) {
				meta.OwnLine = false // switching to an agent that can't use a reserved line quietly gives the line back
			}
		}
		if body.OwnLine != nil {
			meta.OwnLine = *body.OwnLine
		}
		if body.Answers != nil {
			if err := s.saveBotAnswers(t, me, &meta, body.Answers); err != nil {
				return err
			}
		} else if body.AgentSoftware != nil && newAgent != "" {
			meta.AnswerWith = ""
		}
		if body.ToolsEnabled != nil && *body.ToolsEnabled != meta.ToolsEnabled {
			if !s.chatToolsWorldsAllow(t.db, me, id) {
				return fail(http.StatusForbidden, "Only an adult administrator or the bot's adult owner may change workspace tools")
			}
			meta.ToolsEnabled = *body.ToolsEnabled
		}
		if meta.OwnLine && !ownLineAllowed(meta.AgentSoftware) {
			return fail(http.StatusBadRequest, ownLineRefusal)
		}
		if err := s.botProfiles.Set(id, meta); err != nil {
			return botProfileSaveFailed()
		}
		t.db.AddUser(u)
		uOut := *u
		ag := *u.Agent
		uOut.Agent = &ag
		s.botProfiles.applyToUser(&uOut)
		s.decorateAgent(&uOut)
		aud := map[string]bool{me: true}
		for _, g := range t.db.GuildsOf(me) {
			for _, uid := range t.db.MembersOf(g.ID) {
				aud[uid] = true
			}
		}
		t.emit("USER_UPDATE", uOut, aud)
		updated = uOut
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// deleteAgent soft-deletes a Bot so it disappears from active and archived lists
// while preserving historical audit/message foreign-key integrity.
func (s *Server) deleteAgent(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	err := s.update(me, func(t *tx) error {
		actor := t.db.User(me)
		if actor == nil || actor.AccountType != model.Human || actor.IsMinor {
			return fail(http.StatusForbidden, "Only adult members can delete bots")
		}
		u := t.db.User(id)
		if u == nil || u.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		meta, _ := s.botProfiles.Get(id)
		meta.Archived = true
		meta.Deleted = true
		if err := s.botProfiles.Set(id, meta); err != nil {
			return botProfileSaveFailed()
		}
		aud := map[string]bool{me: true}
		for _, g := range t.db.GuildsOf(me) {
			for _, uid := range t.db.MembersOf(g.ID) {
				aud[uid] = true
			}
		}
		t.emit("USER_DELETE", map[string]string{"id": id}, aud)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"deleted": true, "id": id}, nil
}

// collectChannelMessages merges node conversation-log messages and stored bot replies for a channel,
// deduplicated by ID and sorted chronologically.
func (s *Server) collectChannelMessages(ctx context.Context, channelID, me string) []messageRow {
	seen := map[string]bool{}
	var out []messageRow
	if src, ok := setBFor(s); ok && src.node != nil {
		if msgs, err := src.node.Messages(ctx, channelID, 0); err == nil {
			for _, m := range msgs {
				row := nodeRow(m, channelID, me)
				if !seen[row.ID] {
					seen[row.ID] = true
					out = append(out, row)
				}
			}
		}
	}
	_ = s.view(func(db *store.DB) error {
		for _, m := range db.Messages(channelID) {
			if seen[m.ID] || strings.TrimSpace(m.Content) == "" {
				continue
			}
			author := db.User(m.AuthorID)
			if author == nil || author.AccountType != model.Agent {
				continue
			}
			mdl := m.Model
			if mdl == "" && m.JobID != "" {
				if j := db.Job(m.JobID); j != nil && j.Worker != "" {
					mdl = j.Worker
				}
			}
			seen[m.ID] = true
			out = append(out, messageRow{
				ID:        m.ID,
				ChannelID: m.ChannelID,
				AuthorID:  m.AuthorID,
				Content:   m.Content,
				CreatedAt: m.CreatedAt,
				Model:     mdl,
			})
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		return parseISO(out[i].CreatedAt).Before(parseISO(out[j].CreatedAt))
	})
	return out
}

func parseISO(ts string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02T15:04:05.000Z", ts); err == nil {
		return t
	}
	return time.Time{}
}

// buildThreadHistory returns recent turns for the active channel (excluding the latest duplicate prompt).
func (s *Server) buildThreadHistory(ctx context.Context, channelID, requesterID, botID, currentPrompt string) []workers.ChatMessage {
	rows := s.collectChannelMessages(ctx, channelID, requesterID)
	if len(rows) == 0 {
		return nil
	}
	// Drop the trailing user message if it matches the prompt we are about to send.
	last := rows[len(rows)-1]
	if last.AuthorID == requesterID && strings.TrimSpace(last.Content) == strings.TrimSpace(currentPrompt) {
		rows = rows[:len(rows)-1]
	}
	if len(rows) > 20 {
		rows = rows[len(rows)-20:]
	}
	out := make([]workers.ChatMessage, 0, len(rows))
	for _, r := range rows {
		role := "user"
		if r.AuthorID == botID {
			role = "assistant"
		}
		out = append(out, workers.ChatMessage{Role: role, Content: r.Content})
	}
	return out
}

var historyStopWords = map[string]bool{
	"the": true, "and": true, "for": true, "that": true, "with": true, "this": true, "from": true,
	"have": true, "what": true, "about": true, "your": true, "you": true, "are": true, "was": true,
	"were": true, "can": true, "could": true, "would": true, "should": true, "there": true, "here": true,
	"how": true, "hey": true, "hello": true, "going": true, "just": true, "like": true, "did": true,
	"does": true, "our": true, "talked": true, "remember": true, "earlier": true, "before": true,
}

func extractSearchTerms(q string) []string {
	words := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	seen := map[string]bool{}
	var out []string
	for _, w := range words {
		if len(w) < 3 || historyStopWords[w] || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// searchBotHistory searches messages across all past DM threads between me and botID.
func (s *Server) searchBotHistory(ctx context.Context, me, botID, excludeChannelID, query string, limit int) []workers.HistorySnippet {
	terms := extractSearchTerms(query)
	if len(terms) == 0 || limit <= 0 {
		return nil
	}
	var dms []*model.Channel
	names := map[string]string{}
	_ = s.view(func(db *store.DB) error {
		dms = db.FindDMs(me, botID)
		if u := db.User(me); u != nil {
			names[me] = u.DisplayName
		}
		if b := db.User(botID); b != nil {
			names[botID] = b.DisplayName
		}
		return nil
	})
	type scored struct {
		score int
		ts    time.Time
		snip  workers.HistorySnippet
	}
	var hits []scored
	for _, ch := range dms {
		if ch.ID == excludeChannelID {
			continue
		}
		for _, r := range s.collectChannelMessages(ctx, ch.ID, me) {
			lower := strings.ToLower(r.Content)
			sc := 0
			for _, term := range terms {
				if strings.Contains(lower, term) {
					sc++
				}
			}
			if sc == 0 {
				continue
			}
			author := names[r.AuthorID]
			if author == "" {
				author = r.AuthorID
			}
			hits = append(hits, scored{
				score: sc,
				ts:    parseISO(r.CreatedAt),
				snip: workers.HistorySnippet{
					ChannelID: ch.ID,
					Author:    author,
					Content:   r.Content,
					CreatedAt: r.CreatedAt,
				},
			})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].ts.After(hits[j].ts)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]workers.HistorySnippet, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.snip)
	}
	return out
}

// getBotHistory is GET /api/bots/{id}/history?q=...: lists all past DM threads with a Bot and
// searches across their messages when q is supplied.
func (s *Server) getBotHistory(r *http.Request, me string) (any, error) {
	botID := r.PathValue("id")
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var bot *model.User
	var dms []*model.Channel
	canReadHistory := true
	names := map[string]string{}
	err := s.view(func(db *store.DB) error {
		bot = db.User(botID)
		if bot == nil || bot.AccountType != model.Agent {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		if chatOnly(db, me) && !botAllowedForChatOnly(db, botID, me) {
			return fail(http.StatusForbidden, "You are not permitted to talk with this bot")
		}
		canReadHistory = hasDMPartnerPerm(db, me, botID, perms.ReadHistory)
		if canReadHistory {
			dms = db.FindDMs(me, botID)
		}
		names[botID] = bot.DisplayName
		if u := db.User(me); u != nil {
			names[me] = u.DisplayName
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	resp := BotHistoryResponse{
		BotID:   botID,
		Query:   q,
		Threads: []BotThreadSummary{},
		Matches: []BotHistoryMatch{},
	}
	qLower := strings.ToLower(q)
	for _, ch := range dms {
		rows := s.collectChannelMessages(r.Context(), ch.ID, me)
		title := strings.TrimSpace(ch.Name)
		preview := ""
		lastAt := ""
		for _, row := range rows {
			lastAt = row.CreatedAt
			if title == "" && row.AuthorID == me {
				title = workers.Shorten(row.Content, 48)
			}
			preview = workers.Shorten(row.Content, 90)
			if qLower != "" && strings.Contains(strings.ToLower(row.Content), qLower) {
				an := names[row.AuthorID]
				if an == "" {
					an = row.AuthorID
				}
				resp.Matches = append(resp.Matches, BotHistoryMatch{
					ChannelID:  ch.ID,
					MessageID:  row.ID,
					AuthorID:   row.AuthorID,
					AuthorName: an,
					Content:    row.Content,
					CreatedAt:  row.CreatedAt,
				})
			}
		}
		if title == "" {
			title = "Chat with " + bot.DisplayName
		}
		resp.Threads = append(resp.Threads, BotThreadSummary{
			ChannelID:     ch.ID,
			Title:         title,
			MessageCount:  len(rows),
			LastMessageAt: lastAt,
			Preview:       preview,
		})
	}
	return resp, nil
}
