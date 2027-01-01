package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// Chat wave: reactions, edit/delete, attachments and search, all stored as overlays in the GUI database
// (internal/store/chatoverlays.go) and applied whenever messages are listed, so every view agrees.

// ReactionCount is one emoji's tally on a message.
type ReactionCount struct {
	Emoji string   `json:"emoji"`
	Count int      `json:"count"`
	Me    bool     `json:"me"`
	Users []string `json:"users"`
}

func init() {
	chatRoutes = func(s *Server) {
		s.handle("PUT /api/channels/{cid}/messages/{mid}/reactions/{emoji}", s.api(s.reactionAdd))
		s.handle("DELETE /api/channels/{cid}/messages/{mid}/reactions/{emoji}", s.api(s.reactionRemove))
		s.handle("GET /api/channels/{cid}/messages/{mid}/reactions/{emoji}", s.api(s.reactionWho))
		s.handle("PATCH /api/channels/{cid}/messages/{mid}", s.api(s.editMessage))
		s.handle("DELETE /api/channels/{cid}/messages/{mid}", s.api(s.deleteMessage))
		s.handle("GET /api/channels/{cid}/messages/{mid}/history", s.api(s.messageHistory))
		s.handle("PUT /api/channels/{cid}/pins/{mid}", s.api(s.pinMessage(true)))
		s.handle("DELETE /api/channels/{cid}/pins/{mid}", s.api(s.pinMessage(false)))
		s.handle("GET /api/channels/{cid}/pins", s.api(s.listPins))
		s.handle("POST /api/channels/{cid}/attachments", s.api(s.uploadAttachment))
		s.handle("GET /api/attachments/{id}", s.attachmentDownload)
		s.handle("GET /api/search", s.api(s.searchMessages))
		s.handle("POST /api/guilds/{gid}/channels", s.api(s.createRoom))
		s.handle("PATCH /api/channels/{cid}", s.api(s.patchRoom))
		s.handle("DELETE /api/channels/{cid}", s.api(s.deleteRoom))
		s.handle("PATCH /api/guilds/{gid}/channels/positions", s.api(s.reorderRooms))
		s.handle("PATCH /api/guilds/{gid}", s.api(s.patchWorkspace))
		s.handle("DELETE /api/guilds/{gid}", s.api(s.lockedDuringRecovery("workspace.delete", s.deleteWorkspace)))
		s.handle("DELETE /api/guilds/{gid}/members/{uid}", s.api(s.removeMember))
		s.handle("GET /api/users/@me/prefs", s.api(s.getPrefs))
		s.handle("GET /api/routing/prefs", s.api(s.getRoutingPrefs))
		s.handle("PUT /api/routing/prefs", s.api(s.putRoutingPrefs))
		s.handle("PUT /api/users/@me/prefs", s.api(s.putPrefs))
		s.handle("GET /api/intake/settings", s.api(s.getIntakeSettings))
		s.handle("PUT /api/intake/settings", s.api(s.putIntakeSettings))
		s.handle("POST /api/intake/{id}/edited", s.api(s.postIntakeEdited))
		s.handle("GET /api/intake/data", s.api(s.getIntakeData))
		s.handle("DELETE /api/intake/data", s.api(s.deleteIntakeData))
		s.handle("GET /api/guilds/{gid}/account-profiles", s.api(s.getAccountProfiles))
		s.handle("PUT /api/guilds/{gid}/members/{uid}/account-profile", s.api(s.putAccountProfile))
		s.handle("GET /api/engines/paid", s.api(s.getPaidEngines))
		s.registerSecurityRoutes()
		s.registerSupportRoutes()
	}
}

// chatRoutes is called from routes(); nil until init.
var chatRoutes func(s *Server)

// ---------------------------------------------------------------- loading and enriching messages

type loadedMessage struct {
	row      messageRow
	kind     string
	approval string
	bot      bool
}

// loadChannelMessages lists a channel's messages the same way GET messages does (archive, node log, bot replies),
// without permission checks (callers check first).
func (s *Server) loadChannelMessages(ctx context.Context, id, me string) ([]loadedMessage, error) {
	src, ok := setBFor(s)
	if !ok || src.node == nil {
		return nil, setBUnavailable
	}
	var out []loadedMessage
	if src.archive != nil {
		for _, a := range src.archive.ArchiveRows(id) {
			out = append(out, loadedMessage{row: archiveRow(a)})
		}
	}
	msgs, err := src.node.Messages(ctx, id, 0)
	if err != nil {
		return nil, setBUnavailable
	}
	seen := map[string]bool{}
	for _, m := range msgs {
		row := nodeRow(m, id, me)
		seen[row.ID] = true
		out = append(out, loadedMessage{row: row})
	}
	var bots []loadedMessage
	_ = s.view(func(db *store.DB) error {
		for _, m := range db.Messages(id) {
			if seen[m.ID] || strings.TrimSpace(m.Content) == "" {
				continue
			}
			a := db.User(m.AuthorID)
			if a == nil || a.AccountType != model.Agent {
				continue
			}
			mdl := m.Model
			if mdl == "" && m.JobID != "" {
				if j := db.Job(m.JobID); j != nil && j.Worker != "" {
					mdl = j.Worker
				}
			}
			bots = append(bots, loadedMessage{row: messageRow{ID: m.ID, ChannelID: m.ChannelID, AuthorID: m.AuthorID, Content: m.Content, CreatedAt: m.CreatedAt, Model: mdl}, kind: m.Kind, approval: m.ApprovalID, bot: true})
		}
		return nil
	})
	if len(bots) > 0 {
		archivedN := 0
		for archivedN < len(out) && out[archivedN].row.Archived {
			archivedN++
		}
		live := append(out[archivedN:], bots...)
		slices.SortStableFunc(live, func(a, b loadedMessage) int {
			ta, tb := parseISO(a.row.CreatedAt), parseISO(b.row.CreatedAt)
			if ta.Before(tb) {
				return -1
			}
			if tb.Before(ta) {
				return 1
			}
			return 0
		})
		out = append(out[:archivedN], live...)
	}
	_ = s.view(func(db *store.DB) error {
		for i := range out {
			if a := db.MessageAuthorIn(id, out[i].row.ID); a != "" {
				out[i].row.AuthorID = a
			}
			if u := db.User(out[i].row.AuthorID); u != nil && u.AccountType == model.Agent {
				out[i].bot = true
			}
		}
		return nil
	})
	return out, nil
}

// enrichMessages applies edits, deletes, pins, reactions and attachments to listed rows.
func (s *Server) enrichMessages(channelID, me string, rows []messageRow) []messageRow {
	_ = s.view(func(db *store.DB) error {
		ov := db.MessageOverlays(channelID)
		rx := db.ReactionsOf(channelID)
		att := db.AttachmentsOf(channelID)
		byMsg := map[string][]store.Reaction{}
		for _, r := range rx {
			byMsg[r.MessageID] = append(byMsg[r.MessageID], r)
		}
		for i := range rows {
			m := &rows[i]
			if o, ok := ov[m.ID]; ok {
				if o.DeletedAt != "" {
					m.Deleted = true
					m.Content = ""
					m.DeletedAt = o.DeletedAt
					continue
				}
				if o.Content != nil {
					m.Content = *o.Content
					ea := o.EditedAt
					m.EditedAt = &ea
				}
				m.Pinned = o.Pinned
			}
			m.Reactions = tallyReactions(byMsg[m.ID], me)
			if gm := db.Message(channelID, m.ID); gm != nil && len(gm.ToolCalls) > 0 {
				m.ToolCalls = append([]model.ToolCall(nil), gm.ToolCalls...)
				m.ToolsUnsupported = gm.ToolsUnsupported
				m.JobID = gm.JobID
			}
			if a := att[m.ID]; len(a) > 0 {
				m.Attachments = a
			}
			if s.intakeRun != nil {
				if v := s.intakeViewFor(channelID, m.ID); v != nil {
					m.Intake = v
				}
			}
			if m.Kind == "" {
				if gm := db.Message(channelID, m.ID); gm != nil && gm.Kind != "" {
					m.Kind, m.ApprovalID = gm.Kind, gm.ApprovalID
				}
			}
			// Frontman job cards and results, and the hidden stream of a background job,
			// keep their link to the job when the chat is reloaded.
			if gm := db.Message(channelID, m.ID); gm != nil && gm.JobID != "" {
				if j := db.Job(gm.JobID); j != nil && j.Project == FrontmanBackgroundProject {
					m.JobID = gm.JobID
					if gm.Model != "" {
						m.Model = gm.Model
					}
				}
			}
		}
		return nil
	})
	out := rows[:0]
	for _, m := range rows {
		out = append(out, m)
	}
	return out
}

func tallyReactions(rs []store.Reaction, me string) []ReactionCount {
	var out []ReactionCount
	idx := map[string]int{}
	for _, r := range rs {
		i, ok := idx[r.Emoji]
		if !ok {
			idx[r.Emoji] = len(out)
			out = append(out, ReactionCount{Emoji: r.Emoji, Users: []string{}})
			i = len(out) - 1
		}
		out[i].Count++
		out[i].Users = append(out[i].Users, r.UserID)
		if r.UserID == me {
			out[i].Me = true
		}
	}
	return out
}

// findLoaded finds one message in a channel.
func findLoaded(list []loadedMessage, id string) (loadedMessage, bool) {
	for _, m := range list {
		if m.row.ID == id {
			return m, true
		}
	}
	return loadedMessage{}, false
}

// visibleChannel checks me may see the channel and read its history.
func (s *Server) visibleChannel(id, me string, needHistory bool) (model.Channel, error) {
	ch, err := s.roomFor(id, me, false)
	if err != nil {
		return ch, err
	}
	if needHistory {
		ok := true
		_ = s.view(func(db *store.DB) error {
			ok = hasChannelPerm(db, &ch, me, perms.ReadHistory)
			return nil
		})
		if !ok {
			return ch, fail(http.StatusForbidden, "Your role cannot read earlier messages here")
		}
	}
	return ch, nil
}

func (s *Server) messageFor(r *http.Request, me string) (model.Channel, loadedMessage, error) {
	cid := r.PathValue("cid")
	ch, err := s.visibleChannel(cid, me, true)
	if err != nil {
		return ch, loadedMessage{}, err
	}
	list, err := s.loadChannelMessages(r.Context(), cid, me)
	if err != nil {
		return ch, loadedMessage{}, err
	}
	m, ok := findLoaded(list, r.PathValue("mid"))
	if !ok {
		return ch, m, fail(http.StatusNotFound, "Unknown message")
	}
	var deleted bool
	_ = s.view(func(db *store.DB) error {
		if o, ok := db.MessageOverlayIn(cid, m.row.ID); ok {
			deleted = o.DeletedAt != ""
			if o.Content != nil {
				m.row.Content = *o.Content
			}
		}
		return nil
	})
	if deleted {
		return ch, m, fail(http.StatusNotFound, "That message was deleted")
	}
	return ch, m, nil
}

func (s *Server) currentRow(ctx context.Context, ch model.Channel, mid, me string) messageRow {
	list, _ := s.loadChannelMessages(ctx, ch.ID, me)
	m, _ := findLoaded(list, mid)
	rows := s.enrichMessages(ch.ID, me, []messageRow{m.row})
	if len(rows) == 0 {
		return m.row
	}
	return rows[0]
}

func (s *Server) emitChannel(ch model.Channel, ev string, d any) {
	var aud map[string]bool
	_ = s.view(func(db *store.DB) error {
		if c := db.Channel(ch.ID); c != nil {
			aud = audChannel(db, c)
		}
		return nil
	})
	b, err := json.Marshal(model.Event{T: ev, D: d})
	if err != nil {
		return
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.hub.Publish(b, aud)
}

// ---------------------------------------------------------------- reactions

const maxDistinctReactions = 20

// normalizeEmoji accepts one emoji (with optional skin tone, variation selector, ZWJ sequences, flags and keycaps).
func normalizeEmoji(raw string) (string, bool) {
	e, err := url.PathUnescape(raw)
	if err != nil {
		e = raw
	}
	e = strings.TrimSpace(e)
	if e == "" || len(e) > 64 {
		return "", false
	}
	rs := []rune(e)
	if len(rs) > 12 {
		return "", false
	}
	pict := false
	for _, r := range rs {
		switch {
		case r == 0x200D || r == 0xFE0F || r == 0xFE0E || r == 0x20E3:
		case r >= 0x1F3FB && r <= 0x1F3FF:
		case r >= 0x1F1E6 && r <= 0x1F1FF:
			pict = true
		case unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r):
			pict = true
		case r == '#' || r == '*' || (r >= '0' && r <= '9'):
		default:
			return "", false
		}
	}
	if !pict {
		return "", false
	}
	return e, true
}

func emojiKey(e string) string { return strings.ReplaceAll(e, "️", "") }

// reactionMeaning is the short low-token meaning a bot reads for a reaction.
func reactionMeaning(e string) string {
	switch emojiKey(e) {
	case "👍":
		return "approve"
	case "👎":
		return "no"
	case "🔁", "🔄":
		return "redo"
	case "❓", "❔":
		return "explain more"
	case "❤", "❤️":
		return "liked"
	case "✅", "☑":
		return "done"
	}
	return ""
}

func (s *Server) reactionAdd(r *http.Request, me string) (any, error) {
	emoji, ok := normalizeEmoji(r.PathValue("emoji"))
	if !ok {
		return nil, fail(http.StatusBadRequest, "Pick one emoji to react with")
	}
	ch, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	u := (*model.User)(nil)
	_ = s.view(func(db *store.DB) error { u = db.User(me); return nil })
	human := u != nil && u.AccountType == model.Human

	// 👍 / 👎 on an approval card decides it through the same permission-checked path as the Approve/Deny buttons.
	if human && m.kind == "approval" && m.approval != "" {
		k := emojiKey(emoji)
		if k == "👍" || k == "👎" {
			decision := "approve"
			if k == "👎" {
				decision = "deny"
			}
			r2 := r.Clone(r.Context())
			r2.SetPathValue("id", m.approval)
			if _, err := s.decideApprovalAs(r2, me, decision); err != nil {
				return nil, err
			}
		}
	}

	added := false
	wake := false
	err = s.update(me, func(t *tx) error {
		if !t.db.HasReactionEmoji(m.row.ID, emoji) && t.db.DistinctReactions(m.row.ID) >= maxDistinctReactions {
			return fail(http.StatusBadRequest, "This message already has 20 different reactions")
		}
		added = t.db.AddReaction(ch.ID, m.row.ID, me, emoji)
		if added && human && m.bot && m.row.AuthorID != me {
			t.db.QueueReactionSignal(ch.ID, m.row.AuthorID, m.row.ID, me, emoji)
			k := emojiKey(emoji)
			wake = k == "🔁" || k == "🔄" || k == "❓" || k == "❔"
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if added {
		s.emitChannel(ch, "MESSAGE_REACTION_ADD", map[string]any{"channel_id": ch.ID, "message_id": m.row.ID, "user_id": me, "emoji": emoji})
	}
	if wake && s.opt.AgentReplies {
		s.wakeBotForReaction(ch, m, me)
	}
	return s.currentRow(r.Context(), ch, m.row.ID, me), nil
}

func (s *Server) reactionRemove(r *http.Request, me string) (any, error) {
	emoji, ok := normalizeEmoji(r.PathValue("emoji"))
	if !ok {
		return nil, fail(http.StatusBadRequest, "Pick one emoji")
	}
	ch, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	removed := false
	err = s.update(me, func(t *tx) error {
		removed = t.db.RemoveReaction(m.row.ID, me, emoji)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if removed {
		s.emitChannel(ch, "MESSAGE_REACTION_REMOVE", map[string]any{"channel_id": ch.ID, "message_id": m.row.ID, "user_id": me, "emoji": emoji})
	}
	return s.currentRow(r.Context(), ch, m.row.ID, me), nil
}

func (s *Server) reactionWho(r *http.Request, me string) (any, error) {
	emoji, ok := normalizeEmoji(r.PathValue("emoji"))
	if !ok {
		return nil, fail(http.StatusBadRequest, "Pick one emoji")
	}
	_, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	out := []map[string]string{}
	_ = s.view(func(db *store.DB) error {
		for _, x := range db.ReactionsOn(m.row.ID) {
			if x.Emoji != emoji {
				continue
			}
			name := x.UserID
			if u := db.User(x.UserID); u != nil {
				name = u.DisplayName
			}
			out = append(out, map[string]string{"user_id": x.UserID, "display_name": name})
		}
		return nil
	})
	return out, nil
}

// wakeBotForReaction asks the bot to act on 🔁 / ❓ with only the signal line and the reacted message.
func (s *Server) wakeBotForReaction(ch model.Channel, m loadedMessage, me string) {
	var prompt string
	var ids []int64
	_ = s.view(func(db *store.DB) error {
		sigs := db.PeekReactionSignals(ch.ID, m.row.AuthorID)
		prompt = reactionSignalLine(db, sigs)
		for _, sig := range sigs {
			ids = append(ids, sig.ID)
		}
		return nil
	})
	if prompt == "" {
		return
	}
	content := m.row.Content
	if len(content) > 600 {
		content = content[:600] + "..."
	}
	prompt += "\nYour message was: " + content
	kind := map[bool]string{true: "dm", false: "mention"}[ch.Kind == "dm"]
	job, err := s.dispatch(invocation{requester: me, agentID: m.row.AuthorID, channelID: ch.ID, prompt: prompt, kind: kind})
	if err != nil && job == nil {
		// Nothing was recorded for the bot, so leave the signals waiting for the next wake or bot reply.
		s.opt.Logf("reaction wake: %v", err)
		return
	}
	if err != nil {
		s.opt.Logf("reaction wake: %v", err)
	}
	_ = s.update(me, func(t *tx) error {
		t.db.MarkReactionSignalsDelivered(ids)
		return nil
	})
}

func reactionSignalLine(db *store.DB, sigs []store.ReactionSignal) string {
	if len(sigs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(sigs))
	for _, s := range sigs {
		name := s.UserID
		if u := db.User(s.UserID); u != nil {
			name = u.DisplayName
		}
		short := s.MessageID
		if len(short) > 10 {
			short = short[len(short)-10:]
		}
		p := "Reaction from " + name + " on your message " + short + ": " + s.Emoji
		if mean := reactionMeaning(s.Emoji); mean != "" {
			p += " (" + mean + ")"
		}
		parts = append(parts, p)
	}
	if len(parts) > 8 {
		parts = parts[len(parts)-8:]
	}
	return strings.Join(parts, "\n")
}

// pendingReactionSignals reads (without consuming) the signals waiting for a bot in a room.
func (s *Server) pendingReactionSignals(channelID, botID string) string {
	var line string
	_ = s.view(func(db *store.DB) error {
		line = reactionSignalLine(db, db.PeekReactionSignals(channelID, botID))
		return nil
	})
	return line
}

var _ = sort.Strings
var _ = utf8.RuneCountInString
var _ = time.Now

