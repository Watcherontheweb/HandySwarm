package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// handle registers "METHOD /path" on the chi router. The spelling is the one the net/http ServeMux used, so the route
// table below reads exactly as before; {name} segments reach handlers through r.PathValue.
func (s *Server) handle(pattern string, h http.HandlerFunc) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		panic("route without a method: " + pattern)
	}
	s.router.Method(method, path, h)
}

// isAPIPath reports whether the path belongs to the JSON API (the old "/api/" subtree pattern).
func isAPIPath(p string) bool { return p == "/api" || strings.HasPrefix(p, "/api/") }

// fallback answers everything no route matched, whatever the reason (unknown path or a method the path does not
// take): unknown API endpoints get the JSON 404 and never the SPA; every other path goes to the static handler, which
// serves GET/HEAD and answers other methods with its own JSON 405. This is what the ServeMux subtree patterns did.
func (s *Server) fallback(w http.ResponseWriter, r *http.Request) {
	if isAPIPath(r.URL.Path) {
		writeErr(w, http.StatusNotFound, "No such endpoint")
		return
	}
	s.static(w, r)
}

func (s *Server) routes() {
	r := NewMux()
	s.router = r
	r.Use(s.idleGate)
	r.Use(s.chatOnlyGate) // people who are not administrators reach only chat (chatonly.go)         // a locked window reaches nothing but its unlock routes (idlelock.go, G2-50)
	r.NotFound(s.fallback)
	r.MethodNotAllowed(s.fallback)
	// auth
	s.handle("GET /api/auth/session", s.passkeyProbe(s.sessionProbe))
	s.handle("POST /api/auth/login", s.login)
	s.handle("POST /api/auth/bootstrap", s.bootstrap)
	s.handle("POST /api/auth/recover", s.recover)
	s.handle("POST /api/auth/enroll", s.enroll)
	s.handle("POST /api/auth/logout", s.passkeyLogout(s.logout))
	s.passkeyRoutes()
	s.idleRoutes()
	s.handle("POST /api/guilds/{id}/invites", s.api(s.lockedDuringRecovery("invite.create", s.createInvite)))
	s.registerDevRoutes() // empty unless built with -tags devlogin
	// contract (README "Go shim contract")
	s.handle("GET /api/gateway/ready", s.api(s.getReady))
	s.handle("GET /api/workspaces", s.api(s.listWorkspaces))
	s.handle("POST /api/guilds", s.api(s.createWorkspace))
	s.handle("GET /api/setup/backupkey", s.api(s.backupKeyStatus))
	s.handle("POST /api/setup/backupkey/generate", s.api(s.backupKeyGenerate))
	s.handle("POST /api/setup/backupkey/confirm", s.api(s.backupKeyConfirm))
	s.handle("GET /api/channels/{id}/messages", s.api(s.getMessages))
	s.handle("POST /api/channels/{id}/messages", s.apiSigning(s.postMessage))
	s.handle("POST /api/users/@me/channels", s.api(s.openAgentChat))
	s.handle("GET /api/users/@me/private-contacts", s.api(s.getDirectContacts))
	s.handle("POST /api/agents", s.api(s.createAgent))
	s.handle("GET /api/agents/mine", s.api(s.listOwnedAgents))
	s.handle("POST /api/guilds/{id}/agents", s.api(s.addAgentToWorkspace))
	s.handle("PATCH /api/agents/{id}", s.api(s.patchAgent))
	s.handle("GET /api/answer-options", s.api(s.getAnswerOptions))
	s.handle("GET /api/agents/{id}/answers", s.api(s.getBotAnswers))
	s.handle("DELETE /api/agents/{id}", s.api(s.deleteAgent))
	s.handle("GET /api/agent-links", s.api(s.agentLinks))
	s.handle("PUT /api/agent-links/{id}", s.api(s.setAgentLink))
	s.handle("GET /api/lines", s.api(s.linesStatus))
	s.handle("GET /api/bots/{id}/history", s.api(s.getBotHistory))
	s.handle("GET /api/agents/{id}/tools", s.api(s.getChatTools))
	s.handle("PUT /api/agents/{id}/tools", s.api(s.putChatTools))
	s.handle("GET /api/tools/capabilities", s.api(s.getToolCapabilities))
	s.handle("POST /api/agents/{id}/pause", s.api(s.postPause))
	s.handle("POST /api/agents/{id}/unpause", s.api(s.postUnpause))
	s.handle("GET /api/agents/{id}/schedules", s.api(s.listBotSchedules))
	s.handle("POST /api/agents/{id}/schedules", s.api(s.createBotSchedule))
	s.handle("PATCH /api/agents/{id}/schedules/{sid}", s.api(s.patchBotSchedule))
	s.handle("POST /api/agents/{id}/schedules/{sid}/cancel", s.api(s.cancelBotSchedule))
	s.handle("GET /api/guilds/{id}/audit-log", s.api(s.getAudit))
	s.handle("GET /api/guilds/{id}/chat-access", s.api(s.getChatAccess))
	s.handle("PUT /api/guilds/{id}/chat-access/{uid}", s.api(s.putChatAccess))
	s.handle("POST /api/guilds/{id}/roles", s.api(s.lockedDuringRecovery("role.create", s.createRole)))
	s.handle("PATCH /api/guilds/{id}/roles/{rid}", s.api(s.lockedDuringRecovery("role.update", s.patchRole)))
	s.handle("DELETE /api/guilds/{id}/roles/{rid}", s.api(s.lockedDuringRecovery("role.delete", s.deleteRole)))
	s.handle("PUT /api/guilds/{id}/members/{uid}/roles/{rid}", s.api(s.lockedDuringRecovery("member.role_add", s.assignRole(true))))
	s.handle("DELETE /api/guilds/{id}/members/{uid}/roles/{rid}", s.api(s.lockedDuringRecovery("member.role_remove", s.assignRole(false))))
	s.handle("GET /api/guilds/{id}/templates/{tid}/preview", s.api(s.templatePreview))
	s.handle("POST /api/guilds/{id}/templates/{tid}/apply", s.api(s.lockedDuringRecovery("template.apply", s.applyTemplate)))
	s.handle("POST /api/approvals/{id}", s.api(s.decideApproval))
	s.handle("GET /api/trust-window", s.api(s.trustStatus))
	s.handle("POST /api/trust-window/lock", s.api(s.trustLock))
	s.handle("PUT /api/trust-window", s.api(s.trustSetting))
	s.handle("GET /api/jobs", s.api(s.getJobs))
	s.handle("GET /api/frontman/background", s.api(s.getFrontmanBackgroundSettings))
	s.handle("PUT /api/frontman/background", s.api(s.putFrontmanBackgroundSettings))
	s.handle("GET /api/frontman/background-jobs", s.api(s.getFrontmanBackgroundJobs))
	s.handle("POST /api/jobs", s.api(s.postJob))
	s.handle("POST /api/jobs/{id}/cancel", s.api(s.cancelJob))
	s.handle("POST /api/jobs/{id}/questions/{call}/answer", s.api(s.answerAskQuestion))
	s.handle("POST /api/jobs/{id}/questions/{call}/dismiss", s.api(s.dismissAskQuestion))
	s.handle("GET /api/workers/health", s.api(s.workersHealth))
	s.handle("GET /ws", s.gateway)
	s.handle("POST /api/gateway/poll", s.gatewayPoll)
	if companionRoutes != nil {
		companionRoutes(s)
	}
	if chatRoutes != nil {
		chatRoutes(s)
	}
}

// memberWorld returns the workspace if me is a member. Non-members get 404, so workspace ids don't leak.
func memberWorld(db *store.DB, gid, me string) (*guardrails.World, error) {
	w := db.World(gid)
	if w == nil || w.Members[me] == nil {
		return nil, fail(http.StatusNotFound, "Unknown workspace")
	}
	return w, nil
}

func effective(w *guardrails.World, uid string) uint64 {
	return guardrails.EffectivePerms(*w, uid).Effective
}

// ---------------------------------------------------------------- set B and messages live on the node (G3-55)

// SetBArchive is the read-only pre-Gate-3 message archive (internal/store/archive.go, ruled in G3-53). The GUI reads
// it to show what came before the node took over; nothing here writes to it and nothing copies it into a
// conversation log.
type SetBArchive interface {
	// ArchiveRows returns the archived messages of channel, oldest first.
	ArchiveRows(channel string) []ArchiveRow
}

// ArchiveRow is one archived message as the archive reports it. Missing names the parts of the row whose reference is
// gone ("author", "channel", "workspace", "parent"); the row is shown either way.
type ArchiveRow struct {
	ID          string
	AuthorID    string
	ChannelID   string
	WorkspaceID string
	ParentID    string
	Content     string
	CreatedAtMs int64
	Missing     []string
}

// setBSource is what one Server uses to answer set B and message calls.
type setBSource struct {
	node    SetBNode
	archive SetBArchive
}

// setBRegistry maps a Server to its set B source. The wiring is process wiring (cmd/skein-node) and lands outside
// this slice; a Server with no source answers the set B routes with 503 rather than falling back to a local copy.
var setBRegistry sync.Map // *Server -> setBSource

// SetBSource wires the node client and the read-only archive into s. A nil node leaves the set B routes answering
// 503; a nil archive leaves the message list without archived rows.
func SetBSource(s *Server, node SetBNode, archive SetBArchive) {
	setBRegistry.Store(s, setBSource{node: node, archive: archive})
}

// setBFor returns the source wired into s, or false when there is none.
func setBFor(s *Server) (setBSource, bool) {
	v, ok := setBRegistry.Load(s)
	if !ok {
		return setBSource{}, false
	}
	return v.(setBSource), true
}

// setBUnavailable is the answer of a set B route with no node wired, and of a node that did not answer. It never
// quotes the node's answer and never falls back to the GUI database.
var setBUnavailable = fail(http.StatusServiceUnavailable, "the node is not answering")

// messageRow is one row of GET /api/channels/{id}/messages: an archived row or a node conversation-log message.
// Author, Channel, Workspace and Parent are display strings; a reference the archive could not resolve reads
// "missing author", "missing channel", "missing workspace" or "missing parent".
type messageRow struct {
	ID          string             `json:"id"`
	ChannelID   string             `json:"channel_id"`
	AuthorID    string             `json:"author_id"`
	Content     string             `json:"content"`
	CreatedAt   string             `json:"created_at"`
	Author      string             `json:"author,omitempty"`
	Channel     string             `json:"channel,omitempty"`
	Workspace   string             `json:"workspace,omitempty"`
	Parent      string             `json:"parent,omitempty"`
	Archived    bool               `json:"archived,omitempty"`
	Model       string             `json:"model,omitempty"`
	EditedAt    *string            `json:"edited_at,omitempty"`
	Deleted     bool               `json:"deleted,omitempty"`
	DeletedAt   string             `json:"deleted_at,omitempty"`
	Pinned      bool               `json:"pinned,omitempty"`
	Kind        string             `json:"kind,omitempty"`
	ApprovalID  string             `json:"approval_id,omitempty"`
	Reactions   []ReactionCount    `json:"reactions,omitempty"`
	Attachments []store.Attachment `json:"attachments,omitempty"`
	// ToolCalls are a bot's chat tool cards, kept on the GUI's own message.
	ToolCalls        []model.ToolCall `json:"tool_calls,omitempty"`
	ToolsUnsupported bool             `json:"tools_unsupported,omitempty"`
	JobID            string           `json:"job_id,omitempty"`
	Intake           *IntakeView      `json:"intake,omitempty"`
}

// missingPart is how a dangling reference renders.
func missingPart(part string) string { return "missing " + part }

// archiveRow renders one archived row. A part named in Missing renders "missing <part>"; a part with no id and no
// missing mark renders empty (a top-level message has no parent).
func archiveRow(a ArchiveRow) messageRow {
	row := messageRow{ID: a.ID, ChannelID: a.ChannelID, AuthorID: a.AuthorID, Content: a.Content, Archived: true}
	if a.CreatedAtMs != 0 {
		row.CreatedAt = time.UnixMilli(a.CreatedAtMs).UTC().Format(time.RFC3339Nano)
	}
	row.Author = partOrMissing(a.AuthorID, a.Missing, "author")
	row.Channel = partOrMissing(a.ChannelID, a.Missing, "channel")
	row.Workspace = partOrMissing(a.WorkspaceID, a.Missing, "workspace")
	row.Parent = partOrMissing(a.ParentID, a.Missing, "parent")
	return row
}

// partOrMissing renders one reference of an archived row.
func partOrMissing(id string, missing []string, part string) string {
	if id != "" {
		return id
	}
	if slices.Contains(missing, part) {
		return missingPart(part)
	}
	return ""
}

// nodeRow renders one message of a conversation log.
func nodeRow(m SetBMessage, channel, me string) messageRow {
	author := m.AuthorID
	if author == "" {
		author = me
	}
	return messageRow{
		ID:        m.ID,
		ChannelID: channel,
		AuthorID:  author,
		Content:   m.Content,
		CreatedAt: time.UnixMilli(m.CreatedAtMs).UTC().Format(time.RFC3339Nano),
	}
}

// listWorkspaces is GET /api/workspaces: the workspaces the signed-in person belongs to, as the node reports them.
// The GUI keeps no copy of set B, so there is nothing to fall back to.
func (s *Server) listWorkspaces(r *http.Request, me string) (any, error) {
	src, ok := setBFor(s)
	if !ok || src.node == nil {
		return nil, setBUnavailable
	}
	ws, err := src.node.Workspaces(r.Context())
	if err != nil {
		return nil, setBUnavailable
	}
	out := make([]SetBWorkspace, 0, len(ws))
	out = append(out, ws...)
	return out, nil
}

// ---------------------------------------------------------------- read model

func (s *Server) getReady(_ *http.Request, me string) (any, error) {
	var out model.ReadyPayload
	err := s.view(func(db *store.DB) error {
		out = s.buildReady(db, me)
		return nil
	})
	return out, err
}

func (s *Server) getJobs(_ *http.Request, me string) (any, error) {
	var out []model.Job
	err := s.view(func(db *store.DB) error { out = db.Ready(me).Jobs; return nil })
	return out, err
}

// canSee: DMs only for their recipients; rooms need membership plus View Rooms.
func canSee(db *store.DB, c *model.Channel, me string) error {
	if c.Kind == "dm" {
		if !store.Contains(c.Recipients, me) {
			return fail(http.StatusNotFound, "Unknown room")
		}
		if chatOnly(db, me) && !channelAllowedForChatOnly(db, c, me) {
			return fail(http.StatusForbidden, "You are not permitted to talk with this bot")
		}
		return nil
	}
	if c.GuildID == nil {
		return fail(http.StatusNotFound, "Unknown room")
	}
	w, err := memberWorld(db, *c.GuildID, me)
	if err != nil {
		return fail(http.StatusNotFound, "Unknown room")
	}
	if !perms.Has(effective(w, me), perms.ViewRooms) {
		return fail(http.StatusForbidden, "You cannot view this room")
	}
	if chatOnly(db, me) && !roomAllowedForChatOnly(db, c, me) {
		return fail(http.StatusForbidden, "You are not allowed into this room")
	}
	return nil
}

// getMessages is GET /api/channels/{id}/messages. The archived rows come first, marked archived, above the node's
// conversation-log messages of the same channel; nothing is copied between the two.
func (s *Server) getMessages(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	ch, err := s.roomFor(id, me, false)
	if err != nil {
		return nil, err
	}
	canRead := true
	_ = s.view(func(db *store.DB) error {
		canRead = hasChannelPerm(db, &ch, me, perms.ReadHistory)
		return nil
	})
	if !canRead {
		return []messageRow{}, nil
	}
	src, ok := setBFor(s)
	if !ok || src.node == nil {
		return nil, setBUnavailable
	}
	out := []messageRow{}
	if src.archive != nil {
		for _, a := range src.archive.ArchiveRows(id) {
			out = append(out, archiveRow(a))
		}
	}
	msgs, err := src.node.Messages(r.Context(), id, 0)
	if err != nil {
		return nil, setBUnavailable
	}
	seen := map[string]bool{}
	for _, m := range msgs {
		row := nodeRow(m, id, me)
		seen[row.ID] = true
		out = append(out, row)
	}
	var botRows []messageRow
	_ = s.view(func(db *store.DB) error {
		for _, m := range db.Messages(id) {
			if seen[m.ID] || (strings.TrimSpace(m.Content) == "" && len(m.ToolCalls) == 0) {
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
			botRows = append(botRows, messageRow{
				ID: m.ID, ChannelID: m.ChannelID, AuthorID: m.AuthorID,
				Content: m.Content, CreatedAt: m.CreatedAt, Model: mdl,
			})
		}
		return nil
	})
	if len(botRows) > 0 {
		archivedN := 0
		for archivedN < len(out) && out[archivedN].Archived {
			archivedN++
		}
		live := append(out[archivedN:], botRows...)
		slices.SortStableFunc(live, func(a, b messageRow) int {
			ta, tb := parseISO(a.CreatedAt), parseISO(b.CreatedAt)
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
	for i := range out {
		_ = s.view(func(db *store.DB) error {
			if a := db.MessageAuthorIn(id, out[i].ID); a != "" {
				out[i].AuthorID = a
			}
			return nil
		})
	}
	return s.enrichMessages(id, me, out), nil
}

func (s *Server) postMessage(r *http.Request, me string) (any, error) {
	var body struct {
		Content       string   `json:"content"`
		AttachmentIDs []string `json:"attachment_ids"`
		IntakeRaw     bool     `json:"intake_raw"` // per-message override: send as written, without prompt intake
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	content := strings.TrimSpace(body.Content)
	if stripped, raw := intake.StripRaw(content); raw {
		content, body.IntakeRaw = stripped, true
		if content == "" && len(body.AttachmentIDs) == 0 {
			return nil, fail(http.StatusBadRequest, "Empty message")
		}
	}
	if utf8.RuneCountInString(content) > 4000 {
		content = string([]rune(content)[:4000])
	}
	if content == "" && len(body.AttachmentIDs) == 0 {
		return nil, fail(http.StatusBadRequest, "Empty message")
	}
	if content == "" {
		content = "​" // an attachment-only message still needs a stored body
	}
	id := r.PathValue("id")
	if body.IntakeRaw {
		s.intakeMarkRaw(me, id)
	}
	ch, err := s.roomFor(id, me, true)
	if err != nil {
		return nil, err
	}
	if len(body.AttachmentIDs) > 10 {
		return nil, fail(http.StatusBadRequest, "A message can carry at most 10 files")
	}
	if len(body.AttachmentIDs) > 0 {
		if err := s.canAttach(&ch, me); err != nil {
			return nil, err
		}
		// Reserve the uploads before the message is sent, so a second send using the same upload is refused
		// before it publishes anything, and the message never goes out without its files.
		if err := s.claimAttachments(body.AttachmentIDs, id, me); err != nil {
			return nil, err
		}
		defer s.releaseAttachments(body.AttachmentIDs)
	}
	if ch.GuildID != nil && mentionsEveryone(content) {
		allowed := true
		_ = s.view(func(db *store.DB) error {
			allowed = perms.Has(effective(db.World(*ch.GuildID), me), perms.MentionEveryone)
			return nil
		})
		if !allowed {
			return nil, fail(http.StatusForbidden, "You need Mention Everyone to ping the whole room")
		}
	}
	src, ok := setBFor(s)
	if !ok || src.node == nil {
		return nil, setBUnavailable
	}
	msg, err := src.node.SendMessage(WithSetBAuthor(r.Context(), me), id, content)
	if err != nil {
		var sr *SigningRequired
		if errors.As(err, &sr) {
			return nil, err // mapped by apiSigning to 202 with the signing request id
		}
		return nil, setBUnavailable // never quotes the node's answer
	}
	row := nodeRow(msg, id, me)
	if body.IntakeRaw {
		s.intakeNoteRawMessage(me, id, row.ID)
	}
	var bindErr error
	if err := s.update(me, func(t *tx) error {
		t.db.RecordMessageAuthor(id, row.ID, me)
		for _, aid := range body.AttachmentIDs {
			a, ok := t.db.Attachment(aid)
			if !ok || a.ChannelID != id || a.UploaderID != me || a.MessageID != "" {
				bindErr = fail(http.StatusBadRequest, "That file is not one of your unsent uploads in this room")
				return nil
			}
		}
		for _, aid := range body.AttachmentIDs {
			if !t.db.BindAttachment(aid, id, me, row.ID) {
				bindErr = fail(http.StatusBadRequest, "That file is not one of your unsent uploads in this room")
			}
		}
		if len(body.AttachmentIDs) > 0 && len(body.AttachmentIDs) <= 10 {
			t.db.IndexMessage(id, row.ID, row.Content)
		}
		return nil
	}); err != nil {
		s.opt.Logf("message %s: could not record the message or attach its files: %v", row.ID, err)
		return nil, fail(http.StatusInternalServerError, "Your message was sent, but its files could not be attached. Please try again.")
	}
	if bindErr != nil {
		s.opt.Logf("message %s: its files could not be attached", row.ID)
		return nil, bindErr
	}
	var aud map[string]bool
	_ = s.view(func(db *store.DB) error { aud = audChannel(db, &ch); return nil })
	if len(body.AttachmentIDs) > 0 {
		_ = s.view(func(db *store.DB) error {
			if a := db.AttachmentsOf(id)[row.ID]; len(a) > 0 {
				row.Attachments = a
			}
			return nil
		})
	}
	s.pushMessageEvent(row, aud) // the socket hears of it from the node's log, not from a local write
	s.companionOnChatMessage(ch, me, row.Content)
	personDM := false
	_ = s.view(func(db *store.DB) error { personDM = isPersonDM(db, &ch); return nil })
	if personDM {
		// Messages between people stay between those people.
	} else if s.maybeWebBotMention(ch, me, row.Content) {
		// The message starts with @<web bot>: it went to that bot, not to a local model.
	} else if !s.companionPlanDesignChatWithSystemBot(ch) {
		s.maybeAgentsRespond(ch, model.Message{ID: row.ID, ChannelID: id, AuthorID: me, Content: row.Content, CreatedAt: row.CreatedAt})
	}
	return row, nil
}

// roomFor finds the room id in the GUI's layout (channels and memberships stay local) and checks that me may see it
// and, for a send, may send there. Messages themselves are never read from the GUI database.
func (s *Server) roomFor(id, me string, send bool) (model.Channel, error) {
	var ch model.Channel
	err := s.view(func(db *store.DB) error {
		c := db.Channel(id)
		if c == nil || c.Kind == "category" || db.RoomTombstones()[id] {
			return fail(http.StatusNotFound, "Unknown room")
		}
		if err := canSee(db, c, me); err != nil {
			return err
		}
		if send && !hasChannelPerm(db, c, me, perms.SendMessages) {
			return fail(http.StatusForbidden, "You cannot send messages here")
		}
		if send && isPersonDM(db, c) && !peopleCanDM(db, c.Recipients[0], c.Recipients[1]) {
			return fail(http.StatusForbidden, "You are not permitted to send direct messages to this person")
		}
		ch = *c
		return nil
	})
	return ch, err
}

// hasDMPartnerPerm checks a permission bit for a DM between me and partner across shared workspaces
// (or all workspaces me belongs to when they share none). Most restrictive wins.
func hasDMPartnerPerm(db *store.DB, me, partner string, bit uint64) bool {
	if isAppAdmin(db, me) {
		return true
	}
	gids := db.SharedGuildIDs(me, partner)
	if len(gids) == 0 {
		for _, g := range db.GuildsOf(me) {
			gids = append(gids, g.ID)
		}
	}
	for _, gid := range gids {
		if w := db.World(gid); w != nil && w.Members[me] != nil {
			if !perms.Has(effective(w, me), bit) {
				return false
			}
		}
	}
	return true
}

// hasChannelPerm checks a workspace permission bit for either a room or a DM.
func hasChannelPerm(db *store.DB, c *model.Channel, me string, bit uint64) bool {
	if c.GuildID != nil {
		w := db.World(*c.GuildID)
		return w != nil && perms.Has(effective(w, me), bit)
	}
	if c.Kind == "dm" {
		return hasDMPartnerPerm(db, me, dmPartnerOf(c, me), bit)
	}
	return true
}

// mentionsEveryone reports whether content contains @everyone or @here as a whole mention (case-insensitive).
func mentionsEveryone(content string) bool {
	lower := strings.ToLower(content)
	return mentionsName(lower, "everyone") || mentionsName(lower, "here")
}

// filterReadyViewRooms hides guild rooms when the user lacks View Rooms in that workspace.
func filterReadyViewRooms(db *store.DB, me string, r *model.ReadyPayload) {
	keep := map[string]bool{}
	parents := map[string]bool{}
	for _, c := range r.Channels {
		if c.Kind == "category" {
			continue
		}
		if c.GuildID != nil {
			w := db.World(*c.GuildID)
			if w == nil || !perms.Has(effective(w, me), perms.ViewRooms) {
				continue
			}
		}
		keep[c.ID] = true
		if c.ParentID != nil {
			parents[*c.ParentID] = true
		}
	}
	chans := make([]model.Channel, 0, len(r.Channels))
	for _, c := range r.Channels {
		if c.Kind == "category" {
			if parents[c.ID] {
				chans = append(chans, c)
			}
			continue
		}
		if keep[c.ID] {
			chans = append(chans, c)
		}
	}
	r.Channels = chans
}

func (s *Server) openAgentChat(r *http.Request, me string) (any, error) {
	var body struct {
		RecipientID string `json:"recipient_id"`
		NewChat     bool   `json:"new_chat,omitempty"`
		Title       string `json:"title,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	person := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(body.RecipientID)
		person = u != nil && u.AccountType == model.Human
		return nil
	})
	if person {
		return s.openPersonChat(me, body.RecipientID)
	}
	var out model.Channel
	created := false
	var agentName, agentTitle string
	err := s.update(me, func(t *tx) error {
		a := t.db.User(body.RecipientID)
		if a == nil || a.AccountType != model.Agent {
			return fail(http.StatusBadRequest, "Bot chats are with bots")
		}
		if chatOnly(t.db, me) && !botAllowedForChatOnly(t.db, a.ID, me) {
			return fail(http.StatusForbidden, "You are not permitted to talk with this bot")
		}
		if !body.NewChat {
			if c := t.db.FindDM(me, a.ID); c != nil {
				out = *c
				return nil
			}
		}
		c := &model.Channel{ID: t.db.ID("dm"), Kind: "dm", Name: strings.TrimSpace(body.Title), Recipients: []string{me, a.ID}}
		t.db.AddChannel(c)
		t.emit("CHANNEL_CREATE", *c, audChannel(t.db, c))
		out, created, agentName = *c, true, a.DisplayName
		if a.Agent != nil {
			agentTitle = a.Agent.Title
		}
		return nil
	})
	if err == nil && created && !body.NewChat && s.opt.AgentReplies {
		s.agentSay(out.ID, body.RecipientID, fmt.Sprintf("Hi! I'm %s (%s). How can I help?", agentName, agentTitle), nil, 300)
	}
	return out, err
}

func (s *Server) getAudit(r *http.Request, me string) (any, error) {
	out := []model.AuditEntry{}
	err := s.view(func(db *store.DB) error {
		gid := r.PathValue("id")
		w, err := memberWorld(db, gid, me)
		if err != nil {
			return err
		}
		if !perms.Has(effective(w, me), perms.ViewAuditLog) {
			return fail(http.StatusForbidden, "You need View Audit Log")
		}
		out = db.AuditOf(gid, -1)
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- roles

func (t *tx) syncRoles(gid string) {
	t.emit("ROLES_SYNC", map[string]any{"guild_id": gid, "roles": t.db.RolesOf(gid)}, audGuild(t.db, gid, 0))
}

func (s *Server) createRole(r *http.Request, me string) (any, error) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "new role"
	}
	if utf8.RuneCountInString(name) > 64 {
		name = string([]rune(name)[:64])
	}
	var out model.Role
	err := s.update(me, func(t *tx) error {
		gid := r.PathValue("id")
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		probe := &model.Role{ID: "new", GuildID: gid, Name: name, Position: 1, Scope: "any"}
		if err := t.guard(gid, "role.create", name, guardrails.CanEditRole(*w, me, probe)); err != nil {
			return err
		}
		for _, ro := range w.Roles {
			if ro.Position >= 1 {
				ro.Position++
			}
		}
		probe.ID = t.db.ID("r")
		t.db.AddRole(probe)
		t.audit(gid, "role.create", name, "Created at the bottom of the ladder", "allowed")
		t.syncRoles(gid)
		out = *probe
		return nil
	})
	return out, err
}

type rolePatch struct {
	Name        *string `json:"name"`
	Color       *string `json:"color"`
	Position    *int    `json:"position"`
	Permissions *uint64 `json:"permissions"`
	Hoist       *bool   `json:"hoist"`
	Scope       *string `json:"scope"`
}

// patchRole validates every requested change before applying any (the mock could half-apply a request).
func (s *Server) patchRole(r *http.Request, me string) (any, error) {
	var body rolePatch
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Permissions != nil && *body.Permissions&^perms.All != 0 {
		return nil, fail(http.StatusBadRequest, "Unknown permission bits")
	}
	if body.Scope != nil && !slices.Contains([]string{"any", "human", "agent"}, *body.Scope) {
		return nil, fail(http.StatusBadRequest, "Scope must be any, human or agent")
	}
	if body.Color != nil && (len(*body.Color) != 7 || (*body.Color)[0] != '#') {
		return nil, fail(http.StatusBadRequest, "Colour must be #rrggbb")
	}
	var out model.Role
	err := s.update(me, func(t *tx) error {
		gid := r.PathValue("id")
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		role := w.Roles[r.PathValue("rid")]
		if role == nil {
			return fail(http.StatusNotFound, "Unknown role")
		}
		if err := t.guard(gid, "role.update", role.Name, guardrails.CanEditRole(*w, me, role)); err != nil {
			return err
		}
		// 1. validate
		if body.Permissions != nil {
			added := *body.Permissions &^ role.Permissions
			for _, p := range perms.Catalogue {
				if added&p.Bit != 0 {
					if err := t.guard(gid, "role.update", role.Name, guardrails.CanGrantBit(*w, me, role, p.Bit)); err != nil {
						return err
					}
				}
			}
		}
		if body.Position != nil && *body.Position != role.Position {
			if err := t.guard(gid, "role.move", role.Name, guardrails.CanMoveRole(*w, me, role, *body.Position)); err != nil {
				return err
			}
		}
		if body.Scope != nil && *body.Scope != role.Scope {
			for uid, m := range w.Members {
				if !slices.Contains(m.Roles, role.ID) {
					continue
				}
				kind := w.Users[uid].AccountType
				if *body.Scope == "human" && kind == model.Agent {
					return t.guard(gid, "role.update", role.Name, guardrails.Verdict(fmt.Errorf("An agent holds this role: remove it before making the role human-only")))
				}
				if *body.Scope == "agent" && kind == model.Human {
					return t.guard(gid, "role.update", role.Name, guardrails.Verdict(fmt.Errorf("A person holds this role: remove it before making the role agent-only")))
				}
			}
		}
		// 2. apply
		var changes []string
		if body.Position != nil && *body.Position != role.Position {
			for _, o := range w.Roles {
				if o.Position == *body.Position && o.ID != role.ID {
					o.Position = role.Position
				}
			}
			role.Position = *body.Position
			changes = append(changes, fmt.Sprintf("position → %d", *body.Position))
		}
		if body.Permissions != nil && *body.Permissions != role.Permissions {
			added, removed := *body.Permissions&^role.Permissions, role.Permissions&^*body.Permissions
			role.Permissions = *body.Permissions
			d := "permissions"
			if added != 0 {
				d += " +" + strings.Join(perms.Names(added), ", +")
			}
			if removed != 0 {
				d += " −" + strings.Join(perms.Names(removed), ", −")
			}
			changes = append(changes, d)
		}
		if body.Name != nil && role.ID != gid && strings.TrimSpace(*body.Name) != "" && *body.Name != role.Name {
			n := strings.TrimSpace(*body.Name)
			if utf8.RuneCountInString(n) > 64 {
				n = string([]rune(n)[:64])
			}
			changes = append(changes, "name → "+n)
			role.Name = n
		}
		if body.Color != nil && (role.Color == nil || *role.Color != *body.Color) {
			c := *body.Color
			role.Color = &c
			changes = append(changes, "color")
		}
		if body.Hoist != nil && *body.Hoist != role.Hoist {
			role.Hoist = *body.Hoist
			changes = append(changes, map[bool]string{true: "hoisted", false: "unhoisted"}[*body.Hoist])
		}
		if body.Scope != nil && *body.Scope != role.Scope {
			if *body.Scope == "agent" {
				role.Permissions &^= perms.HumanOnly
			}
			role.Scope = *body.Scope
			changes = append(changes, "scope → "+role.Scope)
		}
		detail := strings.Join(changes, ", ")
		if detail == "" {
			detail = "no change"
		}
		t.audit(gid, "role.update", role.Name, detail, "allowed")
		t.syncRoles(gid)
		out = *role
		return nil
	})
	return out, err
}

func isBuiltInRole(db *store.DB, g *model.Guild, role *model.Role) bool {
	if role.ID == g.ID || strings.HasPrefix(role.ID, g.ID+"-r-") {
		return true
	}
	for _, tpl := range db.Seed.Templates {
		for _, tr := range tpl.Roles {
			if role.ID == "r-"+tr.Key {
				return true
			}
		}
	}
	return false
}

// deleteRole is DELETE /api/guilds/{id}/roles/{rid}. Only custom roles strictly below the actor's rank and held by
// no members may be deleted; built-in roles (@everyone and template roles) can never be deleted.
func (s *Server) deleteRole(r *http.Request, me string) (any, error) {
	var deletedID string
	err := s.update(me, func(t *tx) error {
		gid, rid := r.PathValue("id"), r.PathValue("rid")
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		role := w.Roles[rid]
		if role == nil {
			return fail(http.StatusNotFound, "Unknown role")
		}
		if isBuiltInRole(t.db, w.Guild, role) {
			return t.guard(gid, "role.delete", role.Name, guardrails.Verdict(fmt.Errorf("Built-in roles cannot be deleted")))
		}
		if err := t.guard(gid, "role.delete", role.Name, guardrails.CanEditRole(*w, me, role)); err != nil {
			return err
		}
		if err := t.db.RemoveRole(role.ID); err != nil {
			if errors.Is(err, store.ErrRoleInUse) {
				t.audit(gid, "role.delete", role.Name, "Refused: role is still assigned to members", "blocked")
				return fail(http.StatusConflict, "Remove this role from all members before deleting it")
			}
			return err
		}
		t.audit(gid, "role.delete", role.Name, "Custom role deleted", "allowed")
		t.syncRoles(gid)
		deletedID = role.ID
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "id": deletedID}, nil
}

func (s *Server) assignRole(give bool) handler {
	action := map[bool]string{true: "member.role_add", false: "member.role_remove"}[give]
	return func(r *http.Request, me string) (any, error) {
		var out model.Member
		err := s.update(me, func(t *tx) error {
			gid, uid := r.PathValue("id"), r.PathValue("uid")
			w, err := memberWorld(t.db, gid, me)
			if err != nil {
				return err
			}
			target := w.Members[uid]
			if target == nil {
				return fail(http.StatusNotFound, "Not a member")
			}
			role := w.Roles[r.PathValue("rid")]
			if role == nil {
				return fail(http.StatusNotFound, "Unknown role")
			}
			label := role.Name + " → " + w.Users[uid].DisplayName
			if err := t.guard(gid, action, label, guardrails.CanAssignRole(*w, me, uid, role, give)); err != nil {
				return err
			}
			if give {
				if !slices.Contains(target.Roles, role.ID) {
					target.Roles = append(target.Roles, role.ID)
				}
			} else {
				target.Roles = slices.DeleteFunc(target.Roles, func(x string) bool { return x == role.ID })
			}
			t.audit(gid, action, label, map[bool]string{true: "Role given", false: "Role removed"}[give], "allowed")
			t.emit("GUILD_MEMBER_UPDATE", *target, audGuild(t.db, gid, 0))
			out = *target
			return nil
		})
		return out, err
	}
}

// ---------------------------------------------------------------- templates

func (s *Server) templatePreview(r *http.Request, me string) (any, error) {
	var out store.TemplatePreview
	err := s.view(func(db *store.DB) error {
		gid := r.PathValue("id")
		if _, err := memberWorld(db, gid, me); err != nil {
			return err
		}
		t := db.Seed.TemplateByID(r.PathValue("tid"))
		if t == nil {
			return fail(http.StatusNotFound, "Unknown template")
		}
		out = db.TemplatePreview(gid, t)
		return nil
	})
	return out, err
}

func (s *Server) applyTemplate(r *http.Request, me string) (any, error) {
	err := s.update(me, func(t *tx) error {
		gid := r.PathValue("id")
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		tpl := t.db.Seed.TemplateByID(r.PathValue("tid"))
		if tpl == nil {
			return fail(http.StatusNotFound, "Unknown template")
		}
		// Replacing the whole ladder outranks everyone, so only the workspace owner may do it.
		var v guardrails.Verdict
		if w.Guild.OwnerID != me {
			v = fmt.Errorf("Only the workspace owner can replace the role ladder")
		}
		if err := t.guard(gid, "template.apply", tpl.Name, v); err != nil {
			return err
		}
		ch := t.db.ApplyTemplate(gid, tpl)
		aud := audGuild(t.db, gid, 0)
		for _, c := range ch.NewChannels {
			t.emit("CHANNEL_CREATE", *c, aud)
		}
		for _, m := range ch.Members {
			t.emit("GUILD_MEMBER_UPDATE", *m, aud)
		}
		t.syncRoles(gid)
		t.emit("GUILD_UPDATE", *w.Guild, aud)
		rooms := 0
		for _, f := range tpl.Folders {
			rooms += len(f.Rooms)
		}
		t.audit(gid, "template.apply", tpl.Name, fmt.Sprintf("%d roles, %d rooms", len(tpl.Roles), rooms), "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

// ---------------------------------------------------------------- approvals

func (s *Server) decideApproval(r *http.Request, me string) (any, error) {
	var body struct {
		Decision string `json:"decision"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.decideApprovalAs(r, me, body.Decision)
}

// decideApprovalAs is the one decision path for approval cards, used by the Approve/Deny buttons and by a
// thumbs-up or thumbs-down reaction on the card, so a reaction never grants more than the button would.
func (s *Server) decideApprovalAs(r *http.Request, me, decision string) (any, error) {
	body := struct {
		Decision string `json:"decision"`
	}{Decision: decision}
	if body.Decision != "approve" && body.Decision != "deny" {
		return nil, fail(http.StatusBadRequest, "decision must be approve or deny")
	}
	var out model.Approval
	var resume string
	var start bool
	err := s.update(me, func(t *tx) error {
		ap := t.db.Approval(r.PathValue("id"))
		if ap == nil {
			return fail(http.StatusNotFound, "Unknown approval")
		}
		w, err := memberWorld(t.db, ap.GuildID, me)
		if err != nil {
			return fail(http.StatusNotFound, "Unknown approval")
		}
		if pd := companionPlanDraftForApproval(t.db, ap.ID); pd != nil {
			// A drafted custom plan: only the child's parent (owner or guardian) may decide it, and only once.
			if err := companionParentCheck(t, pd.WorkspaceID, pd.KidID, me, "companion.plan_draft_decide"); err != nil {
				return err
			}
			if ap.Status != "pending" || pd.Status != "pending" {
				return fail(http.StatusConflict, "This plan draft was already decided")
			}
			if _, err := companionDecidePlanDraft(t, pd, me, body.Decision == "approve"); err != nil {
				return err
			}
			if a2 := t.db.Approval(ap.ID); a2 != nil {
				out = *a2
			}
			return nil
		}
		if companionIsTimeRequestApproval(t.db, ap.ID) {
			// A child's time-extension card: the listed guardian, the Workspace Owner, or an adult with
			// Approve Child Requests / Administrator may decide it. Kids and plain Standard Users are refused.
			if err := companionDecideCheck(t, ap, me); err != nil {
				return err
			}
		} else if err := t.guard(ap.GuildID, "approval.decide", ap.Summary, guardrails.CanDecideApproval(*w, me, ap.ApproverID)); err != nil {
			return err
		}
		minorReq := false
		if reqU := w.Users[ap.RequesterID]; reqU != nil {
			if reqU.IsMinor {
				minorReq = true
			} else if reqU.AccountType == model.Agent && reqU.OwnerID != nil {
				if own := w.Users[*reqU.OwnerID]; own != nil && own.IsMinor {
					minorReq = true
				}
			}
		}
		if minorReq {
			eff := effective(w, me)
			childCard := companionIsTimeRequestApproval(t.db, ap.ID)
			g := t.db.Guild(ap.GuildID)
			ownerOK := childCard && ((g != nil && g.OwnerID == me) || t.db.ServerOwner() == me || perms.Has(eff, perms.Administrator))
			if !ownerOK && !perms.Has(eff, perms.ApproveChildRequests) {
				return t.guard(ap.GuildID, "approval.decide", ap.Summary, guardrails.Verdict(fmt.Errorf("You need Approve Child Requests to decide this")))
			}
		} else if !perms.Has(effective(w, me), perms.ApproveJobs) {
			return t.guard(ap.GuildID, "approval.decide", ap.Summary, guardrails.Verdict(fmt.Errorf("You need Approve Jobs to decide this")))
		}
		if ap.Status != "pending" {
			return fail(http.StatusConflict, "Already decided")
		}
		ap.Status = map[bool]string{true: "approved", false: "denied"}[body.Decision == "approve"]
		now := t.db.NowISO()
		ap.DecidedAt = &now
		t.audit(ap.GuildID, "approval.decide", ap.Summary, ap.Status, "allowed")
		t.emit("APPROVAL_UPDATE", *ap, audGuild(t.db, ap.GuildID, 0))
		out = *ap
		resume, start = t.resumeAfterDecision(ap, t.db.User(me).DisplayName)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if start {
		s.startJob(resume) // only now does the held job reach a worker
	}
	return out, nil
}

// ---------------------------------------------------------------- the signing ceremony (G3-55)

// signingBody is the 202 a set B write that needs a signature answers with. The GUI opens the FX9 popup flow with
// the request id; the tab is never navigated and no page this server serves assigns a location.
type signingBody struct {
	SigningRequest string `json:"signing_request"`
}

// signingState carries the signing answer a set B write produced out to the writer that answers it.
type signingState struct {
	need *SigningRequired
}

// apiSigning is api for a set B writer whose answer may be a signing ceremony: a *SigningRequired becomes
// 202 {"signing_request":"<id>"} and nothing else. Every other answer passes through untouched.
func (s *Server) apiSigning(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := &signingState{}
		inner := s.api(func(r *http.Request, me string) (any, error) {
			out, err := h(r, me)
			var need *SigningRequired
			if errors.As(err, &need) {
				st.need = need
			}
			return out, err
		})
		inner(&signingWriter{ResponseWriter: w, state: st}, r)
	}
}

// signingWriter rewrites the answer apiSigning's handler produced into the 202 signing answer.
type signingWriter struct {
	http.ResponseWriter
	state *signingState
	done  bool
}

func (m *signingWriter) WriteHeader(code int) {
	if m.state.need != nil && !m.done {
		m.done = true
		m.Header().Set("Content-Type", "application/json")
		m.ResponseWriter.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(m.ResponseWriter).Encode(signingBody{SigningRequest: m.state.need.RequestID})
		return
	}
	m.ResponseWriter.WriteHeader(code)
}

func (m *signingWriter) Write(b []byte) (int, error) {
	if m.done {
		return len(b), nil
	}
	return m.ResponseWriter.Write(b)
}

// createAgent lets an authenticated adult create a new agent profile (e.g., from New Agent Chat when no agents exist yet).
func (s *Server) createAgent(r *http.Request, me string) (any, error) {
	var body struct {
		DisplayName   string `json:"display_name"`
		Title         string `json:"title"`
		Model         string `json:"model"`
		AgentSoftware string `json:"agent_software"`
		OwnLine       bool   `json:"own_line"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	agentSoftware, okAgent := workers.NormalizeAgent(body.AgentSoftware)
	if !okAgent {
		return nil, fail(http.StatusBadRequest, "Unknown agent choice. Pick the local model, Hermes, OpenCode or OpenClaw.")
	}
	if body.OwnLine && !ownLineAllowed(agentSoftware) {
		return nil, fail(http.StatusBadRequest, ownLineRefusal)
	}
	name := strings.TrimSpace(body.DisplayName)
	if name == "" {
		return nil, fail(http.StatusBadRequest, "Please give your bot a name")
	}
	if len(name) > 40 {
		return nil, fail(http.StatusBadRequest, "Agent name must be 40 characters or fewer")
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		title = "Personal Assistant (Lead model)"
	}
	modelName := strings.TrimSpace(body.Model)
	if modelName == "" {
		modelName = "auto"
	}
	var created *model.User
	err := s.update(me, func(t *tx) error {
		actor := t.db.User(me)
		if actor == nil || actor.AccountType != model.Human || actor.IsMinor {
			return fail(http.StatusForbidden, "Only adult members can create agents")
		}
		ownerID := me
		slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
		if slug == "" {
			slug = "agent"
		}
		u := &model.User{
			ID:          t.db.ID("a"),
			Username:    slug,
			DisplayName: name,
			AccountType: model.Agent,
			AvatarColor: "#14b8a6",
			Status:      "online",
			OwnerID:     &ownerID,
			Agent: &model.AgentInfo{
				Title:             title,
				Model:             modelName,
				Host:              "local-node",
				ContextWindow:     32768,
				OutputReservation: 4096,
				ContextUsed:       0,
				Tools:             []string{"read_file", "search_web"},
			},
		}
		if agentSoftware != "" || body.OwnLine {
			if err := s.botProfiles.Set(u.ID, BotProfileMeta{AgentSoftware: agentSoftware, OwnLine: body.OwnLine}); err != nil {
				return botProfileSaveFailed()
			}
		}
		t.db.AddUser(u)
		for _, g := range t.db.GuildsOf(me) {
			roles := []string{}
			if g.Template != nil {
				if tpl := t.db.Seed.TemplateByID(*g.Template); tpl != nil && tpl.Assign.Agent != "" {
					if rid := g.ID + "-r-" + tpl.Assign.Agent; t.db.Role(rid) != nil {
						roles = []string{rid}
					}
				}
			}
			t.db.AddMember(&model.Member{GuildID: g.ID, UserID: u.ID, Roles: roles, JoinedAt: t.db.NowISO()})
		}
		created = u
		return nil
	})
	if err != nil {
		return nil, err
	}
	if created != nil && created.Agent != nil {
		out := *created
		ag := *created.Agent
		out.Agent = &ag
		s.botProfiles.applyToUser(&out)
		s.decorateAgent(&out)
		return &out, nil
	}
	return created, nil
}
