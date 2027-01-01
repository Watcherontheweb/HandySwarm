package server

import (
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// Chat-only access for people who are not administrators.
//
// An administrator is the server owner, a workspace owner, or a person holding the Administrator permission in a
// workspace they belong to. Everyone else who signs in (other adults and every minor) is chat-only: they see the
// rooms of their workspaces and the direct chats with bots, narrowed by the lists an administrator saved for them
// (Members & roles > Chat access). The same limits are enforced here on the server, for pages and for API calls.

func isAppAdmin(db *store.DB, uid string) bool {
	u := db.User(uid)
	if u == nil || u.AccountType != model.Human {
		return false
	}
	if db.ServerOwner() == uid {
		return true
	}
	for _, g := range db.GuildsOf(uid) {
		if g.OwnerID == uid {
			return true
		}
		if w := db.World(g.ID); w != nil && w.Members[uid] != nil && perms.Has(effective(w, uid), perms.Administrator) {
			return true
		}
	}
	return false
}

func chatOnly(db *store.DB, uid string) bool {
	u := db.User(uid)
	return u != nil && u.AccountType == model.Human && !isAppAdmin(db, uid)
}

// managesChatAccess: who may set a workspace's members' chat access.
func managesChatAccess(db *store.DB, gid, me string) bool {
	g := db.Guild(gid)
	if g == nil || db.Member(gid, me) == nil {
		return false
	}
	u := db.User(me)
	if u == nil || u.AccountType != model.Human || u.IsMinor {
		return false
	}
	if g.OwnerID == me || db.ServerOwner() == me {
		return true
	}
	w := db.World(gid)
	return w != nil && perms.Has(effective(w, me), perms.Administrator)
}

func inList(list []string, id string) bool { return store.Contains(list, id) }

// roomAllowedForChatOnly: the room is in a workspace the person belongs to and, when a room list was saved for
// them, is on that list.
func roomAllowedForChatOnly(db *store.DB, c *model.Channel, me string) bool {
	if c.GuildID == nil || db.Member(*c.GuildID, me) == nil {
		return false
	}
	if list, ok := db.ChatRoomList(me); ok {
		return inList(list, c.ID)
	}
	return true
}

// botAllowedForChatOnly: when a bot list was saved for the person, the bot is on it.
func botAllowedForChatOnly(db *store.DB, botID, me string) bool {
	if list, ok := db.ChatBotList(me); ok {
		return inList(list, botID)
	}
	return true
}

func dmPartnerOf(c *model.Channel, me string) string {
	for _, r := range c.Recipients {
		if r != me {
			return r
		}
	}
	return ""
}

// channelAllowedForChatOnly covers rooms and direct chats.
func channelAllowedForChatOnly(db *store.DB, c *model.Channel, me string) bool {
	if c.Kind == "dm" {
		p := dmPartnerOf(c, me)
		if u := db.User(p); p != "" && u != nil && u.AccountType == model.Agent {
			return botAllowedForChatOnly(db, p, me)
		}
		if isPersonDM(db, c) {
			return peopleCanDM(db, c.Recipients[0], c.Recipients[1])
		}
		return true
	}
	return roomAllowedForChatOnly(db, c, me)
}

// filterReadyChatOnly narrows READY for a chat-only person and tells the page that this person is chat-only.
func (s *Server) filterReadyChatOnly(db *store.DB, me string, r *model.ReadyPayload) {
	if !chatOnly(db, me) {
		return
	}
	r.ChatOnly = true
	rooms, roomsLimited := db.ChatRoomList(me)
	bots, botsLimited := db.ChatBotList(me)
	r.RoomsLimited, r.BotsLimited = roomsLimited, botsLimited
	if roomsLimited {
		r.AllowedRooms = append([]string{}, rooms...)
	}
	if botsLimited {
		r.AllowedBots = append([]string{}, bots...)
		// A permitted bot is listed even before the first chat with it, and even if it is not in their workspace.
		have := map[string]bool{}
		for _, u := range r.Users {
			have[u.ID] = true
		}
		for _, id := range bots {
			if u := db.User(id); u != nil && u.AccountType == model.Agent && !have[id] && !s.botProfiles.isDeleted(id) {
				r.Users = append(r.Users, *u)
				have[id] = true
			}
		}
	}
	keep := map[string]bool{}
	parents := map[string]bool{}
	var chans []model.Channel
	for _, c := range r.Channels {
		if c.Kind == "category" {
			continue
		}
		if channelAllowedForChatOnly(db, &c, me) {
			keep[c.ID] = true
			if c.ParentID != nil {
				parents[*c.ParentID] = true
			}
			if c.Kind == "text" && c.GuildID != nil {
				keep["g:"+*c.GuildID] = true
			}
		}
	}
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
	if chans == nil {
		chans = []model.Channel{}
	}
	r.Channels = chans
	// Workspaces with no room left for this person are hidden, unless they hold delegated workspace permissions there.
	guilds := r.Guilds[:0]
	visible := map[string]bool{}
	for _, g := range r.Guilds {
		hasDelegated := false
		if w := db.World(g.ID); w != nil && w.Members[me] != nil {
			eff := effective(w, me)
			hasDelegated = perms.Has(eff, perms.ManageRoles) || perms.Has(eff, perms.ViewAuditLog) || perms.Has(eff, perms.InviteMembers) || perms.Has(eff, perms.AddAgents)
		}
		if keep["g:"+g.ID] || hasDelegated {
			guilds = append(guilds, g)
			visible[g.ID] = true
		}
	}
	r.Guilds = guilds
	var layout []model.LayoutItem
	for _, l := range r.Layout {
		if l.Kind == "folder" {
			var gs []string
			for _, g := range l.Guilds {
				if visible[g] {
					gs = append(gs, g)
				}
			}
			if len(gs) > 0 {
				l.Guilds = gs
				layout = append(layout, l)
			}
		} else if visible[l.ID] {
			layout = append(layout, l)
		}
	}
	if layout == nil {
		layout = []model.LayoutItem{}
	}
	r.Layout = layout
	// Jobs belong to the admin pages. Approvals stay only where this person asked or decides: those show as cards
	// inside chat, so a guardian who is not an administrator can still answer their child's request there.
	r.Jobs = []model.Job{}
	aps := []model.Approval{}
	for _, a := range r.Approvals {
		if a.ApproverID == me || a.RequesterID == me {
			aps = append(aps, a)
		}
	}
	r.Approvals = aps
}

// ---------------------------------------------------------------- chat access settings (administrators)

type chatAccessMember struct {
	UserID       string   `json:"user_id"`
	Rooms        []string `json:"rooms"`
	RoomsLimited bool     `json:"rooms_limited"`
	Bots         []string `json:"bots"`
	BotsLimited  bool     `json:"bots_limited"`
}

// getChatAccess is GET /api/guilds/{id}/chat-access.
func (s *Server) getChatAccess(r *http.Request, me string) (any, error) {
	gid := r.PathValue("id")
	var out []chatAccessMember
	err := s.view(func(db *store.DB) error {
		if db.Guild(gid) == nil || db.Member(gid, me) == nil {
			return fail(http.StatusNotFound, "Unknown workspace")
		}
		if !managesChatAccess(db, gid, me) {
			return fail(http.StatusForbidden, "Only an administrator can see chat access")
		}
		out = []chatAccessMember{}
		for _, m := range db.MemberRowsOf(gid) {
			u := db.User(m.UserID)
			if u == nil || u.AccountType != model.Human || isAppAdmin(db, u.ID) {
				continue
			}
			e := chatAccessMember{UserID: u.ID, Rooms: []string{}, Bots: []string{}}
			if l, ok := db.ChatRoomList(u.ID); ok {
				e.Rooms, e.RoomsLimited = l, true
			}
			if l, ok := db.ChatBotList(u.ID); ok {
				e.Bots, e.BotsLimited = l, true
			}
			out = append(out, e)
		}
		return nil
	})
	return map[string]any{"members": out}, err
}

// putChatAccess is PUT /api/guilds/{id}/chat-access/{uid} {"rooms": [...]|null, "bots": [...]|null}.
// rooms lists rooms of this workspace; null means every room. bots lists bots; null means every bot they can see.
func (s *Server) putChatAccess(r *http.Request, me string) (any, error) {
	gid, uid := r.PathValue("id"), r.PathValue("uid")
	var body struct {
		Rooms    *[]string `json:"rooms"`
		Bots     *[]string `json:"bots"`
		RoomsAll bool      `json:"rooms_all"`
		BotsAll  bool      `json:"bots_all"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out chatAccessMember
	err := s.update(me, func(t *tx) error {
		db := t.db
		if db.Guild(gid) == nil || db.Member(gid, me) == nil {
			return fail(http.StatusNotFound, "Unknown workspace")
		}
		if !managesChatAccess(db, gid, me) {
			return fail(http.StatusForbidden, "Only an administrator can change chat access")
		}
		u := db.User(uid)
		if u == nil || u.AccountType != model.Human || db.Member(gid, uid) == nil {
			return fail(http.StatusNotFound, "That person is not in this workspace")
		}
		if isAppAdmin(db, uid) {
			return fail(http.StatusBadRequest, "Administrators always have full access")
		}
		if body.RoomsAll && body.Rooms == nil {
			all := []string{}
			for _, c := range db.ChannelsOf(gid) {
				if c.Kind == "text" {
					all = append(all, c.ID)
				}
			}
			body.Rooms = &all
		}
		if body.BotsAll {
			db.SetChatBotList(uid, nil)
		}
		if body.Rooms != nil {
			inGuild := map[string]bool{}
			for _, c := range db.ChannelsOf(gid) {
				if c.Kind == "text" {
					inGuild[c.ID] = true
				}
			}
			next := []string{}
			// Keep this person's choices for rooms in other workspaces. With no saved list yet, those rooms were
			// all allowed, so they are carried over.
			if old, ok := db.ChatRoomList(uid); ok {
				for _, id := range old {
					if !inGuild[id] {
						next = append(next, id)
					}
				}
			} else {
				for _, g := range db.GuildsOf(uid) {
					if g.ID == gid {
						continue
					}
					for _, c := range db.ChannelsOf(g.ID) {
						if c.Kind == "text" {
							next = append(next, c.ID)
						}
					}
				}
			}
			for _, id := range *body.Rooms {
				if !inGuild[id] {
					return fail(http.StatusBadRequest, "That room is not in this workspace")
				}
				if !inList(next, id) {
					next = append(next, id)
				}
			}
			if body.RoomsAll {
				// Back to every room: drop the list when nothing elsewhere is narrowed.
				all := true
				for _, g := range db.GuildsOf(uid) {
					for _, c := range db.ChannelsOf(g.ID) {
						if c.Kind == "text" && !inList(next, c.ID) {
							all = false
						}
					}
				}
				if all {
					next = nil
				}
			}
			db.SetChatRoomList(uid, next)
		}
		if body.Bots != nil {
			next := []string{}
			for _, id := range *body.Bots {
				b := db.User(id)
				if b == nil || b.AccountType != model.Agent {
					return fail(http.StatusBadRequest, "That is not a bot")
				}
				if !inList(next, id) {
					next = append(next, id)
				}
			}
			db.SetChatBotList(uid, next)
		}
		out = chatAccessMember{UserID: uid, Rooms: []string{}, Bots: []string{}}
		if l, ok := db.ChatRoomList(uid); ok {
			out.Rooms, out.RoomsLimited = l, true
		}
		if l, ok := db.ChatBotList(uid); ok {
			out.Bots, out.BotsLimited = l, true
		}
		t.audit(gid, "chat_access.update", u.DisplayName, "Rooms and bots this person may use in chat", "allowed")
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- the gate

func chatOnlyAPIAllowed(method, p string) bool {
	switch {
	case strings.HasPrefix(p, "/api/auth/"):
		return true
	case p == "/api/gateway/ready", p == "/api/gateway/poll", p == "/ws":
		return true
	case strings.HasPrefix(p, "/api/channels/") && strings.HasSuffix(p, "/messages") && (method == "GET" || method == "POST"):
		return true
	case strings.HasPrefix(p, "/api/agent-actions/") && strings.Count(p, "/") == 4 && method == "POST":
		return true // confirm, cancel or undo a settings-change card shown in chat (the handler checks who asked and the toggle)
	case strings.HasPrefix(p, "/api/approvals/") && method == "POST":
		return true // deciding a request card shown in chat (the handler checks who may decide)
	case p == "/api/users/@me/channels" && method == "POST":
		return true
	case p == "/api/users/@me/private-contacts" && method == "GET":
		return true
	case strings.HasPrefix(p, "/api/bots/") && strings.HasSuffix(p, "/history") && method == "GET":
		return true
	case p == "/api/node/v1/dock/badges" && (method == "GET" || method == "HEAD"):
		return true // chat sandbox badges, without admin dock details
	case p == "/api/node/v1/voice/speak" && method == "POST":
		return true // read-aloud in chat
	case p == "/api/node/v1/voice/transcribe" && method == "POST":
		return true // chat microphone dictation through the local speech-to-text server
	case p == "/api/node/v1/voice/config" && (method == "GET" || method == "HEAD"):
		return true // read voice config for read-aloud
	case strings.HasPrefix(p, "/api/node/v1/audio/") && (method == "GET" || method == "HEAD"):
		return true // audio playback in chat
	case isDelegatedGuildAPI(method, p):
		return true // the handler enforces the specific role permission bit
	case isChatWaveAPI(method, p):
		return true // chat features; each handler checks room access and the permission bit
	}
	return false
}

// isChatWaveAPI matches the chat-wave endpoints. Handlers enforce room visibility, chat-access lists and the
// permission bit (Manage Messages, Manage Rooms, Attach Files, Manage Workspace, Remove Members).
func isChatWaveAPI(method, p string) bool {
	switch {
	case (p == "/api/support/preview" || p == "/api/support/send" || p == "/api/support/recording" || p == "/api/support/followups") && method == "POST":
		return true
	case p == "/api/users/@me/prefs" && (method == "GET" || method == "PUT"):
		return true
	case p == "/api/search" && method == "GET":
		return true
	case strings.HasPrefix(p, "/api/attachments/") && method == "GET":
		return true
	case p == "/api/engines/paid" && method == "GET":
		return true
	case strings.HasPrefix(p, "/api/auth/passkey/register/"):
		return true
	case p == "/api/auth/passkeys" && method == "GET":
		return true
	case strings.HasPrefix(p, "/api/auth/passkeys/") && method == "DELETE":
		return true
	}
	if strings.HasPrefix(p, "/api/channels/") {
		parts := strings.Split(strings.TrimPrefix(p, "/api/channels/"), "/")
		switch len(parts) {
		case 1:
			return method == "PATCH" || method == "DELETE" // Manage Rooms checked in the handler
		case 2:
			if parts[1] == "messages" {
				return false
			}
			return (parts[1] == "attachments" && method == "POST") || (parts[1] == "pins" && method == "GET")
		case 3:
			if parts[1] == "messages" {
				return method == "PATCH" || method == "DELETE"
			}
			return parts[1] == "pins" && (method == "PUT" || method == "DELETE")
		case 4:
			return parts[1] == "messages" && parts[3] == "history" && method == "GET"
		case 5:
			return parts[1] == "messages" && parts[3] == "reactions" && (method == "PUT" || method == "DELETE" || method == "GET")
		}
		return false
	}
	if strings.HasPrefix(p, "/api/guilds/") {
		parts := strings.Split(strings.TrimPrefix(p, "/api/guilds/"), "/")
		switch {
		case len(parts) == 1 && method == "PATCH":
			return true // Manage Workspace checked in the handler
		case len(parts) == 2 && parts[1] == "channels" && method == "POST":
			return true
		case len(parts) == 3 && parts[1] == "channels" && parts[2] == "positions" && method == "PATCH":
			return true
		case len(parts) == 3 && parts[1] == "members" && method == "DELETE":
			return true // Remove Members checked in the handler
		}
	}
	return false
}

// isDelegatedGuildAPI matches workspace endpoints governed by specific role permission bits
// (Invite Members, View Audit Log, Manage Roles, Add Agents) so non-admins granted those switches can use them.
func isDelegatedGuildAPI(method, p string) bool {
	if !strings.HasPrefix(p, "/api/guilds/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/api/guilds/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[0] == "" {
		return false
	}
	switch {
	case len(parts) == 2 && parts[1] == "invites" && method == "POST":
		return true
	case len(parts) == 2 && parts[1] == "audit-log" && method == "GET":
		return true
	case len(parts) == 2 && parts[1] == "roles" && method == "POST":
		return true
	case len(parts) == 3 && parts[1] == "roles" && parts[2] != "" && (method == "PATCH" || method == "DELETE"):
		return true
	case len(parts) == 5 && parts[1] == "members" && parts[2] != "" && parts[3] == "roles" && parts[4] != "" && (method == "PUT" || method == "DELETE"):
		return true
	case len(parts) == 2 && parts[1] == "agents" && method == "POST":
		return true
	}
	return false
}

// chatOnlySettingsPageAllowed lets a non-admin open only the specific workspace settings tab
// that their granted role permission allows (never admin-only tabs or pages).
func chatOnlySettingsPageAllowed(db *store.DB, p, me string) bool {
	c := path.Clean("/" + p)
	if !strings.HasPrefix(c, "/settings/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(c, "/settings/"), "/")
	if len(parts) != 2 || parts[0] == "" {
		return false
	}
	gid, tab := parts[0], parts[1]
	w := db.World(gid)
	if w == nil || w.Members[me] == nil {
		return false
	}
	eff := effective(w, me)
	switch tab {
	case "roles":
		return perms.Has(eff, perms.ManageRoles)
	case "members":
		return perms.Has(eff, perms.ManageRoles) || perms.Has(eff, perms.InviteMembers) || perms.Has(eff, perms.AddAgents) || perms.Has(eff, perms.ManageWorkspace)
	case "audit":
		return perms.Has(eff, perms.ViewAuditLog)
	}
	return false
}

func chatOnlyPageAllowed(p string) bool {
	c := path.Clean("/" + p)
	return c == "/" || c == "/channels" || strings.HasPrefix(c, "/channels/")
}

// chatOnlyGate refuses admin pages and admin API calls for chat-only people.
func (s *Server) chatOnlyGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		api := isAPIPath(p) || p == "/ws"
		if api && chatOnlyAPIAllowed(r.Method, p) && !(strings.HasPrefix(p, "/api/bots/") || p == "/api/users/@me/channels") {
			next.ServeHTTP(w, r)
			return
		}
		if !api && (chatOnlyPageAllowed(p) || path.Ext(p) != "") {
			next.ServeHTTP(w, r)
			return
		}
		me, _, ok := s.sessionFrom(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		limited := false
		settingsAllowed := false
		_ = s.view(func(db *store.DB) error {
			limited = chatOnly(db, me)
			if limited && !api {
				settingsAllowed = chatOnlySettingsPageAllowed(db, p, me)
			}
			return nil
		})
		if !limited || settingsAllowed {
			next.ServeHTTP(w, r)
			return
		}
		if api {
			if chatOnlyAPIAllowed(r.Method, p) {
				next.ServeHTTP(w, r) // the handler itself checks permissions/bot access
				return
			}
			if r.Method == http.MethodPost && strings.HasPrefix(p, "/api/node/v1/dock/instances") {
				s.auditDockRefusal(r, me)
			}
			if strings.HasPrefix(p, "/api/guilds/") && (strings.Contains(p, "/companion") || strings.HasSuffix(p, "/companions") || strings.Contains(p, "/companions/")) {
				s.auditCompanionRefusal(r, me)
			}
			writeErr(w, http.StatusForbidden, "This is only for administrators. Your account can use chat.")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Chat only</title><body><h1>This page is only for administrators</h1><p>Your account can use chat: the rooms you are allowed into and the bots you may talk with.</p><p><a href="/channels/@me">Go to chat</a></p>`))
	})
}

// auditDockRefusal records a non-administrator's refused attempt to launch a
// docked agent (Agent Dock is administrator-only; unsandboxed launches are
// for adult administrators only).
func (s *Server) auditDockRefusal(r *http.Request, me string) {
	mode := ""
	if r.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		var body struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(b, &body)
		mode = strings.ToLower(strings.TrimSpace(body.Mode))
	}
	if mode == "" {
		mode = "sandboxed"
	}
	action := "dock.agent.launch_refused"
	if mode == "unsandboxed" {
		action = "dock.agent.unsandboxed_refused"
	}
	_ = s.opt.Store.Update(func(db *store.DB) error {
		gid := ""
		if gs := db.GuildsOf(me); len(gs) > 0 {
			gid = gs[0].ID
		}
		db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: gid, ActorID: me, Action: action, Target: r.URL.Path, Detail: "requested=" + mode + ": caller is not an administrator (Agent Dock is administrator-only)", Outcome: "blocked", CreatedAt: db.NowISO()})
		return nil
	})
}

// auditCompanionRefusal records a chat-only account's (Kid or plain Standard User) refused attempt
// to reach a parent Kids' Companion endpoint. Only the method and route are logged, never report contents.
func (s *Server) auditCompanionRefusal(r *http.Request, me string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/guilds/"), "/")
	gid := ""
	if len(parts) > 0 {
		gid = parts[0]
	}
	kid := ""
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "kids" {
			kid = parts[i+1]
		}
	}
	_ = s.opt.Store.Update(func(db *store.DB) error {
		if gid == "" || db.Guild(gid) == nil {
			if gs := db.GuildsOf(me); len(gs) > 0 {
				gid = gs[0].ID
			}
		}
		db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: gid, ActorID: me, Action: "companion.access", Target: kid, Detail: "Refused " + r.Method + " " + r.URL.Path + ": Kids and plain Standard Users cannot see or change parental controls", Outcome: "blocked", CreatedAt: db.NowISO()})
		return nil
	})
}
