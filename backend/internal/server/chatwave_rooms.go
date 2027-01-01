package server

import (
	"bytes"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"net/http"
	"strings"


	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

func imageConfig(data []byte, ctype string) ([2]int, string, error) {
	if !safeInline[ctype] {
		return [2]int{}, "", errNoImage
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	return [2]int{cfg.Width, cfg.Height}, format, err
}

var errNoImage = &httpError{http.StatusBadRequest, "not an image"}

// attachmentDownload serves GET /api/attachments/{id} as bytes, after the same session checks as the JSON API.
func (s *Server) attachmentDownload(w http.ResponseWriter, r *http.Request) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	me, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if st, msg := s.checkPoP(w, r, sid); st != 0 {
		writeErr(w, st, msg)
		return
	}
	a, data, err := s.serveAttachment(r, me)
	if err != nil {
		var he *httpError
		if e, ok := err.(*httpError); ok {
			he = e
		}
		if he != nil {
			writeErr(w, he.status, he.msg)
		} else {
			writeErr(w, http.StatusInternalServerError, "Internal error")
		}
		return
	}
	disp := "attachment"
	if safeInline[a.ContentType] {
		disp = "inline"
	}
	w.Header().Set("Content-Type", a.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; sandbox")
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": a.Filename}))
	_, _ = w.Write(data)
}

// ---------------------------------------------------------------- rooms

func (s *Server) canManageRooms(db *store.DB, gid, me string) bool {
	w := db.World(gid)
	if w == nil || w.Members[me] == nil {
		return false
	}
	u := db.User(me)
	if u == nil || u.AccountType != model.Human {
		return false
	}
	if w.Guild.OwnerID == me || db.ServerOwner() == me {
		return true
	}
	return perms.Has(effective(w, me), perms.ManageRooms) || perms.Has(effective(w, me), perms.Administrator)
}

func cleanRoomName(name string, category bool) (string, error) {
	name = strings.TrimSpace(name)
	if !category {
		name = strings.ToLower(strings.Join(strings.Fields(name), "-"))
	}
	if name == "" {
		return "", fail(http.StatusBadRequest, "Give the room a name")
	}
	if len([]rune(name)) > 100 {
		return "", fail(http.StatusBadRequest, "Room names can be at most 100 characters")
	}
	return name, nil
}

// maxRoomTopic is the longest room topic, in characters (shared by createRoom and patchRoom).
const maxRoomTopic = 1024

// roomParentOK reports whether parentID names a live category in workspace gid, the only thing a text room may
// sit under. createRoom, patchRoom and reorderRooms all use it.
func roomParentOK(db *store.DB, gid, parentID string) bool {
	p := db.Channel(parentID)
	return p != nil && p.Kind == "category" && p.GuildID != nil && *p.GuildID == gid && !db.RoomTombstones()[p.ID]
}

// validIconColor accepts CSS hex colors (#rgb, #rgba, #rrggbb, #rrggbbaa), the form the app itself uses.
func validIconColor(c string) bool {
	if (len(c) != 4 && len(c) != 5 && len(c) != 7 && len(c) != 9) || c[0] != '#' {
		return false
	}
	for _, ch := range c[1:] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", ch) {
			return false
		}
	}
	return true
}

func (s *Server) createRoom(r *http.Request, me string) (any, error) {
	var body struct {
		Name     string  `json:"name"`
		Kind     string  `json:"kind"`
		ParentID *string `json:"parent_id"`
		Topic    string  `json:"topic"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Kind == "" {
		body.Kind = "text"
	}
	if body.Kind != "text" && body.Kind != "category" {
		return nil, fail(http.StatusBadRequest, "A room is either a text room or a category")
	}
	name, err := cleanRoomName(body.Name, body.Kind == "category")
	if err != nil {
		return nil, err
	}
	topic := strings.TrimSpace(body.Topic)
	if len([]rune(topic)) > maxRoomTopic {
		return nil, fail(http.StatusBadRequest, "The topic can be at most 1024 characters")
	}
	gid := r.PathValue("gid")
	var out model.Channel
	err = s.update(me, func(t *tx) error {
		if _, err := memberWorld(t.db, gid, me); err != nil {
			return err
		}
		if !s.canManageRooms(t.db, gid, me) {
			t.audit(gid, "room.create", name, "Needs Manage Rooms", "blocked")
			return fail(http.StatusForbidden, "You need Manage Rooms to create rooms")
		}
		if body.ParentID != nil && *body.ParentID != "" {
			if !roomParentOK(t.db, gid, *body.ParentID) {
				return fail(http.StatusBadRequest, "That category is not in this workspace")
			}
		} else {
			body.ParentID = nil
		}
		if body.Kind == "category" {
			body.ParentID = nil
		}
		pos := 0
		for _, c := range t.db.ChannelsOf(gid) {
			if c.Position >= pos {
				pos = c.Position + 1
			}
		}
		g := gid
		c := &model.Channel{ID: t.db.ID("c"), GuildID: &g, Name: name, Kind: body.Kind, ParentID: body.ParentID, Position: pos, Topic: topic}
		t.db.AddChannel(c)
		t.audit(gid, "room.create", name, c.Kind, "allowed")
		t.emit("CHANNEL_CREATE", *c, audGuild(t.db, gid, perms.ViewRooms))
		out = *c
		return nil
	})
	return out, err
}

func (s *Server) roomGuild(cid string) (model.Channel, error) {
	var ch model.Channel
	err := s.view(func(db *store.DB) error {
		c := db.Channel(cid)
		if c == nil || c.GuildID == nil || db.RoomTombstones()[cid] {
			return fail(http.StatusNotFound, "Unknown room")
		}
		ch = *c
		return nil
	})
	return ch, err
}

func (s *Server) patchRoom(r *http.Request, me string) (any, error) {
	var body struct {
		Name     *string `json:"name"`
		Topic    *string `json:"topic"`
		ParentID *string `json:"parent_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	ch, err := s.roomGuild(r.PathValue("cid"))
	if err != nil {
		return nil, err
	}
	gid := *ch.GuildID
	var out model.Channel
	err = s.update(me, func(t *tx) error {
		if !s.canManageRooms(t.db, gid, me) {
			t.audit(gid, "room.update", ch.Name, "Needs Manage Rooms", "blocked")
			return fail(http.StatusForbidden, "You need Manage Rooms to rename or edit rooms")
		}
		c := t.db.Channel(ch.ID)
		if body.Name != nil {
			n, err := cleanRoomName(*body.Name, c.Kind == "category")
			if err != nil {
				return err
			}
			c.Name = n
		}
		if body.Topic != nil {
			topic := strings.TrimSpace(*body.Topic)
			if len([]rune(topic)) > maxRoomTopic {
				return fail(http.StatusBadRequest, "The topic can be at most 1024 characters")
			}
			c.Topic = topic
		}
		if body.ParentID != nil && c.Kind == "text" {
			if *body.ParentID == "" {
				c.ParentID = nil
			} else {
				if !roomParentOK(t.db, gid, *body.ParentID) {
					return fail(http.StatusBadRequest, "That category is not in this workspace")
				}
				pid := *body.ParentID
				c.ParentID = &pid
			}
		}
		t.db.AddChannel(c)
		t.audit(gid, "room.update", c.Name, "Room settings changed", "allowed")
		t.emit("CHANNEL_UPDATE", *c, audGuild(t.db, gid, perms.ViewRooms))
		out = *c
		return nil
	})
	return out, err
}

func (s *Server) deleteRoom(r *http.Request, me string) (any, error) {
	ch, err := s.roomGuild(r.PathValue("cid"))
	if err != nil {
		return nil, err
	}
	gid := *ch.GuildID
	children := r.URL.Query().Get("children")
	err = s.update(me, func(t *tx) error {
		if !s.canManageRooms(t.db, gid, me) {
			t.audit(gid, "room.delete", ch.Name, "Needs Manage Rooms", "blocked")
			return fail(http.StatusForbidden, "You need Manage Rooms to delete rooms")
		}
		gone := t.db.RoomTombstones()
		if ch.Kind == "text" {
			live := 0
			for _, c := range t.db.ChannelsOf(gid) {
				if c.Kind == "text" && !gone[c.ID] {
					live++
				}
			}
			if live <= 1 {
				return fail(http.StatusBadRequest, "A workspace needs at least one room, so the last room cannot be deleted")
			}
		}
		t.db.TombstoneRoom(ch.ID, me)
		t.emit("CHANNEL_DELETE", map[string]string{"id": ch.ID, "guild_id": gid}, audGuild(t.db, gid, 0))
		if ch.Kind == "category" {
			for _, c := range t.db.ChannelsOf(gid) {
				if c.ParentID == nil || *c.ParentID != ch.ID || gone[c.ID] {
					continue
				}
				if children == "delete" {
					t.db.TombstoneRoom(c.ID, me)
					t.emit("CHANNEL_DELETE", map[string]string{"id": c.ID, "guild_id": gid}, audGuild(t.db, gid, 0))
				} else {
					c.ParentID = nil
					t.db.AddChannel(c)
					t.emit("CHANNEL_UPDATE", *c, audGuild(t.db, gid, perms.ViewRooms))
				}
			}
		}
		t.audit(gid, "room.delete", ch.Name, "Room deleted (its history is kept)", "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

func (s *Server) reorderRooms(r *http.Request, me string) (any, error) {
	var body struct {
		Items []struct {
			ID       string  `json:"id"`
			Position int     `json:"position"`
			ParentID *string `json:"parent_id"`
		} `json:"items"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	gid := r.PathValue("gid")
	err := s.update(me, func(t *tx) error {
		if _, err := memberWorld(t.db, gid, me); err != nil {
			return err
		}
		if !s.canManageRooms(t.db, gid, me) {
			return fail(http.StatusForbidden, "You need Manage Rooms to arrange rooms")
		}
		for _, it := range body.Items {
			c := t.db.Channel(it.ID)
			if c == nil || c.GuildID == nil || *c.GuildID != gid {
				return fail(http.StatusBadRequest, "That room is not in this workspace")
			}
			// Check the new parent before changing anything: channels are cached objects, so a change made
			// before a refusal would still be written when the transaction commits.
			var parent *string
			if c.Kind == "text" && it.ParentID != nil && *it.ParentID != "" {
				if !roomParentOK(t.db, gid, *it.ParentID) {
					return fail(http.StatusBadRequest, "That category is not in this workspace")
				}
				pid := *it.ParentID
				parent = &pid
			}
			c.Position = it.Position
			if c.Kind == "text" {
				c.ParentID = parent
			}
			t.db.AddChannel(c)
			t.emit("CHANNEL_UPDATE", *c, audGuild(t.db, gid, perms.ViewRooms))
		}
		t.audit(gid, "room.reorder", gid, "Rooms rearranged", "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

// ---------------------------------------------------------------- workspace and members

func (s *Server) hasGuildBit(db *store.DB, gid, me string, bit uint64) bool {
	w := db.World(gid)
	if w == nil || w.Members[me] == nil {
		return false
	}
	u := db.User(me)
	if u == nil || u.AccountType != model.Human {
		return false
	}
	if w.Guild.OwnerID == me || db.ServerOwner() == me {
		return true
	}
	return perms.Has(effective(w, me), bit) || perms.Has(effective(w, me), perms.Administrator)
}

func (s *Server) patchWorkspace(r *http.Request, me string) (any, error) {
	var body struct {
		Name      *string `json:"name"`
		IconColor *string `json:"icon_color"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	gid := r.PathValue("gid")
	var out model.Guild
	err := s.update(me, func(t *tx) error {
		if _, err := memberWorld(t.db, gid, me); err != nil {
			return err
		}
		if !s.hasGuildBit(t.db, gid, me, perms.ManageWorkspace) {
			t.audit(gid, "workspace.update", gid, "Needs Manage Workspace", "blocked")
			return fail(http.StatusForbidden, "You need Manage Workspace to change workspace settings")
		}
		g := t.db.Guild(gid)
		if body.Name != nil {
			n := strings.TrimSpace(*body.Name)
			if n == "" || len([]rune(n)) > 100 {
				return fail(http.StatusBadRequest, "The workspace name must be 1 to 100 characters")
			}
			g.Name = n
		}
		if body.IconColor != nil && *body.IconColor != "" {
			color := strings.TrimSpace(*body.IconColor)
			if !validIconColor(color) {
				return fail(http.StatusBadRequest, "The workspace color must be a hex color such as #e67e22")
			}
			g.IconColor = color
		}
		t.db.AddGuild(g)
		t.audit(gid, "workspace.update", g.Name, "Workspace settings changed", "allowed")
		t.emit("GUILD_UPDATE", *g, audGuild(t.db, gid, 0))
		out = *g
		return nil
	})
	return out, err
}

func (s *Server) removeMember(r *http.Request, me string) (any, error) {
	gid, uid := r.PathValue("gid"), r.PathValue("uid")
	err := s.update(me, func(t *tx) error {
		w, err := memberWorld(t.db, gid, me)
		if err != nil {
			return err
		}
		if !s.hasGuildBit(t.db, gid, me, perms.RemoveMembers) {
			t.audit(gid, "member.remove", uid, "Needs Remove Members", "blocked")
			return fail(http.StatusForbidden, "You need Remove Members to remove someone from this workspace")
		}
		if uid == me {
			return fail(http.StatusBadRequest, "Use Leave to leave a workspace yourself")
		}
		if t.db.Member(gid, uid) == nil {
			return fail(http.StatusNotFound, "That person is not in this workspace")
		}
		if w.Guild.OwnerID == uid || t.db.ServerOwner() == uid {
			return fail(http.StatusForbidden, "The owner cannot be removed from the workspace")
		}
		ctx := perms.Ctx{}
		_ = ctx
		if w.Guild.OwnerID != me && t.db.ServerOwner() != me {
			mine := highest(w, me)
			theirs := highest(w, uid)
			if theirs >= mine {
				return fail(http.StatusForbidden, "You can only remove members ranked below you")
			}
		}
		t.db.RemoveMember(gid, uid)
		name := uid
		if u := t.db.User(uid); u != nil {
			name = u.DisplayName
		}
		t.audit(gid, "member.remove", name, "Removed from the workspace", "allowed")
		t.emit("GUILD_MEMBER_REMOVE", map[string]string{"guild_id": gid, "user_id": uid}, audGuild(t.db, gid, 0))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

