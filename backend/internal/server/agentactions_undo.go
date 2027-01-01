package server

import (
	"encoding/json"
	"net/http"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// Workspaces archived by an undo stay in the database with all their rooms and
// history; they are only hidden. Restoring brings them back unchanged.
const archivedWorkspacesPref = "agent_actions_archived_workspaces"

func archivedWorkspaces(db *store.DB) map[string]bool {
	out := map[string]bool{}
	if v, ok := db.UserPref("_server", archivedWorkspacesPref); ok {
		var ids []string
		_ = json.Unmarshal([]byte(v), &ids)
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func setWorkspaceArchived(db *store.DB, gid string, archived bool) {
	cur := archivedWorkspaces(db)
	if archived {
		cur[gid] = true
	} else {
		delete(cur, gid)
	}
	ids := []string{}
	for id := range cur {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	db.SetUserPref("_server", archivedWorkspacesPref, string(b))
}

// hideArchivedWorkspaces removes archived workspaces from the page's starting data.
func hideArchivedWorkspaces(db *store.DB, r *model.ReadyPayload) {
	gone := archivedWorkspaces(db)
	if len(gone) == 0 {
		return
	}
	guilds := r.Guilds[:0]
	for _, g := range r.Guilds {
		if !gone[g.ID] {
			guilds = append(guilds, g)
		}
	}
	r.Guilds = guilds
	chans := r.Channels[:0]
	for _, c := range r.Channels {
		if c.GuildID == nil || !gone[*c.GuildID] {
			chans = append(chans, c)
		}
	}
	r.Channels = chans
	layout := make([]model.LayoutItem, 0, len(r.Layout))
	for _, l := range r.Layout {
		if l.Kind == "guild" && gone[l.ID] {
			continue
		}
		if len(l.Guilds) > 0 {
			keep := l.Guilds[:0]
			for _, id := range l.Guilds {
				if !gone[id] {
					keep = append(keep, id)
				}
			}
			l.Guilds = keep
		}
		layout = append(layout, l)
	}
	r.Layout = layout
}

func (s *Server) aaWorkspaceHidden(gid string) bool {
	hidden := false
	_ = s.view(func(db *store.DB) error { hidden = archivedWorkspaces(db)[gid]; return nil })
	return hidden
}

// aaArchiveWorkspace hides a workspace without deleting anything.
func (s *Server) aaArchiveWorkspace(me, gid string, archived bool) error {
	return s.update(me, func(t *tx) error {
		u := t.db.User(me)
		g := t.db.Guild(gid)
		if g == nil {
			return fail(http.StatusNotFound, "Unknown workspace")
		}
		if u == nil || u.AccountType != model.Human || u.IsMinor {
			return fail(http.StatusForbidden, "Only an adult person can remove a workspace")
		}
		if owner := t.db.ServerOwner(); owner != "" && owner != me && g.OwnerID != me {
			return fail(http.StatusForbidden, "Only the owner can remove a workspace")
		}
		if archived {
			visible := 0
			hidden := archivedWorkspaces(t.db)
			for _, w := range t.db.GuildsOf(me) {
				if !hidden[w.ID] {
					visible++
				}
			}
			if visible <= 1 && !hidden[gid] {
				return fail(http.StatusBadRequest, "This is your only workspace, so it can't be removed")
			}
		}
		setWorkspaceArchived(t.db, gid, archived)
		action, detail := "workspace.archive", "Workspace archived (its rooms and history are kept)"
		if !archived {
			action, detail = "workspace.restore", "Workspace restored"
		}
		t.audit(gid, action, g.Name, detail, "allowed")
		t.emit("WORKSPACE_ARCHIVE", map[string]any{"id": gid, "archived": archived}, audGuild(t.db, gid, 0))
		return nil
	})
}

func (s *Server) aaArchiveBot(me, botID string, archived bool) error {
	_, err := s.callAPI(s.patchAgent, me, "PATCH", "/api/agents/"+botID, map[string]string{"id": botID}, map[string]any{"archived": archived})
	return err
}

// aaLiveRooms counts the rooms of a workspace that are not deleted.
func (s *Server) aaLiveRooms(gid string) int {
	n := 0
	_ = s.view(func(db *store.DB) error {
		gone := db.RoomTombstones()
		for _, c := range db.ChannelsOf(gid) {
			if c.Kind == "text" && !gone[c.ID] {
				n++
			}
		}
		return nil
	})
	return n
}

func (s *Server) aaRoomWorkspace(cid string) (string, string) {
	gid, name := "", ""
	_ = s.view(func(db *store.DB) error {
		if c := db.Channel(cid); c != nil && c.GuildID != nil {
			gid = *c.GuildID
			if g := db.Guild(gid); g != nil {
				name = g.Name
			}
		}
		return nil
	})
	return gid, name
}
