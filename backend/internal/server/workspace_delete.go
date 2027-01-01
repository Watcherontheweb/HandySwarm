package server

import (
	"net/http"

	"skeinworks/shim/internal/model"
)

// deleteWorkspace is DELETE /api/guilds/{id}: only the workspace owner or the
// server owner deletes it. Bots and direct chats remain.
func (s *Server) deleteWorkspace(r *http.Request, me string) (any, error) {
	gid := r.PathValue("gid")
	err := s.update(me, func(t *tx) error {
		g := t.db.Guild(gid)
		if g == nil {
			return fail(http.StatusNotFound, "Workspace not found")
		}
		u := t.db.User(me)
		if u == nil || u.AccountType != model.Human || u.IsMinor || (g.OwnerID != me && t.db.ServerOwner() != me) {
			return fail(http.StatusForbidden, "Only the owner can delete this workspace")
		}
		name := g.Name
		t.db.RemoveGuild(gid)
		layout := t.db.Layout()
		kept := make([]model.LayoutItem, 0, len(layout))
		for _, l := range layout {
			if l.Kind == "folder" {
				rest := []string{}
				for _, id := range l.Guilds {
					if id != gid {
						rest = append(rest, id)
					}
				}
				l.Guilds = rest
			} else if l.ID == gid {
				continue
			}
			kept = append(kept, l)
		}
		t.db.SetLayout(kept)
		t.audit("", "workspace.delete", name, "Workspace deleted", "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]bool{"deleted": true}, nil
}
