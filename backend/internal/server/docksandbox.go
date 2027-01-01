package server

import (
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// DockActor describes a signed-in GUI account for Agent Dock sandbox decisions.
type DockActor struct {
	ID         string
	Known      bool
	Human      bool
	Minor      bool
	AdultAdmin bool
	Name       string
}

// DockActorInfo looks up a GUI account. AdultAdmin is an adult human who is
// the server owner, a workspace owner, or holds Administrator.
func (s *Server) DockActorInfo(uid string) DockActor {
	out := DockActor{ID: uid}
	if s == nil || uid == "" {
		return out
	}
	_ = s.view(func(db *store.DB) error {
		u := db.User(uid)
		if u == nil {
			return nil
		}
		out.Known = true
		out.Human = u.AccountType == model.Human
		out.Minor = u.IsMinor
		out.Name = u.DisplayName
		out.AdultAdmin = out.Human && !u.IsMinor && isAppAdmin(db, uid)
		return nil
	})
	return out
}

