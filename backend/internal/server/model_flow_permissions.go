package server

import "skeinworks/shim/internal/store"

// ModelFlowAdult reports whether this GUI account may download and manage local models.
func (s *Server) ModelFlowAdult(uid string) bool {
	if !s.DockActorInfo(uid).AdultAdmin {
		return false
	}
	adult := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(uid)
		adult = u != nil && accountProfile(db, u) != "kid"
		return nil
	})
	return adult
}
