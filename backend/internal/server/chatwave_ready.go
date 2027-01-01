package server

import (
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// decorateReadyChatWave hides deleted rooms and tells the page each person's account type and the viewer's
// saved readback choice.
// buildReady makes the initial READY payload for one signed-in person. REST (/api/ready), the WebSocket gateway and
// the long-poll gateway all use it, so a reconnect sees the same rooms, bot profiles and account profiles as a
// normal page load: deleted rooms stay hidden, rooms in workspaces without View Rooms stay hidden, and chat-only
// limits apply. Call it inside a store view or update.
func (s *Server) buildReady(db *store.DB, me string) model.ReadyPayload {
	out := db.Ready(me)
	filterReadyViewRooms(db, me, &out)
	s.botProfiles.filterReady(&out)
	s.decorateReady(&out)
	s.filterReadyChatOnly(db, me, &out)
	s.decorateReadyChatWave(db, me, &out)
	return out
}

func (s *Server) decorateReadyChatWave(db *store.DB, me string, r *model.ReadyPayload) {
	hideArchivedWorkspaces(db, r)
	gone := db.RoomTombstones()
	if len(gone) > 0 {
		keep := r.Channels[:0]
		for _, c := range r.Channels {
			if !gone[c.ID] {
				keep = append(keep, c)
			}
		}
		r.Channels = keep
	}
	for i := range r.Users {
		u := &r.Users[i]
		if u.AccountType != model.Human {
			continue
		}
		if u.IsMinor {
			u.AccountProfile = "kid"
			continue
		}
		if v, ok := db.UserPref(u.ID, "account_profile"); ok && v == "kid" {
			u.AccountProfile = "kid"
			continue
		}
		admin := db.ServerOwner() == u.ID
		if !admin {
			for _, g := range db.GuildsOf(u.ID) {
				if g.OwnerID == u.ID {
					admin = true
					break
				}
			}
		}
		if !admin {
			admin = isAppAdmin(db, u.ID)
		}
		if admin {
			u.AccountProfile = "administrator"
		} else {
			u.AccountProfile = "standard"
		}
	}
	p := s.prefsOf(db, me)
	if v, ok := p["readback"].(bool); ok {
		r.Readback = &v
	}
}

