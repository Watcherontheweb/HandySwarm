package server

import (
	"net/http"
	"sort"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

type directContact struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	AvatarColor string `json:"avatar_color"`
	AccountType string `json:"account_type"`
}

// personMayReach applies one side's chat-access limits. Limited users and kids
// may reach only people in workspaces where they still have an allowed room.
// A kid may also reach their own guardian, or the owner of one of their
// workspaces when the kids' companion sends a request there.
func personMayReach(db *store.DB, from, to *model.User) bool {
	kid := accountProfile(db, from) == "kid"
	if !kid && !chatOnly(db, from.ID) {
		return true
	}
	if kid && accountProfile(db, to) != "kid" {
		if from.GuardianID != nil && *from.GuardianID == to.ID {
			return true
		}
		for _, gid := range db.SharedGuildIDs(from.ID, to.ID) {
			if g := db.Guild(gid); g != nil && g.OwnerID == to.ID {
				return true
			}
		}
	}
	for _, gid := range db.SharedGuildIDs(from.ID, to.ID) {
		w := db.World(gid)
		if w == nil || !perms.Has(effective(w, from.ID), perms.ViewRooms) || !perms.Has(effective(w, from.ID), perms.SendMessages) {
			continue
		}
		for _, c := range db.ChannelsOf(gid) {
			if c.Kind == "text" && roomAllowedForChatOnly(db, c, from.ID) && !db.RoomTombstones()[c.ID] {
				_, limited := db.ChatRoomList(to.ID)
				if limited && chatOnly(db, to.ID) && !roomAllowedForChatOnly(db, c, to.ID) {
					continue
				}
				return true
			}
		}
	}
	return false
}

// peopleCanDM is symmetric: both people must be allowed to talk with each other.
func peopleCanDM(db *store.DB, aID, bID string) bool {
	if aID == "" || bID == "" || aID == bID {
		return false
	}
	a, b := db.User(aID), db.User(bID)
	if a == nil || b == nil || a.AccountType != model.Human || b.AccountType != model.Human {
		return false
	}
	guardian := (a.GuardianID != nil && *a.GuardianID == b.ID) || (b.GuardianID != nil && *b.GuardianID == a.ID)
	if len(db.SharedGuildIDs(aID, bID)) == 0 && !guardian {
		return false
	}
	if !hasDMPartnerPerm(db, aID, bID, perms.SendMessages) || !hasDMPartnerPerm(db, bID, aID, perms.SendMessages) {
		return false
	}
	return personMayReach(db, a, b) && personMayReach(db, b, a)
}

func isPersonDM(db *store.DB, c *model.Channel) bool {
	if c == nil || c.Kind != "dm" || len(c.Recipients) != 2 {
		return false
	}
	a, b := db.User(c.Recipients[0]), db.User(c.Recipients[1])
	return a != nil && b != nil && a.AccountType == model.Human && b.AccountType == model.Human
}

func (s *Server) openPersonChat(me, recipient string) (any, error) {
	var out model.Channel
	err := s.update(me, func(t *tx) error {
		if !peopleCanDM(t.db, me, recipient) {
			return fail(http.StatusForbidden, "You are not permitted to send direct messages to this person")
		}
		gone := t.db.RoomTombstones()
		for _, c := range t.db.FindDMs(me, recipient) {
			if len(c.Recipients) == 2 && !gone[c.ID] {
				out = *c
				return nil
			}
		}
		c := &model.Channel{ID: t.db.ID("dm"), Kind: "dm", Recipients: []string{me, recipient}}
		t.db.AddChannel(c)
		aud := audChannel(t.db, c)
		if u := t.db.User(me); u != nil {
			t.emit("USER_UPDATE", *u, aud)
		}
		if u := t.db.User(recipient); u != nil {
			t.emit("USER_UPDATE", *u, aud)
		}
		t.emit("CHANNEL_CREATE", *c, aud)
		out = *c
		return nil
	})
	return out, err
}

// getDirectContacts lists only the people and bots the signed-in user may message.
func (s *Server) getDirectContacts(_ *http.Request, me string) (any, error) {
	out := []directContact{}
	err := s.view(func(db *store.DB) error {
		self := db.User(me)
		if self == nil || self.AccountType != model.Human {
			return fail(http.StatusForbidden, "Direct messages are for people")
		}
		add := func(u *model.User) {
			out = append(out, directContact{ID: u.ID, DisplayName: u.DisplayName, AvatarColor: u.AvatarColor, AccountType: string(u.AccountType)})
		}
		for _, u := range db.AllUsers() {
			if u.AccountType == model.Human && peopleCanDM(db, me, u.ID) {
				add(u)
			}
		}
		ready := s.buildReady(db, me)
		for _, v := range ready.Users {
			u := db.User(v.ID)
			if u == nil || u.AccountType != model.Agent || s.botProfiles.isDeleted(u.ID) || (u.Agent != nil && u.Agent.Archived) {
				continue
			}
			if chatOnly(db, me) && !botAllowedForChatOnly(db, u.ID, me) {
				continue
			}
			if !hasDMPartnerPerm(db, me, u.ID, perms.SendMessages) {
				continue
			}
			add(u)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].DisplayName != out[j].DisplayName {
			return out[i].DisplayName < out[j].DisplayName
		}
		return out[i].ID < out[j].ID
	})
	return map[string]any{"contacts": out}, err
}
