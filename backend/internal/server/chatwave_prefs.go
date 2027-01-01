package server

import (
	"net/http"
	"strings"

	"skeinworks/shim/pkg/bugreport"
	"skeinworks/shim/internal/guardrails"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

func highest(w *guardrails.World, uid string) int {
	if w.Guild.OwnerID == uid {
		return perms.OwnerRank
	}
	best := 0
	if m := w.Members[uid]; m != nil {
		for _, rid := range m.Roles {
			if r := w.Roles[rid]; r != nil && r.Position > best {
				best = r.Position
			}
		}
	}
	return best
}

// ---------------------------------------------------------------- per-person preferences (readback mode)

func (s *Server) prefsOf(db *store.DB, me string) map[string]any {
	readback := false
	if u := db.User(me); u != nil && u.IsMinor {
		readback = true
	}
	saved := false
	if v, ok := db.UserPref(me, "readback"); ok {
		readback = v == "1"
		saved = true
	}
	// kid_attachments tells a Kid account whether an administrator allowed file uploads,
	// so the chat page can disable the attach button instead of offering an upload the server refuses.
	kidAttach := true
	if isMinorUser(db, me) {
		v, ok := db.UserPref(me, "kid_attachments")
		kidAttach = ok && v == "1"
	}
	tour, _ := db.UserPref(me, "feature_tour")
	secondary, _ := db.UserPref(me, "secondary_panel")
	return map[string]any{"alpha_warning_dismissed": alphaDismissed(db, me), "app_version": bugreport.Version, "secondary_panel": secondary, "readback": readback, "readback_saved": saved, "kid_attachments": kidAttach, "feature_tour": tour, "tour_limited": chatOnly(db, me) || accountProfile(db, db.User(me)) == "kid"}
}

func (s *Server) getPrefs(r *http.Request, me string) (any, error) {
	var out map[string]any
	_ = s.view(func(db *store.DB) error { out = s.prefsOf(db, me); return nil })
	return out, nil
}

func (s *Server) putPrefs(r *http.Request, me string) (any, error) {
	var body struct {
		Readback              *bool   `json:"readback"`
		FeatureTour           *string `json:"feature_tour"`
		SecondaryPanel        *string `json:"secondary_panel"`
		AlphaWarningDismissed *bool   `json:"alpha_warning_dismissed"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.FeatureTour != nil && *body.FeatureTour != "completed" && *body.FeatureTour != "skipped" {
		return nil, fail(http.StatusBadRequest, "Unknown tour status")
	}
	if body.SecondaryPanel != nil {
		switch *body.SecondaryPanel {
		case "closed", "tools", "workspaces", "direct", "rooms":
		default:
			return nil, fail(http.StatusBadRequest, "Unknown side panel")
		}
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if body.SecondaryPanel != nil {
			t.db.SetUserPref(me, "secondary_panel", *body.SecondaryPanel)
		}
		if body.FeatureTour != nil {
			t.db.SetUserPref(me, "feature_tour", *body.FeatureTour)
		}
		if body.AlphaWarningDismissed != nil && *body.AlphaWarningDismissed {
			t.db.SetUserPref(me, "alpha_warning", "dismissed")
		}
		if body.Readback != nil {
			t.db.SetUserPref(me, "readback", map[bool]string{true: "1", false: "0"}[*body.Readback])
		}
		out = s.prefsOf(t.db, me)
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- account profiles: Administrator, Standard User, Kid

// accountProfile returns "kid", "standard" or "administrator" for a person.
func accountProfile(db *store.DB, u *model.User) string {
	if u == nil || u.AccountType != model.Human {
		return ""
	}
	if u.IsMinor {
		return "kid"
	}
	if v, ok := db.UserPref(u.ID, "account_profile"); ok && v == "kid" {
		return "kid"
	}
	if isAppAdmin(db, u.ID) {
		return "administrator"
	}
	return "standard"
}

func (s *Server) getAccountProfiles(r *http.Request, me string) (any, error) {
	gid := r.PathValue("gid")
	out := map[string]any{}
	err := s.view(func(db *store.DB) error {
		if !managesChatAccess(db, gid, me) {
			return fail(http.StatusForbidden, "Only administrators can see account types")
		}
		profiles := map[string]string{}
		kidAttach := map[string]bool{}
		for _, uid := range db.MembersOf(gid) {
			u := db.User(uid)
			if u == nil || u.AccountType != model.Human {
				continue
			}
			profiles[uid] = accountProfile(db, u)
			v, _ := db.UserPref(uid, "kid_attachments")
			kidAttach[uid] = v == "1"
		}
		out["profiles"] = profiles
		out["kid_attachments"] = kidAttach
		return nil
	})
	return out, err
}

func (s *Server) putAccountProfile(r *http.Request, me string) (any, error) {
	var body struct {
		Profile        string `json:"profile"`
		KidAttachments *bool  `json:"kid_attachments"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	gid, uid := r.PathValue("gid"), r.PathValue("uid")
	body.Profile = strings.ToLower(strings.TrimSpace(body.Profile))
	err := s.update(me, func(t *tx) error {
		if !managesChatAccess(t.db, gid, me) {
			return fail(http.StatusForbidden, "Only administrators can change account types")
		}
		u := t.db.User(uid)
		if u == nil || u.AccountType != model.Human || t.db.Member(gid, uid) == nil {
			return fail(http.StatusNotFound, "That person is not in this workspace")
		}
		if body.Profile != "" {
			switch body.Profile {
			case "kid":
				if !u.IsMinor {
					return fail(http.StatusBadRequest, "A Kid account is set up when the person joins with a Kid invite that names a guardian. Invite them again as a Kid to add those protections.")
				}
				t.db.SetUserPref(uid, "account_profile", "kid")
			case "standard":
				if u.IsMinor {
					return fail(http.StatusBadRequest, "A Kid account keeps its guardian protections and cannot be changed to Standard User here")
				}
				if isAppAdmin(t.db, uid) {
					return fail(http.StatusBadRequest, "This person is an administrator. Remove their Administrator permission first.")
				}
				t.db.SetUserPref(uid, "account_profile", "standard")
			default:
				return fail(http.StatusBadRequest, "Account type must be standard or kid")
			}
			t.audit(gid, "account.profile", u.DisplayName, "Account type set to "+body.Profile, "allowed")
		}
		if body.KidAttachments != nil {
			if accountProfile(t.db, u) != "kid" {
				return fail(http.StatusBadRequest, "File upload permission for Kid accounts only applies to Kid accounts")
			}
			t.db.SetUserPref(uid, "kid_attachments", map[bool]string{true: "1", false: "0"}[*body.KidAttachments])
			t.audit(gid, "account.kid_attachments", u.DisplayName, map[bool]string{true: "Kid file uploads allowed", false: "Kid file uploads blocked"}[*body.KidAttachments], "allowed")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}
