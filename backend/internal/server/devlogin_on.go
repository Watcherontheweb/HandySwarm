//go:build devlogin

package server

import (
	"net/http"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// Development builds only (go build -tags devlogin): password-less sign-in as a seed persona, still humans only,
// still behind the CSRF/Origin/Host checks, and still only when the binary also runs with -dev-login.
const devLoginCompiled = true

func (s *Server) registerDevRoutes() {
	s.handle("GET /api/auth/dev-personas", s.devPersonas)
	s.handle("POST /api/auth/dev-login", s.devLogin)
}

func (s *Server) devPersonas(w http.ResponseWriter, r *http.Request) {
	if !s.opt.DevLogin {
		writeErr(w, http.StatusNotFound, "No such endpoint")
		return
	}
	s.authHandler(w, r, func() (int, any, error) {
		type persona struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			AvatarColor string `json:"avatar_color"`
			IsMinor     bool   `json:"is_minor"`
		}
		out := []persona{}
		_ = s.view(func(db *store.DB) error {
			for _, id := range []string{"u-owner", "u-madam", "u-ym", "u-miss"} {
				if u := db.User(id); u != nil && u.AccountType == model.Human {
					out = append(out, persona{u.ID, u.DisplayName, u.AvatarColor, u.IsMinor})
				}
			}
			return nil
		})
		return 200, out, nil
	})
}

func (s *Server) devLogin(w http.ResponseWriter, r *http.Request) {
	if !s.opt.DevLogin {
		writeErr(w, http.StatusNotFound, "No such endpoint")
		return
	}
	s.authHandler(w, r, func() (int, any, error) {
		var body struct {
			UserID string `json:"user_id"`
		}
		if err := decode(r, &body); err != nil {
			return 0, nil, err
		}
		ok := false
		_ = s.view(func(db *store.DB) error {
			u := db.User(body.UserID)
			ok = u != nil && u.AccountType == model.Human
			return nil
		})
		if !ok {
			return 0, nil, fail(http.StatusForbidden, "Only people can sign in")
		}
		err := s.update(body.UserID, func(t *tx) error { s.startSession(w, r, t, body.UserID); return nil })
		return 200, map[string]string{"user_id": body.UserID}, err
	})
}
