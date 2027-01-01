package api

import (
	"errors"
	"net/http"
	"sync"

	"skeinworks/shim/internal/node/session"
)

// ReloadService is the part of the session registry the reload endpoint needs.
type ReloadService interface {
	Reload(sessionID string) (ended bool, err error)
}

var reloadRegistry sync.Map // *Server -> ReloadService

// RegisterReload wires svc into s. The server's ServeHTTP should consult
// ReloadHandler(s) for the reload path; until that line lands, tests drive the
// handler directly.
func RegisterReload(s *Server, svc ReloadService) {
	reloadRegistry.Store(s, svc)
}

// ReloadHandler returns the reload handler for s, or a handler that answers
// 503 when no service is wired.
func ReloadHandler(s *Server) http.Handler {
	v, _ := reloadRegistry.Load(s)
	svc, _ := v.(ReloadService)
	return &reloadAPI{svc: svc}
}

// IsReloadPath reports whether path is the session reload endpoint.
func IsReloadPath(path string) bool {
	return path == "/v1/session/reload"
}

type reloadAPI struct {
	svc ReloadService
}

func (a *reloadAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	var body struct {
		SessionID string `json:"session_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	ended, err := a.svc.Reload(body.SessionID)
	switch {
	case err == nil:
		writeJSON(w, map[string]any{"ended": ended})
	case errors.Is(err, session.ErrSessionUnknown):
		writeJSON(w, map[string]any{"ended": false})
	case ended:
		writeJSON(w, map[string]any{"ended": true})
	default:
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
	}
}
