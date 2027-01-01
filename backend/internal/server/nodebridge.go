package server

import (
	"net/http"
	"path"
	"strings"
)

// NodeBridgeHandler serves a browser-authenticated request forwarded to the
// local node's /v1/* API. principal is the authenticated human user ID from
// the browser session; sessionID is the hashed session ID (matching the node's
// passkey session ID for passkey sessions); nodePath is the target path
// starting with "/v1/".
type NodeBridgeHandler func(w http.ResponseWriter, r *http.Request, principal, sessionID, nodePath string)

// AttachNodeBridge mounts /api/node/v1/* on s behind s's full browser
// security boundary: Host allowlist (ServeHTTP), idleGate (router middleware),
// Origin/CSRF checks (checkRequest), authenticated human session cookie
// (sessionFrom), and passkey proof-of-possession + device binding + touch
// (checkPoP) for passkey sessions.
func AttachNodeBridge(s *Server, h NodeBridgeHandler) {
	if s == nil || h == nil {
		return
	}
	s.router.Handle("/api/node/v1/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		s.noteActivity(r, sid)
		if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..") {
			writeErr(w, http.StatusBadRequest, "Invalid path")
			return
		}
		nodePath := strings.TrimPrefix(r.URL.Path, "/api/node")
		if !strings.HasPrefix(nodePath, "/v1/") || len(nodePath) <= len("/v1/") {
			writeErr(w, http.StatusNotFound, "No such endpoint")
			return
		}
		clean := path.Clean(nodePath)
		if clean != strings.TrimRight(nodePath, "/") || !strings.HasPrefix(clean, "/v1/") {
			writeErr(w, http.StatusBadRequest, "Invalid path")
			return
		}
		if !appStoreCompiled && (clean == "/v1/store" || strings.HasPrefix(clean, "/v1/store/")) {
			writeErr(w, http.StatusNotFound, "No such endpoint")
			return
		}
		if clean == "/v1/setup/cloud/decision" || clean == "/v1/setup/cloud/finish" || clean == "/v1/setup/cloud/share" {
			s.cloudSetupPermissionBridge(w, r, me, sid, clean, h)
			return
		}
		h(w, r, me, sid, clean)
	}))
}
