//go:build devnode

package server

import (
	"net"
	"net/http"
)

// DevLoopbackPeer wraps h so that only loopback requests are served, injecting
// a fixed tailnet peer identity. Development only; never compiled into release
// builds (requires -tags devnode).
func (s *Server) DevLoopbackPeer(h http.Handler, p Peer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			writeErr(w, http.StatusForbidden, "Development peer is loopback only")
			return
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			writeErr(w, http.StatusForbidden, "Development peer is loopback only")
			return
		}
		if len(r.Header.Values("X-Forwarded-For")) > 0 {
			writeErr(w, http.StatusForbidden, "Development peer is loopback only")
			return
		}
		h.ServeHTTP(w, withPeer(r, p))
	})
}
