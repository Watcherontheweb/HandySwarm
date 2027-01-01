package server

import (
	"net"
	"net/http"
)

// popupSigningHost is the host a signing window should open. Sign-in, unlock and
// an idle-limit change all use it, so a local-only install cannot send one of
// those windows to the placeholder tailnet signing name.
//
// Local-only mode has no tailnet signing hostname. The ceremony is served on
// this loopback GUI origin, so the popup must open localhost, not the
// placeholder signing host. Tailnet and https installs keep the ticket host.
func (s *Server) popupSigningHost(r *http.Request, host string) string {
	if !s.opt.LocalOnly {
		return host
	}
	port := ""
	if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" {
		port = ":" + p
	}
	return "localhost" + port
}
