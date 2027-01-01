//go:build devnode

package main

import (
	"net"
	"strings"

	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
)

// The development node lets the GUI run on http://gui.localhost (G2-61); release builds never set this.
func init() {
	session.DevLocalhostOrigins = true
	signing.DevLocalhostOrigins = true
}

// signingSchemeFor is the signing hostname's scheme. A devnode on the loopback name "localhost" or a name under
// ".localhost" (browsers resolve both to this machine only and treat them as secure contexts for WebAuthn) serves
// plain HTTP, never on a network address; any other name keeps https. The GUI needs a two-label name, so the
// development click-through uses skein.localhost.
func signingSchemeFor(host string) string {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	if h = strings.ToLower(h); h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "http"
	}
	return "https"
}
