package signing

import (
	_ "embed"
	"net/http"
	"strings"
)

// Passkey sign-in in a popup (G2-FX9). The GUI page never navigates away: on a user click it opens the signing
// hostname's /signin/<request id> in a popup, and after the ceremony the signing page hands the certificate back with
// window.opener.postMessage, addressed to the exact GUI origin (page_signin_return.js).
//
// Why the opener survives, and why only on /signin/:
//   - The GUI sends Cross-Origin-Opener-Policy: same-origin-allow-popups (internal/server/security.go). It stays
//     isolated from pages that open it, but keeps its reference to popups it opens.
//   - A popup's document that sends COOP same-origin (what G2-16 sends everywhere) or same-origin-allow-popups is put
//     in a new browsing context group when it is cross-origin to its opener, and window.opener becomes null. Only
//     unsafe-none keeps the pair together, so the sign-in pages send unsafe-none.
//   - Every other path keeps same-origin: the entry-signing flow (/sign/) is never opened as a popup and has no reason
//     to be reachable from another window.
//
// The cost on /signin/ is that the GUI page can hold a WindowProxy to the popup: it can post messages to it, close it
// or navigate it, but cannot read it (cross-origin). The popup page acts only on node state and its own fragment, and
// the CSP still forbids framing.
const signInOpenerPolicy = "unsafe-none"

//go:embed page_signin_return.js
var signInReturnJS []byte

const signInReturnAsset = "/static/page_signin_return.js"

// KeepSignInOpener wraps the signing hostname's handler (G2-16, or G2-46's sign-in wrapper around it): responses on
// /signin/ paths carry COOP unsafe-none, everything else is untouched, and GET /static/page_signin_return.js serves the
// popup's return script with the hostname's usual headers. Mounting it is a wiring step (G2-47).
func KeepSignInOpener(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == signInReturnAsset && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			hdr := rw.Header()
			hdr.Set("Content-Security-Policy", securityPolicy)
			hdr.Set("Cross-Origin-Opener-Policy", "same-origin")
			hdr.Set("Cache-Control", "no-store")
			hdr.Set("X-Content-Type-Options", "nosniff")
			hdr.Set("Referrer-Policy", "no-referrer")
			hdr.Set("Content-Type", "application/javascript; charset=utf-8")
			rw.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = rw.Write(signInReturnJS)
			}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/signin/") {
			rw = &openerWriter{ResponseWriter: rw}
		}
		next.ServeHTTP(rw, r)
	})
}

// openerWriter sets COOP unsafe-none just before the header is sent, whatever the inner handler set.
type openerWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *openerWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.Header().Set("Cross-Origin-Opener-Policy", signInOpenerPolicy)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *openerWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
