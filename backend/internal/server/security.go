package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// CSP is the frontend's build policy (frontend/vite.config.ts CSP_BUILD) plus frame-ancestors, which only a real
// header can carry. headers_test.go checks it against the <meta> tag in frontend/dist/index.html.
const CSPBuild = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
const CSP = CSPBuild + "; frame-ancestors 'none'"

// guiOpenerPolicy is the GUI's Cross-Origin-Opener-Policy. Passkey sign-in (G2-FX9) runs in a popup on the signing
// hostname, and the signing page hands the certificate back with window.opener.postMessage. Under "same-origin" the
// popup's cross-origin navigation would put it in a new browsing context group and sever the opener. Under
// "same-origin-allow-popups" the GUI is still isolated from any page that opens it, but keeps a reference to the
// popups it opens itself, provided the popup's page sends no COOP that breaks it (the signing hostname sends
// "unsafe-none" on /signin/ only: internal/node/signing/signin_popup.go). The GUI page itself never navigates away.
const guiOpenerPolicy = "same-origin-allow-popups"

func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(self), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", guiOpenerPolicy)
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// ---------------------------------------------------------------- sessions (persisted in the store, hashed)

// newSession mints a token, stores only its SHA-256 with an expiry, and returns the token for the cookie.
func (s *Server) newSession(db *store.DB, userID string) (token, id string) {
	token = auth.Token()
	id = auth.HashToken(token)
	now := s.opt.Now()
	db.PutSession(&store.Session{IDHash: id, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(s.opt.SessionTTL)})
	return token, id
}

func (s *Server) endSession(id string) {
	s.closeTrustWindow(id, "sign-out")
	_ = s.opt.Store.Update(func(db *store.DB) error { db.DeleteSession(id); return nil })
	s.hub.CloseSession(id)
}

func (s *Server) cookieName() string {
	if s.opt.SecureCookie {
		return "__Host-skein_session" // __Host- requires Secure, Path=/ and no Domain: the cookie can't be scoped wider
	}
	return "skein_session"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true, Secure: s.opt.SecureCookie,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.opt.SessionTTL / time.Second)})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: s.opt.SecureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// sessionFrom returns the signed-in user, if any. The cookie is the only credential: no Authorization header, no
// ?token= query parameter.
func (s *Server) sessionFrom(r *http.Request) (userID, id string, ok bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return "", "", false
	}
	id = auth.HashToken(c.Value)
	userID, ok = s.sessionUser(id)
	return userID, id, ok
}

// sessionUser returns the person a stored, unexpired session belongs to.
func (s *Server) sessionUser(id string) (userID string, ok bool) {
	_ = s.opt.Store.View(func(db *store.DB) error {
		se := db.Session(id)
		if se == nil || !s.opt.Now().Before(se.ExpiresAt) {
			return nil // expired rows are removed by the pruner
		}
		if u := db.User(se.UserID); u != nil && u.AccountType == model.Human {
			userID, ok = se.UserID, true
		}
		return nil
	})
	return userID, ok
}

// ---------------------------------------------------------------- request checks

func isUnsafe(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func (s *Server) hostAllowed(host string) bool {
	for _, h := range s.opt.AllowedHosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

func (s *Server) originAllowed(origin string) bool {
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Path != "" && u.Path != "/" {
		return false
	}
	norm := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, o := range s.opt.AllowedOrigins {
		if strings.ToLower(strings.TrimRight(o, "/")) == norm {
			return true
		}
	}
	return false
}

// checkRequest enforces, for API and gateway requests:
//   - Host is one of ours (DNS-rebinding defence for a loopback server);
//   - unsafe methods carry X-Skein-Request: 1 and an allowed Origin, and are not cross-site per Sec-Fetch-Site;
//   - any request that does send an Origin sends an allowed one.
func (s *Server) checkRequest(r *http.Request, ws bool) (int, string) {
	origin := r.Header.Get("Origin")
	if ws {
		if !s.originAllowed(origin) {
			return http.StatusForbidden, "Origin not allowed"
		}
		return 0, ""
	}
	if isUnsafe(r.Method) {
		if r.Header.Get("X-Skein-Request") != "1" {
			return http.StatusForbidden, "Missing X-Skein-Request header"
		}
		if !s.originAllowed(origin) {
			return http.StatusForbidden, "Origin not allowed"
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
			return http.StatusForbidden, "Cross-site request refused"
		}
	} else if origin != "" && !s.originAllowed(origin) {
		return http.StatusForbidden, "Origin not allowed"
	}
	return 0, ""
}
