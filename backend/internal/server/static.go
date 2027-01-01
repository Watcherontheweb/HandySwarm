package server

import (
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// static serves frontend/dist. Existing files are served as-is (hashed assets cached immutably); any other GET
// without a file extension gets index.html so client-side routes (/channels/…, /jobs, /settings/…) load. Every
// response already carries the security headers from ServeHTTP.
// hashedAssetName matches build outputs whose filename contains a content hash,
// such as app.0123456789ab.js. Only those files may be cached forever, because a
// new build gets a new name. A fixed name such as app.js must be revalidated.
var hashedAssetName = regexp.MustCompile(`\.[0-9a-f]{12}\.(js|css)$`)

func loopbackHostName(host string) string {
	h := host
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		h = hostOnly
	}
	return strings.Trim(h, "[]")
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if s.opt.DistDir == "" {
		http.NotFound(w, r)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	// Browser document navigations opened on a loopback IP are sent to localhost
	// so passkeys use the localhost RP id. API and WebSocket calls stay on the
	// address the caller used. Hash fragments are kept by the browser.
	if hn := loopbackHostName(r.Host); hn == "127.0.0.1" || hn == "::1" {
		accept := r.Header.Get("Accept")
		document := strings.Contains(accept, "text/html") && !strings.HasPrefix(clean, "/api/") && clean != "/api" && clean != "/ws" && !strings.HasPrefix(clean, "/ws/")
		if document && (path.Ext(clean) == "" || strings.HasSuffix(clean, ".html")) {
			port := ""
			if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" {
				port = ":" + p
			}
			target := "http://localhost" + port + r.URL.RequestURI()
			if r.TLS != nil {
				target = "https://localhost" + port + r.URL.RequestURI()
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}
	if clean == "/favicon.ico" {
		clean = "/favicon.svg"
	}
	for _, seg := range strings.Split(clean, "/") {
		if strings.HasPrefix(seg, ".") && seg != "" {
			http.NotFound(w, r)
			return
		}
	}
	full := filepath.Join(s.opt.DistDir, filepath.FromSlash(clean))
	if st, err := os.Stat(full); err == nil && !st.IsDir() {
		if hashedAssetName.MatchString(path.Base(clean)) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		serveRevalidated(w, r, full)
		return
	}
	if path.Ext(clean) != "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	serveRevalidated(w, r, filepath.Join(s.opt.DistDir, "index.html"))
}

// serveRevalidated sends the current file even when the browser asks whether its
// cached copy is still fresh. A no-cache page is revalidated with If-Modified-Since.
// An upgrade can install index.html with an older timestamp than the copy already
// cached, and a timestamp check would then answer 304 and keep the old page, which
// still points at the previous app.js. Dropping the validators forces a full 200.
func serveRevalidated(w http.ResponseWriter, r *http.Request, name string) {
	if w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		r.Header.Del("If-Modified-Since")
		r.Header.Del("If-None-Match")
	}
	http.ServeFile(w, r, name)
}

// health answers GET /health with a JSON status body. It must not fall through
// to the web app page, which is what an unknown path without a file extension does.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "ok"})
}
