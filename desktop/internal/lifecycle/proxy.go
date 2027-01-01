package lifecycle

import (
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// NewUIHandler serves the node's web UI and API to the native window.
//
// The window loads pages from Wails' own origin (wails://wails on Linux and
// macOS, http://wails.localhost on Windows). Requests are forwarded to the
// node's loopback GUI listener with Host and Origin rewritten to that
// listener, so the node's loopback Host/Origin checks pass and the page's
// same-origin calls (fetch, websocket, server-sent events) all work without
// CORS. When target is empty, fallback (the bundled files) is served.
func NewUIHandler(target *url.URL, fallback fs.FS) http.Handler {
	var fb http.Handler
	if fallback != nil {
		fb = http.FileServer(http.FS(fallback))
	} else {
		fb = http.NotFoundHandler()
	}
	if target == nil {
		return fb
	}
	targetHost := target.Host
	targetOrigin := "http://" + target.Host
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = targetHost
			if pr.In.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", targetOrigin)
			}
			if ref := pr.In.Header.Get("Referer"); ref != "" {
				if u, err := url.Parse(ref); err == nil {
					pr.Out.Header.Set("Referer", targetOrigin+u.RequestURI())
				}
			}
			// The node must see the loopback peer only; never forward a
			// client-supplied forwarding chain.
			pr.Out.Header.Del("X-Forwarded-For")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.URL.Path == "/" && !strings.Contains(r.Header.Get("Upgrade"), "websocket") {
				fb.ServeHTTP(w, r)
				return
			}
			http.Error(w, "HandySwarm node is not reachable", http.StatusBadGateway)
		},
	}
	return rp
}
