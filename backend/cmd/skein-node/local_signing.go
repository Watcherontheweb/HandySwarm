package main

import (
	"net"
	"net/http"
	"strings"
)

// localOnlySigningMount serves the passkey signing ceremony on the loopback GUI
// origin. The signing handler only accepts the configured signing hostname, so a
// localhost Host is rewritten to that name before it reaches the handler.
//
// An IP-literal configured signing host cannot be the rewritten Host: the signing
// handler refuses IP literals with 421. In that case the loopback request is
// rewritten to localhost, which local-only mode adds to the accepted hostnames.
func localOnlySigningMount(signing, next http.Handler, signingHost string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/signin/") || r.URL.Path == "/signin" || strings.HasPrefix(r.URL.Path, "/static/") {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.Trim(host, "[]")
			if host == "localhost" || host == "127.0.0.1" || host == "::1" {
				r = r.Clone(r.Context())
				if name := localOnlySigningHost(signingHost); name != "" {
					r.Host = name
				}
				signing.ServeHTTP(w, r)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func localOnlySigningHost(signingHost string) string {
	name := signingHost
	if h, _, err := net.SplitHostPort(signingHost); err == nil {
		name = h
	}
	name = strings.Trim(name, "[]")
	if name == "" || net.ParseIP(name) != nil {
		return "localhost"
	}
	return signingHost
}
