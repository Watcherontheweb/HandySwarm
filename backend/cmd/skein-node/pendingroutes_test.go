package main

import (
	"net/http"
	"strings"
	"testing"
)

// The pending routes must be reachable through the node's own server, not only through their handlers. Registering
// a handler stores it; the server dispatches a family only once it is mounted, and until it was mounted all three
// routes answered the server's plain 404 in the running node.
func TestG4Pending_RoutesAreDispatchedByTheServer(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	for _, path := range []string{"/v1/pending/list", "/v1/pending/prepare", "/v1/pending/decide"} {
		w := postJSON(t, srv, path, map[string]string{})
		if w.Code == http.StatusNotFound && strings.TrimSpace(w.Body.String()) == "not found" {
			t.Errorf("%s is not routed by the server", path)
		}
	}
}
