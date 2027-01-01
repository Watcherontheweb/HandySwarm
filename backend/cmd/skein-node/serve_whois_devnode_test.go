//go:build devnode

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/signing"
)

type s54Whois struct{ id string }

func (w s54Whois) Lookup(context.Context, string) (peer.Peer, error) {
	return peer.Peer{NodeID: w.id}, nil
}

// G2-54 in serve: the signing listener's whois is the fold-bound one. A caller whose tailnet id no device is bound to
// is refused on the signing routes (403 from the whois layer) but still reaches the recovery routes, which serve
// devices not yet enrolled; a caller bound at enrolment is served.
func TestG2Serve54_WhoisUsesTheFoldBinding(t *testing.T) {
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	bindDevnodeClient(t, state, auth)
	o := serveOpts{state: state, socket: filepath.Join(shortSockDir(t), "n.sock"), signingHost: svHost}
	build := func(id string) *nodeProc {
		p, err := buildNode(context.Background(), o, func() int64 { return 1_700_000_000_000 }, rand.Reader, s54Whois{id: id})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p
	}
	do := func(p *nodeProc, method, path string) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if method == http.MethodPost {
			b, _ := json.Marshal(map[string]string{"phase": "challenge", "token": "nope", "tab_session_id": "tab-1"})
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, path, body)
		r.Host = svHost
		r.RemoteAddr = "100.64.0.9:5555"
		w := httptest.NewRecorder()
		p.signing.ServeHTTP(w, r)
		return w
	}
	forbidden := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusForbidden && w.Body.String() == "forbidden\n"
	}

	unbound := build("nTESTU9CNTRL")
	for _, path := range []string{"/sign/abc", "/signin/abc", "/signin/unlock/abc"} {
		if w := do(unbound, http.MethodGet, path); !forbidden(w) {
			t.Errorf("GET %s from an unbound caller: %d %q, want the whois refusal", path, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/sign/exchange", "/sign/request", "/signin/open"} {
		if w := do(unbound, http.MethodPost, path); !forbidden(w) {
			t.Errorf("POST %s from an unbound caller: %d %q, want the whois refusal", path, w.Code, w.Body.String())
		}
	}
	if w := do(unbound, http.MethodPost, signing.RecoverRegisterPath); forbidden(w) {
		t.Errorf("the recovery registration route must serve an unenrolled device, got the whois refusal")
	}
	if w := do(unbound, http.MethodGet, "/static/shell.js"); w.Code != http.StatusOK {
		t.Errorf("the public assets serve an unenrolled device: %d", w.Code)
	}

	bound := build(devnodeClient)
	if w := do(bound, http.MethodGet, "/sign/abc"); w.Code != http.StatusOK {
		t.Errorf("a caller bound at enrolment is served: %d %q", w.Code, w.Body.String())
	}
}
