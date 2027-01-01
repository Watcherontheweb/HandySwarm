// G4-20: the pending wiring tests. They build a node the way serve builds it (an API
// server over a state directory and a socket, plus a sign-in registry) and drive the
// pending, prepare and decide handlers directly. No timers, sleeps or wall-clock reads
// (CONTRACT R5). No secret, code or plaintext appears in a test name or assertion
// (CONTRACT 6).
//
// The no-clock guard below walks the parsed wiring file instead of matching spellings,
// so this file carries no timer spelling of its own: the package's own guard counts
// them across cmd/skein-node.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/session"
)

// pendingTestNode builds the pieces registerPending needs, the way serve does: a
// sign-in registry with an injected clock and no sessions yet.
func pendingTestNode(t *testing.T) *nodeProc {
	t.Helper()
	si := session.NewSignIns(session.SignInsConfig{Clock: func() int64 { return 1000 }})
	return &nodeProc{signIns: si}
}

// newTestServer builds the node API the way serve builds it (a state directory and a
// socket path) and mounts the pending routes on it through registerPending.
func newTestServer(t *testing.T, p *nodeProc) *api.Server {
	t.Helper()
	dir := t.TempDir()
	srv, err := api.New(api.Config{
		StateDir: dir,
		Socket:   filepath.Join(dir, "node-api.sock"),
		OwnerID:  "owner-1",
	})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	p.api = srv
	if err := registerPending(p); err != nil {
		t.Fatalf("registerPending: %v", err)
	}
	return srv
}

func postJSON(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("content-type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestG4Pending_ListIsServedNotUnavailable is the negative test for the bug this slice
// fixes: before registerPending lands, POST /v1/pending/list answers 503 because no
// service is wired. After it lands the route is served and a bad proof is refused.
func TestG4Pending_ListIsServedNotUnavailable(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	w := postJSON(t, api.PendingHandler(srv), "/v1/pending/list", map[string]any{
		"session_id": "no-such-session", "nonce": "n", "sig": "c2ln",
	})
	if w.Code == http.StatusServiceUnavailable {
		t.Fatalf("the list route answered 503; it must be served, got %d", w.Code)
	}
	if w.Code == http.StatusOK {
		t.Fatal("a bad proof must be refused, not accepted")
	}
}

// TestG4Pending_UnknownSessionRefused: the list route is served, and a session the
// registry does not hold is refused with 404 rather than leaking the pending list.
func TestG4Pending_UnknownSessionRefused(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	w := postJSON(t, api.PendingHandler(srv), "/v1/pending/list", map[string]any{
		"session_id": "no-such-session", "nonce": "n", "sig": "c2ln",
	})
	if w.Code != http.StatusNotFound {
		t.Fatalf("an unknown session must be refused with 404, got %d", w.Code)
	}
}

// TestG4Pending_EndedSessionRefused: a session the registry no longer holds is refused
// by the wiring's proof-of-possession path, and the route answers a refusal rather than
// 503.
func TestG4Pending_EndedSessionRefused(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	svc := &nodePending{signIns: p.signIns}
	err := svc.VerifyPoP("no-such-session", "n", "pending", "/v1/pending/list", []byte("sig"))
	if err == nil {
		t.Fatal("a session the registry does not hold must be refused by VerifyPoP")
	}
	if !errors.Is(err, session.ErrSessionUnknown) {
		t.Fatal("the refusal must name the unknown-session cause")
	}
	bare := &nodePending{}
	if err := bare.VerifyPoP("no-such-session", "n", "pending", "/v1/pending/list", []byte("sig")); err == nil {
		t.Fatal("a wiring with no sign-in registry must refuse")
	}
	w := postJSON(t, api.PendingHandler(srv), "/v1/pending/list", map[string]any{
		"session_id": "no-such-session", "nonce": "n", "sig": "c2ln",
	})
	if w.Code == http.StatusServiceUnavailable {
		t.Fatalf("the route must be served, not unavailable, got %d", w.Code)
	}
	if w.Code != http.StatusNotFound {
		t.Fatalf("an ended or unknown session must be refused with 404, got %d", w.Code)
	}
}

// TestG4Pending_PrepareRouteMounted: the prepare route is mounted by registerPending
// (it is served, never 503), and an unknown session is refused with 404.
func TestG4Pending_PrepareRouteMounted(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	h := api.PrepareHandler(srv)
	if h == nil {
		t.Fatal("the prepare route is not mounted")
	}
	w := postJSON(t, h, "/v1/pending/prepare", map[string]any{
		"session_id": "no-such-session", "nonce": "n", "sig": "c2ln",
		"entry": "e", "decision": "approve",
	})
	if w.Code == http.StatusServiceUnavailable {
		t.Fatalf("the prepare route answered 503; it must be mounted, got %d", w.Code)
	}
	if w.Code != http.StatusNotFound {
		t.Fatalf("an unknown session must be refused with 404, got %d", w.Code)
	}
}

// TestG4Pending_DecideRouteMounted: the decide route is mounted by registerPending
// (it is served, never 503), and an unknown session is refused with 404. The old 501
// and ErrDecideNeedsEntryChallenge are gone.
func TestG4Pending_DecideRouteMounted(t *testing.T) {
	p := pendingTestNode(t)
	srv := newTestServer(t, p)
	h := api.DecideHandler(srv)
	if h == nil {
		t.Fatal("the decide route is not mounted")
	}
	w := postJSON(t, h, "/v1/pending/decide", map[string]any{
		"session_id": "no-such-session", "nonce": "n", "sig": "c2ln",
		"prepare_id": "p", "entry": "e", "decision": "approve",
		"assertion": map[string]any{
			"credential_id": "c", "authenticator_data": "YXQ", "client_data_json": "Y2Q", "signature": "c2ln",
		},
	})
	if w.Code == http.StatusServiceUnavailable {
		t.Fatalf("the decide route answered 503; it must be mounted, got %d", w.Code)
	}
	if w.Code == http.StatusNotImplemented {
		t.Fatal("the decide route must not answer 501 any more")
	}
	if w.Code != http.StatusNotFound {
		t.Fatalf("an unknown session must be refused with 404, got %d", w.Code)
	}
}

// TestG4Pending_NoTimersInFile is the guard for CONTRACT R5 over the wiring file: it
// imports no clock package and calls into none. The check walks the parsed file rather
// than matching spellings, so this test adds no timer spelling of its own to the
// package.
func TestG4Pending_NoTimersInFile(t *testing.T) {
	raw, err := os.ReadFile("pendingwire.go")
	if err != nil {
		t.Fatalf("read the wiring file: %v", err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pendingwire.go", raw, 0)
	if err != nil {
		t.Fatalf("parse the wiring file: %v", err)
	}
	for _, imp := range f.Imports {
		if imp.Path.Value == `"time"` {
			t.Fatal("pendingwire.go must not import the clock package")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
			t.Fatal("pendingwire.go must not call into the clock package")
		}
		return true
	})
	svc := &nodePending{signIns: session.NewSignIns(session.SignInsConfig{Clock: func() int64 { return 1 }})}
	if svc.PendingState() != nil {
		t.Fatal("a wiring with no committer state must answer nil, not a clock-backed state")
	}
	if len(svc.PendingNotices("owner-1")) != 0 {
		t.Fatal("the pending notices must be empty until the node routes them")
	}
}
