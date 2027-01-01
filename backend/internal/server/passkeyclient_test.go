package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

var _ PasskeyNode = (*Client)(nil)

type fakeNodeServer struct {
	requests atomic.Int64
	delay    time.Duration
}

func (f *fakeNodeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	switch r.URL.Path {
	case "/v1/signin/open":
		cliWriteJSON(w, map[string]string{"signing_host": "sign.example", "request_id": "req-1", "nonce": "nonce-1"})
	case "/v1/signin/result":
		cliWriteJSON(w, map[string]any{"state": "done", "cert": map[string]any{
			"principal": "owner-1", "session_pub": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			"node": "node-a", "client_node": "client-1", "device_id": "device-1", "shared_device": false,
			"issued_at_ms": 1000, "ends_at_ms": 0, "idle_limit_ms": 0, "scope": []string{"content"},
		}})
	case "/v1/signin/complete":
		cliWriteJSON(w, map[string]any{"state": "done"})
	case "/v1/signin/begin":
		cliWriteJSON(w, map[string]any{"replaced": []string{}})
	case "/v1/session/nonce":
		cliWriteJSON(w, map[string]string{"nonce": "nonce-1"})
	case "/v1/session/pop":
		cliWriteJSON(w, map[string]any{"ok": true})
	case "/v1/session/touch", "/v1/session/heartbeat":
		cliWriteJSON(w, map[string]any{"ended": false, "reason": ""})
	case "/v1/session/end":
		cliWriteJSON(w, map[string]any{})
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func cliWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func testClient(t *testing.T) (*Client, *fakeNodeServer) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &fakeNodeServer{}
	httpSrv := &http.Server{Handler: srv}
	go httpSrv.Serve(ln)
	t.Cleanup(func() { httpSrv.Close() })
	return NewClient(sock), srv
}

func TestG2PasskeyClient_OpenSignIn(t *testing.T) {
	c, _ := testClient(t)
	ticket, err := c.OpenSignIn(context.Background(), SignInOpen{
		SessionPub:      make([]byte, 32),
		ClientNode:      "client-1",
		BrowserInstance: "browser-1",
		Tier:            "personal",
		GUIOrigin:       "https://gui.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ticket.RequestID != "req-1" || ticket.Nonce != "nonce-1" {
		t.Fatalf("ticket=%+v", ticket)
	}
}

func TestG2PasskeyClient_SignInResult(t *testing.T) {
	c, _ := testClient(t)
	res, err := c.SignInResult(context.Background(), "req-1", "client-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.State != SignInDone || res.Cert.Principal != "owner-1" {
		t.Fatalf("res=%+v", res)
	}
}

func TestG2PasskeyClient_BeginSession(t *testing.T) {
	c, _ := testClient(t)
	replaced, err := c.BeginSession(context.Background(), "req-1", "sess-1", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced) != 0 {
		t.Fatalf("replaced=%v", replaced)
	}
}

func TestG2PasskeyClient_IssueNonce(t *testing.T) {
	c, _ := testClient(t)
	nonce, err := c.IssueNonce(context.Background(), "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if nonce != "nonce-1" {
		t.Fatalf("nonce=%s", nonce)
	}
}

func TestG2PasskeyClient_VerifyPoP(t *testing.T) {
	c, _ := testClient(t)
	err := c.VerifyPoP(context.Background(), "sess-1", "nonce-1", "GET", "/v1/feed", make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
}

func TestG2PasskeyClient_Touch(t *testing.T) {
	c, _ := testClient(t)
	st, err := c.Touch(context.Background(), "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Ended {
		t.Fatal("expected live")
	}
}

func TestG2PasskeyClient_End(t *testing.T) {
	c, _ := testClient(t)
	if err := c.End(context.Background(), "sess-1"); err != nil {
		t.Fatal(err)
	}
}

func TestG2PasskeyClient_NoRetry(t *testing.T) {
	c, srv := testClient(t)
	srv.delay = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.IssueNonce(ctx, "sess-1")
	if err == nil {
		t.Fatal("expected timeout")
	}
	if srv.requests.Load() > 1 {
		t.Fatalf("requests=%d", srv.requests.Load())
	}
}

func TestG2PasskeyClient_SocketMissing(t *testing.T) {
	c := NewClient("/nonexistent/socket")
	_, err := c.IssueNonce(context.Background(), "sess-1")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestG2PasskeyClient_PoPRefused(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		cliWriteJSON(w, map[string]any{"ok": false, "error": "pop_refused"})
	})
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	c := NewClient(sock)
	err = c.VerifyPoP(context.Background(), "sess-1", "nonce-1", "GET", "/v1/feed", make([]byte, 64))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestG2PasskeyClient_TierMismatch(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		cliWriteJSON(w, map[string]string{"error": "tier_mismatch"})
	})
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	c := NewClient(sock)
	_, err = c.OpenSignIn(context.Background(), SignInOpen{SessionPub: make([]byte, 32), Tier: "personal"})
	if err == nil {
		t.Fatal("expected error")
	}
}

var _ = os.Getuid
