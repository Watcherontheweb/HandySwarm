package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/session"
)

type fakePasskeyService struct {
	host    string
	opened  []string
	results map[string]session.Certificate
}

func (f *fakePasskeyService) SigningHost() string { return f.host }

func (f *fakePasskeyService) OpenSignIn(ctx context.Context, sessionPub []byte, clientNode, browserInstance, tier, guiOrigin string) (string, string, error) {
	if len(sessionPub) != 32 {
		return "", "", session.ErrBadSessionPub
	}
	if tier != "personal" && tier != "shared" {
		return "", "", session.ErrTierMismatch
	}
	if guiOrigin == "" || guiOrigin == "*" || strings.HasPrefix(guiOrigin, "http://") {
		return "", "", session.ErrBadOrigin
	}
	rid := "req-1"
	f.opened = append(f.opened, rid)
	return rid, "nonce-1", nil
}

func (f *fakePasskeyService) Result(requestID, clientNode string) (string, session.Certificate, error) {
	if clientNode != "client-1" {
		return "refused", session.Certificate{}, session.ErrSignInRefused
	}
	c, ok := f.results[requestID]
	if !ok {
		return "expired", session.Certificate{}, session.ErrSignInExpired
	}
	return "done", c, nil
}

func (f *fakePasskeyService) CompleteSignIn(requestID, clientNode string, cert []byte) (string, session.Certificate, error) {
	return f.Result(requestID, clientNode)
}

func (f *fakePasskeyService) BeginSession(requestID, sessionID, browserInstance string) ([]string, error) {
	return []string{}, nil
}

func (f *fakePasskeyService) IssueNonce(sessionID string) (string, error) {
	if sessionID == "unknown" {
		return "", session.ErrSessionUnknown
	}
	return "nonce-1", nil
}

func (f *fakePasskeyService) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	if sessionID == "unknown" {
		return session.ErrSessionUnknown
	}
	return nil
}

func (f *fakePasskeyService) Touch(sessionID string) (session.SessionStatus, error) {
	if sessionID == "unknown" {
		return session.SessionStatus{Ended: true, Reason: "unknown"}, session.ErrSessionUnknown
	}
	return session.SessionStatus{Ended: false}, nil
}

func (f *fakePasskeyService) Heartbeat(sessionID string) (session.SessionStatus, error) {
	return f.Touch(sessionID)
}

func (f *fakePasskeyService) End(sessionID string) error {
	if sessionID == "unknown" {
		return session.ErrSessionUnknown
	}
	return nil
}

func testAPIServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock"), AllowUIDs: []uint32{uint32(os.Getuid())}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func postPasskey(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestG2PasskeyAPI_Open(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	svc := &fakePasskeyService{host: "sign.example"}
	RegisterPasskey(s, svc)
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/open", map[string]any{
		"session_pub":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"client_node":      "client-1",
		"browser_instance": "browser-1",
		"tier":             "personal",
		"gui_origin":       "https://gui.example",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["signing_host"] != "sign.example" || resp["request_id"] == "" || resp["nonce"] == "" {
		t.Fatalf("resp=%v", resp)
	}
}

func TestG2PasskeyAPI_OpenBadTier(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/open", map[string]any{
		"session_pub":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"client_node":      "client-1",
		"browser_instance": "browser-1",
		"tier":             "owner",
		"gui_origin":       "https://gui.example",
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("code=%d", w.Code)
	}
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["error"] != "tier_mismatch" {
		t.Fatalf("resp=%v", resp)
	}
}

func TestG2PasskeyAPI_OpenBadOrigin(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/open", map[string]any{
		"session_pub":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"client_node":      "client-1",
		"browser_instance": "browser-1",
		"tier":             "personal",
		"gui_origin":       "*",
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_Result(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	svc := &fakePasskeyService{host: "sign.example", results: map[string]session.Certificate{
		"req-1": {Principal: "owner-1", SessionPub: make([]byte, 32), Node: "node-a", ClientNode: "client-1", DeviceTier: "personal", IssuedAtMs: 1000, Scope: []string{"content"}},
	}}
	RegisterPasskey(s, svc)
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/result", map[string]any{"request_id": "req-1", "client_node": "client-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["state"] != "done" || resp["cert"] == nil {
		t.Fatalf("resp=%v", resp)
	}
}

func TestG2PasskeyAPI_ResultOtherClient(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	svc := &fakePasskeyService{host: "sign.example", results: map[string]session.Certificate{
		"req-1": {Principal: "owner-1"},
	}}
	RegisterPasskey(s, svc)
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/result", map[string]any{"request_id": "req-1", "client_node": "client-2"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_UnknownFields(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	r := httptest.NewRequest(http.MethodPost, "/v1/signin/open", strings.NewReader(`{"session_pub":"AAAA","extra":1}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_BodyTooLarge(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	big := strings.Repeat("a", passkeyBodyMax+10)
	r := httptest.NewRequest(http.MethodPost, "/v1/signin/open", strings.NewReader(`{"session_pub":"`+big+`"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_NoService(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/signin/open", map[string]any{})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_SessionNonce(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/session/nonce", map[string]any{"session_id": "sess-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d", w.Code)
	}
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["nonce"] == "" {
		t.Fatal("expected nonce")
	}
}

func TestG2PasskeyAPI_SessionPop(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/session/pop", map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     "GET",
		"target":     "/v1/feed",
		"sig":        "AAAA",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["ok"] != true {
		t.Fatalf("resp=%v", resp)
	}
}

func TestG2PasskeyAPI_SessionTouch(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/session/touch", map[string]any{"session_id": "sess-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d", w.Code)
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["ended"] != false {
		t.Fatalf("resp=%v", resp)
	}
}

func TestG2PasskeyAPI_SessionEnd(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/session/end", map[string]any{"session_id": "sess-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_UnknownSession(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	h := PasskeyHandler(s)
	w := postPasskey(t, h, "/v1/session/nonce", map[string]any{"session_id": "unknown"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestG2PasskeyAPI_UnixSocket(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsPasskeyPath(r.URL.Path) {
			PasskeyHandler(s).ServeHTTP(w, r)
			return
		}
		s.ServeHTTP(w, r)
	})
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "test.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: mux}
	go srv.Serve(&credListener{Listener: ln, srv: s})
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("unix", ln.Addr().String())
	}}}
	b, _ := json.Marshal(map[string]any{"session_id": "sess-1"})
	resp, err := client.Post("http://unix/v1/session/touch", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code=%d", resp.StatusCode)
	}
}

func TestG2PasskeyAPI_DisallowedUID(t *testing.T) {
	s := testAPIServer(t)
	defer s.Close()
	s.peerUIDFn = func(net.Conn) (uint32, error) { return 99999, nil }
	RegisterPasskey(s, &fakePasskeyService{host: "sign.example"})
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "api.sock")
	s.socket = sock
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The credListener should close the connection before any request.
	// The server may already have closed its side, so a refused write is as good as a closed read.
	_, _ = conn.Write([]byte("POST /v1/signin/open HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		t.Fatal("expected connection closed")
	}
}

var _ = time.Second
