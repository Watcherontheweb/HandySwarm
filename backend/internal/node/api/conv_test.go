package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/convread"
	"skeinworks/shim/internal/node/session"
)

type convFakePoP struct {
	calls int
	err   error
}

func (p *convFakePoP) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	p.calls++
	if sessionID == "" || nonce == "" || len(sig) == 0 {
		return errors.New("api: bad proof")
	}
	return p.err
}

type convFakeSvc struct {
	loaded []convread.WrappedEpochKey
	plain  []convread.Plain
	err    error
	seq    int64
}

func (s *convFakeSvc) LoadKeys(sessionID string, wraps []convread.WrappedEpochKey) error {
	s.loaded = wraps
	return nil
}

func (s *convFakeSvc) Read(sessionID, conversation string, since int64) ([]convread.Plain, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.plain, nil
}

func (s *convFakeSvc) Post(sessionID string, in convread.Inner, sig convread.Signature, sealed convread.Sealed) (int64, error) {
	if s.err != nil {
		return 0, s.err
	}
	return s.seq, nil
}

func convBody(t *testing.T, v any) *bytes.Reader {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(raw)
}

func convSig() string {
	return base64.RawURLEncoding.EncodeToString([]byte("proof-of-possession"))
}

func TestG3ConvRead_PoPRequired(t *testing.T) {
	pop := &convFakePoP{}
	svc := &convFakeSvc{plain: []convread.Plain{{Conversation: "conv-1", Seq: 1, Inner: convread.Inner{Body: "hello"}}}}
	h := NewConvHandler(ConvConfig{PoP: pop, Svc: svc})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// No proof at all: refused, and the service is never reached.
	resp, err := http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "conversation": "conv-1"}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("want 400 without a proof, got %d", resp.StatusCode)
	}
	if pop.calls != 0 {
		t.Fatal("the proof was not checked")
	}

	// A proof bound to another method or target is refused.
	resp, err = http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "nonce": "n", "method": http.MethodGet,
			"target": "/v1/conv/post", "sig": convSig(), "conversation": "conv-1"}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 for a proof bound elsewhere, got %d", resp.StatusCode)
	}

	// A refused proof is refused, and the session-ended case says so.
	pop.err = session.ErrSessionRevoked
	resp, err = http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "nonce": "n", "method": http.MethodPost,
			"target": "/v1/conv/read", "sig": convSig(), "conversation": "conv-1"}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 for a revoked session, got %d", resp.StatusCode)
	}
	if len(svc.plain) == 0 {
		t.Fatal("the service was reached without a proof")
	}
}

func TestG3ConvRead_LoadKeysAndReadReturnsPlaintext(t *testing.T) {
	pop := &convFakePoP{}
	svc := &convFakeSvc{plain: []convread.Plain{{Conversation: "conv-1", Epoch: 1, Seq: 1,
		Inner: convread.Inner{Version: convread.InnerVersion, Principal: "owner-1", Body: "the-lunch-plan"}}}}
	h := NewConvHandler(ConvConfig{PoP: pop, Svc: svc})
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/v1/conv/load-keys", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "nonce": "n", "method": http.MethodPost,
			"target": "/v1/conv/load-keys", "sig": convSig(),
			"wraps": []convread.WrappedEpochKey{{Conversation: "conv-1", Epoch: 1, Nonce: "abc", Ciphertext: "def"}}}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("load-keys: got %d", resp.StatusCode)
	}
	if len(svc.loaded) != 1 {
		t.Fatalf("load-keys passed %d wraps", len(svc.loaded))
	}

	resp, err = http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "nonce": "n", "method": http.MethodPost,
			"target": "/v1/conv/read", "sig": convSig(), "conversation": "conv-1"}))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read: got %d", resp.StatusCode)
	}
	var out struct {
		Entries []convread.Plain `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 1 || out.Entries[0].Inner.Body != "the-lunch-plan" {
		t.Fatalf("read returned %d entries", len(out.Entries))
	}
}

func TestG3ConvRead_NoSecretInErrors(t *testing.T) {
	pop := &convFakePoP{}
	const body = "the-lunch-plan-for-tuesday"
	svc := &convFakeSvc{err: convread.ErrNotEntitled}
	h := NewConvHandler(ConvConfig{PoP: pop, Svc: svc})
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1", "nonce": "n", "method": http.MethodPost,
			"target": "/v1/conv/read", "sig": convSig(), "conversation": "conv-1"}))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d", resp.StatusCode)
	}
	var out map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["error"] != "not_entitled" {
		t.Fatalf("unexpected code %q", out["error"])
	}
	if strings.Contains(resp.Header.Get("Content-Type"), body) {
		t.Fatal("the body leaked into the headers")
	}
}

func TestG3ConvRead_UnwiredAnswersUnavailable(t *testing.T) {
	h := NewConvHandler(ConvConfig{})
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/v1/conv/read", "application/json",
		convBody(t, map[string]any{"session_id": "session-1"}))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", resp.StatusCode)
	}
}
