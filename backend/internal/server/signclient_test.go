package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
)

// signClientNode serves h over a unix socket with httptest and returns a Client
// pointed at it.
func signClientNode(t *testing.T, h http.Handler) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "node.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() { srv.Close() })
	return NewClient(sock)
}

type signCaptured struct {
	mu   sync.Mutex
	body map[string]any
}

func (s *signCaptured) set(b map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = b
}

func (s *signCaptured) get() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body
}

func TestG2SignClient_open(t *testing.T) {
	got := &signCaptured{}
	c := signClientNode(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sign/open" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Errorf("decode request: %v", err)
		}
		got.set(b)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"request_id":   "req-1",
			"nonce":        "nonce-1",
			"signing_host": "signing.example",
		})
	}))
	ticket, err := c.OpenSigning(context.Background(), SigningOpen{
		SessionPub: []byte("session-pub"),
		ClientNode: "node-a",
		Entry:      []byte(`{"id":"owner-1"}`),
		Sig:        []byte("sig-bytes"),
	})
	if err != nil {
		t.Fatalf("OpenSigning: %v", err)
	}
	if ticket.RequestID != "req-1" || ticket.Nonce != "nonce-1" || ticket.SigningHost != "signing.example" {
		t.Fatalf("ticket = %+v", ticket)
	}
	b := got.get()
	if b["session_pub"] != base64RawURL([]byte("session-pub")) {
		t.Fatalf("session_pub = %v", b["session_pub"])
	}
	if b["client_node"] != "node-a" {
		t.Fatalf("client_node = %v", b["client_node"])
	}
	if b["entry"] != base64RawURL([]byte(`{"id":"owner-1"}`)) {
		t.Fatalf("entry = %v", b["entry"])
	}
	if b["sig"] != base64RawURL([]byte("sig-bytes")) {
		t.Fatalf("sig = %v", b["sig"])
	}
}

func TestG2SignClient_open_bad_proof(t *testing.T) {
	c := signClientNode(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "bad_proof"})
	}))
	_, err := c.OpenSigning(context.Background(), SigningOpen{
		SessionPub: []byte("session-pub"),
		ClientNode: "node-a",
		Entry:      []byte(`{"id":"owner-1"}`),
		Sig:        []byte("sig-bytes"),
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var ae *apiError
	if !errors.As(err, &ae) || ae.Code != "bad_proof" {
		t.Fatalf("err = %v", err)
	}
}

func TestG2SignClient_result_committed(t *testing.T) {
	c := signClientNode(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sign/result" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body["request_id"] != "req-1" {
			t.Errorf("request_id = %v", body["request_id"])
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"state":      "committed",
			"entry_hash": "hash-1",
			"fold_pos":   uint64(7),
		})
	}))
	st, err := c.SigningResult(context.Background(), "req-1")
	if err != nil {
		t.Fatalf("SigningResult: %v", err)
	}
	if st.State != "committed" || st.EntryHash != "hash-1" || st.FoldPos != 7 {
		t.Fatalf("state = %+v", st)
	}
}

func TestG2SignClient_result_pending(t *testing.T) {
	c := signClientNode(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"state": "pending"})
	}))
	st, err := c.SigningResult(context.Background(), "req-1")
	if err != nil {
		t.Fatalf("SigningResult: %v", err)
	}
	if st.State != "pending" || st.EntryHash != "" || st.FoldPos != 0 {
		t.Fatalf("state = %+v", st)
	}
}

func TestG2SignClient_result_refused(t *testing.T) {
	c := signClientNode(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "refused"})
	}))
	_, err := c.SigningResult(context.Background(), "req-1")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var ae *apiError
	if !errors.As(err, &ae) || ae.Code != "refused" {
		t.Fatalf("err = %v", err)
	}
}
