package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type pendingSigning struct{}

func (pendingSigning) Open(sessionPub []byte, clientNode string, canonicalEntry []byte, sig []byte) (string, string, error) {
	return "req-1", "nonce-1", nil
}
func (pendingSigning) Result(requestID string) ([]byte, bool, error) { return nil, false, nil }

// G2-55: the node's socket server routes /v1/sign/ to the signing handler: 503 until a store is registered, then the
// registered store answers.
func TestG255_ServerRoutesSigningPaths(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	post := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/sign/result", strings.NewReader(`{"request_id":"req-1"}`))
		req.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unregistered: status %d, want 503 (%s)", rec.Code, rec.Body.String())
	}
	RegisterSigning(srv, pendingSigning{}, "sign.example")
	rec := post()
	if rec.Code != http.StatusOK {
		t.Fatalf("registered: status %d (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["state"] != "pending" {
		t.Fatalf("registered: body %s", rec.Body.String())
	}
}
