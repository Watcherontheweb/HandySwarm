package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// g738Clock is a fixed, synthetic clock so no test reads the wall clock (CONTRACT 4).
func g738Clock() func() time.Time {
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time { return base }
}

// TestG3Server_NewCloseHub exercises the exported lifecycle: New builds a usable server,
// Hub exposes a non-nil hub, and Close shuts down without panicking.
func TestG3Server_NewCloseHub(t *testing.T) {
	s := New(Options{Now: g738Clock()})
	if s == nil {
		t.Fatal("New returned nil")
	}
	if s.Hub() == nil {
		t.Fatal("Hub returned nil on a freshly built server")
	}
	s.Close()
}

// TestG3Server_PruneSessionsFresh asserts the exported pruner reports zero removals on an
// empty store, exercising the store round-trip in PruneSessions.
func TestG3Server_PruneSessionsFresh(t *testing.T) {
	s := New(Options{Now: g738Clock()})
	defer s.Close()
	if n := s.PruneSessions(); n != 0 {
		t.Fatalf("PruneSessions on a fresh store = %d, want 0", n)
	}
}

// TestG3Server_PruneSessionsRepeatable asserts the pruner is idempotent: running it twice on
// an empty store still removes nothing and does not corrupt the store.
func TestG3Server_PruneSessionsRepeatable(t *testing.T) {
	s := New(Options{Now: g738Clock()})
	defer s.Close()
	if n := s.PruneSessions(); n != 0 {
		t.Fatalf("first PruneSessions = %d, want 0", n)
	}
	if n := s.PruneSessions(); n != 0 {
		t.Fatalf("second PruneSessions = %d, want 0", n)
	}
}

// TestG3Server_ServeHTTPRefusesUnknownHost asserts the documented host gate: a host that is
// not on the allow list is refused with 421 Misdirected Request before the router runs.
func TestG3Server_ServeHTTPRefusesUnknownHost(t *testing.T) {
	s := New(Options{Now: g738Clock(), AllowedHosts: []string{"node-a.example:8787"}})
	defer s.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "node-b.example:8787"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status = %d, want %d", rec.Code, http.StatusMisdirectedRequest)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("refusal body is not JSON: %v", err)
	}
	if body["error"] != "Unknown host" {
		t.Fatalf("refusal error = %q, want %q", body["error"], "Unknown host")
	}
}

// TestG3Server_ServeHTTPAllowsListedHost asserts the host gate lets an allow-listed host
// through to the router (it must not be refused as misdirected).
func TestG3Server_ServeHTTPAllowsListedHost(t *testing.T) {
	s := New(Options{Now: g738Clock(), AllowedHosts: []string{"node-a.example:8787"}})
	defer s.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "node-a.example:8787"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code == http.StatusMisdirectedRequest {
		t.Fatalf("allow-listed host was refused as misdirected: %d", rec.Code)
	}
}

// TestG3Server_ServeHTTPSecurityHeaders asserts every response, including a refused one,
// carries the security headers ServeHTTP installs before the host gate.
func TestG3Server_ServeHTTPSecurityHeaders(t *testing.T) {
	s := New(Options{Now: g738Clock(), AllowedHosts: []string{"node-a.example:8787"}})
	defer s.Close()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "node-b.example:8787"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Header().Get("X-Content-Type-Options") == "" {
		t.Fatal("X-Content-Type-Options header is missing on a refused response")
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("content-type on a refused response = %q", rec.Header().Get("Content-Type"))
	}
}

// TestG3Server_WriteErrShape asserts the error wire shape the front end reads:
// {"error": "..."} with the JSON content type and no-store caching.
func TestG3Server_WriteErrShape(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, http.StatusForbidden, "nope")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control = %q, want no-store", cc)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if body["error"] != "nope" {
		t.Fatalf("error = %q, want %q", body["error"], "nope")
	}
}

// TestG3Server_WriteJSONShape asserts writeJSON writes the requested status, the JSON content
// type, no-store caching and the encoded value.
func TestG3Server_WriteJSONShape(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusCreated, map[string]int{"n": 1})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control = %q, want no-store", cc)
	}
	var body map[string]int
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if body["n"] != 1 {
		t.Fatalf("body n = %d, want 1", body["n"])
	}
}

// TestG3Server_HTTPErrorCarriesStatusAndMessage asserts fail builds an *httpError that keeps
// the status handlers use to drive writeErr and the message Error() reports.
func TestG3Server_HTTPErrorCarriesStatusAndMessage(t *testing.T) {
	err := fail(http.StatusTeapot, "teapot")
	var he *httpError
	if !errors.As(err, &he) {
		t.Fatalf("fail returned %T, want *httpError", err)
	}
	if he.status != http.StatusTeapot {
		t.Fatalf("status = %d, want %d", he.status, http.StatusTeapot)
	}
	if he.Error() != "teapot" {
		t.Fatalf("Error() = %q, want %q", he.Error(), "teapot")
	}
}

// TestG3Server_DecodeNilBody asserts a request with no body decodes cleanly (no error).
func TestG3Server_DecodeNilBody(t *testing.T) {
	var v map[string]any
	if err := decode(&http.Request{}, &v); err != nil {
		t.Fatalf("decode(nil body) = %v, want nil", err)
	}
}

// TestG3Server_DecodeObject asserts a well-formed JSON object decodes into the target value.
func TestG3Server_DecodeObject(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":"b"}`))
	var v map[string]string
	if err := decode(req, &v); err != nil {
		t.Fatalf("decode(object body) = %v, want nil", err)
	}
	if v["a"] != "b" {
		t.Fatalf("decoded a = %q, want %q", v["a"], "b")
	}
}

// TestG3Server_DecodeMalformedBody asserts a malformed JSON body is refused with a 400
// httpError carrying the documented message.
func TestG3Server_DecodeMalformedBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{"))
	var v map[string]any
	err := decode(req, &v)
	if err == nil {
		t.Fatal("decode(malformed body) = nil, want an error")
	}
	he, ok := err.(*httpError)
	if !ok {
		t.Fatalf("decode error type = %T, want *httpError", err)
	}
	if he.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", he.status, http.StatusBadRequest)
	}
	if he.msg != "Malformed JSON body" {
		t.Fatalf("msg = %q, want %q", he.msg, "Malformed JSON body")
	}
}

// TestG3Server_DecodeWrongShape asserts a JSON array where an object is expected is refused
// with the same 400 httpError and message, so the front end sees one error shape.
func TestG3Server_DecodeWrongShape(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`[1,2]`))
	var v map[string]any
	err := decode(req, &v)
	if err == nil {
		t.Fatal("decode(array body into object) = nil, want an error")
	}
	var he *httpError
	if !errors.As(err, &he) {
		t.Fatalf("decode error type = %T, want *httpError", err)
	}
	if he.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", he.status, http.StatusBadRequest)
	}
	if he.Error() != "Malformed JSON body" {
		t.Fatalf("Error() = %q, want %q", he.Error(), "Malformed JSON body")
	}
}
