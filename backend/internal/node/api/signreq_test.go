package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/signing"
)

type signFakeStore struct {
	mu         sync.Mutex
	openErr    error
	requestID  string
	nonce      string
	signed     []byte
	done       bool
	resultErr  error
	openCalls  int
	lastPub    []byte
	lastNode   string
	lastEntry  []byte
	lastSig    []byte
	lastResult string
}

func (f *signFakeStore) Open(sessionPub []byte, clientNode string, canonicalEntry []byte, sig []byte) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openCalls++
	f.lastPub = append([]byte(nil), sessionPub...)
	f.lastNode = clientNode
	f.lastEntry = append([]byte(nil), canonicalEntry...)
	f.lastSig = append([]byte(nil), sig...)
	if f.openErr != nil {
		return "", "", f.openErr
	}
	return f.requestID, f.nonce, nil
}

func (f *signFakeStore) Result(requestID string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastResult = requestID
	if f.resultErr != nil {
		return nil, false, f.resultErr
	}
	return append([]byte(nil), f.signed...), f.done, nil
}

type signFakeCommitter struct {
	mu    sync.Mutex
	calls int
	last  entry.Entry
	hash  string
	pos   uint64
	err   error
}

func (f *signFakeCommitter) Commit(e entry.Entry) (string, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.last = e
	if f.err != nil {
		return "", 0, f.err
	}
	return f.hash, f.pos, nil
}

func (f *signFakeCommitter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newSignTestServer(t *testing.T, svc SigningRequests, c Committer) *Server {
	t.Helper()
	s := &Server{committer: c}
	RegisterSigning(s, svc, "signing.example")
	return s
}

func signServe[B string | []byte](t *testing.T, s *Server, method, path string, body B) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	SigningHandler(s).ServeHTTP(rec, req)
	return rec
}

func decodeSignResp(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v (body %q)", err, rec.Body.String())
	}
	return out
}

func TestG2SignReq_open_ok(t *testing.T) {
	fake := &signFakeStore{requestID: "req-1", nonce: "nonce-1"}
	s := newSignTestServer(t, fake, &signFakeCommitter{})
	pub := []byte("session-pub-bytes")
	canonical := []byte(`{"id":"owner-1"}`)
	sig := []byte("sig-bytes")
	body, _ := json.Marshal(map[string]string{
		"session_pub": base64.RawURLEncoding.EncodeToString(pub),
		"client_node": "node-a",
		"entry":       base64.RawURLEncoding.EncodeToString(canonical),
		"sig":         base64.RawURLEncoding.EncodeToString(sig),
	})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/open", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	out := decodeSignResp(t, rec)
	if out["request_id"] != "req-1" || out["nonce"] != "nonce-1" || out["signing_host"] != "signing.example" {
		t.Fatalf("ticket = %v", out)
	}
	if !reflect.DeepEqual(fake.lastPub, pub) || fake.lastNode != "node-a" ||
		!reflect.DeepEqual(fake.lastEntry, canonical) || !reflect.DeepEqual(fake.lastSig, sig) {
		t.Fatalf("store got %+v", fake)
	}
}

func TestG2SignReq_open_bad_proof(t *testing.T) {
	fake := &signFakeStore{openErr: signing.ErrInvalidPoP}
	s := newSignTestServer(t, fake, &signFakeCommitter{})
	body, _ := json.Marshal(map[string]string{
		"session_pub": base64.RawURLEncoding.EncodeToString([]byte("pub")),
		"client_node": "node-a",
		"entry":       base64.RawURLEncoding.EncodeToString([]byte("entry")),
		"sig":         base64.RawURLEncoding.EncodeToString([]byte("sig")),
	})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/open", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if decodeSignResp(t, rec)["error"] != "bad_proof" {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

func TestG2SignReq_open_bad_body(t *testing.T) {
	s := newSignTestServer(t, &signFakeStore{requestID: "r", nonce: "n"}, &signFakeCommitter{})
	cases := []string{
		"not json",
		`{"session_pub":"cHVi","client_node":"node-a","entry":"eW50","sig":"c2ln","extra":1}`,
		`{"client_node":"node-a","entry":"eW50","sig":"c2ln"}`,
		`{"session_pub":"","client_node":"node-a","entry":"eW50","sig":"c2ln"}`,
		`{"session_pub":"cHVi","client_node":"","entry":"eW50","sig":"c2ln"}`,
		`{"session_pub":"cHVi","client_node":"node-a","entry":"","sig":"c2ln"}`,
		`{"session_pub":"cHVi","client_node":"node-a","entry":"eW50","sig":""}`,
		`{"session_pub":"!!!","client_node":"node-a","entry":"eW50","sig":"c2ln"}`,
	}
	for _, body := range cases {
		rec := signServe(t, s, http.MethodPost, "/v1/sign/open", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want 400", body, rec.Code)
		}
		if decodeSignResp(t, rec)["error"] != "bad_request" {
			t.Fatalf("body %q: %q", body, rec.Body.String())
		}
	}
}

func TestG2SignReq_method_not_allowed(t *testing.T) {
	s := newSignTestServer(t, &signFakeStore{}, &signFakeCommitter{})
	for _, path := range []string{"/v1/sign/open", "/v1/sign/result"} {
		rec := signServe(t, s, http.MethodGet, path, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: status = %d, want 405", path, rec.Code)
		}
		if decodeSignResp(t, rec)["error"] != "method_not_allowed" {
			t.Fatalf("%s: body = %q", path, rec.Body.String())
		}
	}
}

func TestG2SignReq_unavailable(t *testing.T) {
	rec := signServe(t, &Server{}, http.MethodPost, "/v1/sign/open", "{}")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if decodeSignResp(t, rec)["error"] != "unavailable" {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

func TestG2SignReq_result_pending(t *testing.T) {
	fake := &signFakeStore{done: false}
	c := &signFakeCommitter{}
	s := newSignTestServer(t, fake, c)
	body, _ := json.Marshal(map[string]string{"request_id": "req-1"})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if decodeSignResp(t, rec)["state"] != "pending" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if c.callCount() != 0 {
		t.Fatalf("committer called %d times, want 0", c.callCount())
	}
	if fake.lastResult != "req-1" {
		t.Fatalf("result asked for %q", fake.lastResult)
	}
}

func TestG2SignReq_result_committed(t *testing.T) {
	signed := []byte(`{"id":"owner-1"}`)
	fake := &signFakeStore{done: true, signed: signed}
	c := &signFakeCommitter{hash: "hash-1", pos: 7}
	s := newSignTestServer(t, fake, c)
	body, _ := json.Marshal(map[string]string{"request_id": "req-1"})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	out := decodeSignResp(t, rec)
	if out["state"] != "committed" || out["entry_hash"] != "hash-1" || out["fold_pos"] != float64(7) {
		t.Fatalf("body = %v", out)
	}
	if c.callCount() != 1 {
		t.Fatalf("committer calls = %d, want 1", c.callCount())
	}
	var want entry.Entry
	if err := json.Unmarshal(signed, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.last, want) {
		t.Fatalf("committed entry = %+v, want %+v", c.last, want)
	}
}

func TestG2SignReq_result_twice_commits_once(t *testing.T) {
	fake := &signFakeStore{done: true, signed: []byte(`{"id":"owner-1"}`)}
	c := &signFakeCommitter{hash: "hash-1", pos: 7}
	s := newSignTestServer(t, fake, c)
	body, _ := json.Marshal(map[string]string{"request_id": "req-1"})
	for i := 0; i < 2; i++ {
		rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		out := decodeSignResp(t, rec)
		if out["state"] != "committed" || out["entry_hash"] != "hash-1" || out["fold_pos"] != float64(7) {
			t.Fatalf("body = %v", out)
		}
	}
	if c.callCount() != 1 {
		t.Fatalf("committer calls = %d, want 1", c.callCount())
	}
}

func TestG2SignReq_result_refused(t *testing.T) {
	fake := &signFakeStore{done: true, signed: []byte(`{"id":"owner-1"}`)}
	c := &signFakeCommitter{err: errors.New("duplicate-entry")}
	s := newSignTestServer(t, fake, c)
	body, _ := json.Marshal(map[string]string{"request_id": "req-1"})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	out := decodeSignResp(t, rec)
	if out["error"] != "refused" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "duplicate-entry") {
		t.Fatalf("refusal leaked detail: %q", rec.Body.String())
	}
}

func TestG2SignReq_result_unknown(t *testing.T) {
	fake := &signFakeStore{resultErr: signing.ErrNoRequest}
	s := newSignTestServer(t, fake, &signFakeCommitter{})
	body, _ := json.Marshal(map[string]string{"request_id": "req-9"})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if decodeSignResp(t, rec)["error"] != "unknown" {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

func TestG2SignReq_result_cancelled_and_expired(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{signing.ErrRequestCancelled, "cancelled"},
		{signing.ErrRequestExpired, "expired"},
	} {
		s := newSignTestServer(t, &signFakeStore{resultErr: tc.err}, &signFakeCommitter{})
		body, _ := json.Marshal(map[string]string{"request_id": "req-1"})
		rec := signServe(t, s, http.MethodPost, "/v1/sign/result", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if decodeSignResp(t, rec)["state"] != tc.want {
			t.Fatalf("body = %q, want state %q", rec.Body.String(), tc.want)
		}
	}
}

func TestG2SignReq_is_path(t *testing.T) {
	if !IsSigningPath("/v1/sign/open") || !IsSigningPath("/v1/sign/result") {
		t.Fatal("signing paths not matched")
	}
	if IsSigningPath("/v1/signin/open") || IsSigningPath("/v1/entries") || IsSigningPath("/v1/sign") {
		t.Fatal("non-signing path matched")
	}
}

// signEd25519PoP is the small in-house proof-of-possession verifier the real
// store test drives.
type signEd25519PoP struct{}

func (signEd25519PoP) Verify(sessionPub, requestBytes, sig []byte) error {
	if len(sessionPub) != ed25519.PublicKeySize {
		return errors.New("bad session key")
	}
	if !ed25519.Verify(ed25519.PublicKey(sessionPub), requestBytes, sig) {
		return errors.New("bad signature")
	}
	return nil
}

func TestG2SignReq_real_store_commits(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	now := int64(1000)
	store := signing.NewStore(func() int64 { return now }, nil, signEd25519PoP{})
	c := &signFakeCommitter{hash: "hash-1", pos: 3}
	s := newSignTestServer(t, store, c)

	clientNode := "node-a"
	canonical := []byte(`{"id":"owner-1"}`)
	body := signing.RequestBytes(pub, clientNode, canonical)
	sig := ed25519.Sign(priv, body)

	openBody, _ := json.Marshal(map[string]string{
		"session_pub": base64.RawURLEncoding.EncodeToString(pub),
		"client_node": clientNode,
		"entry":       base64.RawURLEncoding.EncodeToString(canonical),
		"sig":         base64.RawURLEncoding.EncodeToString(sig),
	})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/open", openBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("open status = %d (body %q)", rec.Code, rec.Body.String())
	}
	ticket := decodeSignResp(t, rec)
	requestID, _ := ticket["request_id"].(string)
	nonce, _ := ticket["nonce"].(string)
	if requestID == "" || nonce == "" {
		t.Fatalf("ticket = %v", ticket)
	}

	// Drive the store as the signing page would.
	cred, err := store.Exchange(nonce, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	view, err := store.Request(cred, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if view.RequestID != requestID {
		t.Fatalf("view request id = %q, want %q", view.RequestID, requestID)
	}
	signed := []byte(`{"id":"owner-1"}`)
	if err := store.Submit(cred, clientNode, "tab-1", signed); err != nil {
		t.Fatalf("submit: %v", err)
	}

	resultBody, _ := json.Marshal(map[string]string{"request_id": requestID})
	rec2 := signServe(t, s, http.MethodPost, "/v1/sign/result", resultBody)
	if rec2.Code != http.StatusOK {
		t.Fatalf("result status = %d (body %q)", rec2.Code, rec2.Body.String())
	}
	out := decodeSignResp(t, rec2)
	if out["state"] != "committed" || out["entry_hash"] != "hash-1" || out["fold_pos"] != float64(3) {
		t.Fatalf("body = %v", out)
	}
	if c.callCount() != 1 {
		t.Fatalf("committer calls = %d, want 1", c.callCount())
	}
	var want entry.Entry
	if err := json.Unmarshal(signed, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.last, want) {
		t.Fatalf("committed entry = %+v, want %+v", c.last, want)
	}
}

func TestG2SignReq_real_store_bad_proof(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	store := signing.NewStore(func() int64 { return 1000 }, nil, signEd25519PoP{})
	s := newSignTestServer(t, store, &signFakeCommitter{})

	canonical := []byte(`{"id":"owner-1"}`)
	// Sign the wrong bytes: a proof for another request is never valid.
	sig := ed25519.Sign(priv, signing.RequestBytes(pub, "node-b", canonical))
	openBody, _ := json.Marshal(map[string]string{
		"session_pub": base64.RawURLEncoding.EncodeToString(pub),
		"client_node": "node-a",
		"entry":       base64.RawURLEncoding.EncodeToString(canonical),
		"sig":         base64.RawURLEncoding.EncodeToString(sig),
	})
	rec := signServe(t, s, http.MethodPost, "/v1/sign/open", openBody)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if decodeSignResp(t, rec)["error"] != "bad_proof" {
		t.Fatalf("body = %q", rec.Body.String())
	}
}
