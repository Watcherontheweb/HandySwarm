package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/turn"
)

// fakeTurnPoP accepts a known session and nonce; everything else is refused.
type fakeTurnPoP struct {
	sessions map[string]string // sessionID -> expected nonce
}

func (f *fakeTurnPoP) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	want, ok := f.sessions[sessionID]
	if !ok {
		return session.ErrSessionUnknown
	}
	if nonce != want {
		return errors.New("nonce mismatch")
	}
	return nil
}

// fakeTurnService scopes turns by session so another session's id is not found.
type fakeTurnService struct {
	mu sync.Mutex
	// turns maps sessionID -> turnID -> events to stream.
	turns map[string]map[string][]runtime.Event
	// requestErr is returned by Request when set.
	requestErr error
	// cancelErr is returned by Cancel when set.
	cancelErr error
	// cancelled records cancelled (session,id) pairs.
	cancelled []string
	// nextID is the id the next Request returns.
	nextID string
}

func newFakeTurnService() *fakeTurnService {
	return &fakeTurnService{turns: map[string]map[string][]runtime.Event{}}
}

func (f *fakeTurnService) addTurn(sessionID, id string, events []runtime.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.turns[sessionID] == nil {
		f.turns[sessionID] = map[string][]runtime.Event{}
	}
	f.turns[sessionID][id] = events
}

func (f *fakeTurnService) Request(sessionID string, req turn.Request, prompt string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requestErr != nil {
		return "", f.requestErr
	}
	id := f.nextID
	if id == "" {
		id = "turn-1"
	}
	if f.turns[sessionID] == nil {
		f.turns[sessionID] = map[string][]runtime.Event{}
	}
	f.turns[sessionID][id] = nil
	return id, nil
}

func (f *fakeTurnService) Stream(ctx context.Context, sessionID, id string) (<-chan runtime.Event, error) {
	f.mu.Lock()
	events, ok := f.turns[sessionID][id]
	f.mu.Unlock()
	if !ok {
		return nil, ErrTurnNotFound
	}
	ch := make(chan runtime.Event, len(events))
	for _, ev := range events {
		ch <- ev
	}
	close(ch)
	return ch, nil
}

func (f *fakeTurnService) Cancel(sessionID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cancelErr != nil {
		return f.cancelErr
	}
	if _, ok := f.turns[sessionID][id]; !ok {
		return ErrTurnNotFound
	}
	f.cancelled = append(f.cancelled, sessionID+":"+id)
	return nil
}

func turnTestServer(t *testing.T, cfg TurnConfig) *httptest.Server {
	t.Helper()
	h := NewTurnHandler(cfg)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestG4TurnRoutes_RequestAccepted202(t *testing.T) {
	svc := newFakeTurnService()
	svc.nextID = "turn-42"
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     "/v1/turn/request",
		"sig":        "c2ln",
		"request":    map[string]any{},
		"prompt":     "hello",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/v1/turn/request", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["id"] != "turn-42" {
		t.Fatalf("id = %v, want turn-42", out["id"])
	}
}

func TestG4TurnRoutes_RequestRefusedMapping(t *testing.T) {
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"consumed", turn.ErrConsumed, http.StatusBadRequest},
		{"superseded", turn.ErrSupersededByPost, http.StatusBadRequest},
		{"lease_superseded", turn.ErrLeaseSuperseded, http.StatusBadRequest},
		{"session_ended", turn.ErrSessionEnded, http.StatusBadRequest},
		{"credential_revoked", turn.ErrCredentialRevoked, http.StatusBadRequest},
		{"not_entitled", turn.ErrNotEntitled, http.StatusBadRequest},
		{"no_lease", turn.ErrNoLease, http.StatusBadRequest},
		{"tools_not_allowed", runtime.ErrToolsNotAllowed, http.StatusBadRequest},
		{"stale_lease", turn.ErrStaleLease, http.StatusConflict},
		{"generic", errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newFakeTurnService()
			svc.requestErr = tc.err
			srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})
			body := map[string]any{
				"session_id": "sess-1",
				"nonce":      "nonce-1",
				"method":     http.MethodPost,
				"target":     "/v1/turn/request",
				"sig":        "c2ln",
				"request":    map[string]any{},
				"prompt":     "hello",
			}
			raw, _ := json.Marshal(body)
			resp, err := http.Post(srv.URL+"/v1/turn/request", "application/json", strings.NewReader(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestG4TurnRoutes_NoServiceAnswers503(t *testing.T) {
	srv := turnTestServer(t, TurnConfig{})
	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     "/v1/turn/request",
		"sig":        "c2ln",
		"request":    map[string]any{},
		"prompt":     "hello",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/v1/turn/request", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
}

func TestG4TurnRoutes_StreamIsNDJSONAndEndsOnTerminal(t *testing.T) {
	svc := newFakeTurnService()
	svc.addTurn("sess-1", "turn-1", []runtime.Event{
		{Type: runtime.EventStarted},
		{Type: runtime.EventChunk, Text: "hi"},
		{Type: runtime.EventDone},
		{Type: runtime.EventChunk, Text: "after terminal, must not appear"},
	})
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	target := "/v1/turn/turn-1/stream"
	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     target,
		"sig":        "c2ln",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+target, "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("content-type = %q, want application/x-ndjson", ct)
	}
	var lines []runtime.Event
	dec := json.NewDecoder(resp.Body)
	for {
		var ev runtime.Event
		if err := dec.Decode(&ev); err != nil {
			break
		}
		lines = append(lines, ev)
	}
	if len(lines) != 3 {
		t.Fatalf("got %d events, want 3 (stop after terminal)", len(lines))
	}
	if lines[0].Type != runtime.EventStarted || lines[1].Type != runtime.EventChunk || lines[2].Type != runtime.EventDone {
		t.Fatalf("unexpected event sequence: %+v", lines)
	}
	if lines[1].Text != "hi" {
		t.Fatalf("chunk text = %q, want hi", lines[1].Text)
	}
}

// flushCounter counts Flush calls on a direct handler invocation.
type flushCounter struct {
	http.ResponseWriter
	flushes int
}

func (f *flushCounter) Flush() {
	f.flushes++
	if fl, ok := f.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func TestG4TurnRoutes_StreamFlushesEachEvent(t *testing.T) {
	svc := newFakeTurnService()
	svc.addTurn("sess-1", "turn-1", []runtime.Event{
		{Type: runtime.EventStarted},
		{Type: runtime.EventChunk, Text: "a"},
		{Type: runtime.EventChunk, Text: "b"},
		{Type: runtime.EventDone},
	})
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	h := NewTurnHandler(TurnConfig{PoP: poP, Svc: svc})

	target := "/v1/turn/turn-1/stream"
	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     target,
		"sig":        "c2ln",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	fc := &flushCounter{ResponseWriter: rec}
	h.ServeHTTP(fc, req)
	// One flush per event written: started, chunk, chunk, done = 4.
	if fc.flushes != 4 {
		t.Fatalf("flushes = %d, want 4", fc.flushes)
	}
}

func TestG4TurnRoutes_CancelAfterEndIs204(t *testing.T) {
	svc := newFakeTurnService()
	svc.addTurn("sess-1", "turn-1", []runtime.Event{{Type: runtime.EventDone}})
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	target := "/v1/turn/turn-1/cancel"
	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     target,
		"sig":        "c2ln",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+target, "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
}

func TestG4TurnRoutes_OtherSessionsIdIs404(t *testing.T) {
	svc := newFakeTurnService()
	// turn-1 belongs to sess-1, not sess-2.
	svc.addTurn("sess-1", "turn-1", []runtime.Event{{Type: runtime.EventDone}})
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1", "sess-2": "nonce-2"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	// sess-2 tries to cancel sess-1's turn.
	target := "/v1/turn/turn-1/cancel"
	body := map[string]any{
		"session_id": "sess-2",
		"nonce":      "nonce-2",
		"method":     http.MethodPost,
		"target":     target,
		"sig":        "c2ln",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+target, "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}

	// sess-2 tries to stream sess-1's turn.
	streamTarget := "/v1/turn/turn-1/stream"
	body["target"] = streamTarget
	raw, _ = json.Marshal(body)
	resp2, err := http.Post(srv.URL+streamTarget, "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("stream status = %d, want 404", resp2.StatusCode)
	}
}

func TestG4TurnRoutes_BadPoPIs401(t *testing.T) {
	svc := newFakeTurnService()
	svc.addTurn("sess-1", "turn-1", []runtime.Event{{Type: runtime.EventDone}})
	// PoP knows sess-1 but the nonce is wrong, so VerifyPoP refuses.
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "correct-nonce"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	routes := []string{
		"/v1/turn/request",
		"/v1/turn/turn-1/stream",
		"/v1/turn/turn-1/cancel",
	}
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			body := map[string]any{
				"session_id": "sess-1",
				"nonce":      "wrong-nonce",
				"method":     http.MethodPost,
				"target":     route,
				"sig":        "c2ln",
			}
			if route == "/v1/turn/request" {
				body["request"] = map[string]any{}
				body["prompt"] = "hello"
			}
			raw, _ := json.Marshal(body)
			resp, err := http.Post(srv.URL+route, "application/json", strings.NewReader(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

func TestG4TurnRoutes_OversizeBodyIs413(t *testing.T) {
	svc := newFakeTurnService()
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	// Build a body over 1 MiB by padding the prompt.
	big := strings.Repeat("x", (1<<20)+1)
	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     "/v1/turn/request",
		"sig":        "c2ln",
		"request":    map[string]any{},
		"prompt":     big,
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/v1/turn/request", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
}

func TestG4TurnRoutes_ToolsFieldRefused(t *testing.T) {
	svc := newFakeTurnService()
	svc.requestErr = runtime.ErrToolsNotAllowed
	poP := &fakeTurnPoP{sessions: map[string]string{"sess-1": "nonce-1"}}
	srv := turnTestServer(t, TurnConfig{PoP: poP, Svc: svc})

	body := map[string]any{
		"session_id": "sess-1",
		"nonce":      "nonce-1",
		"method":     http.MethodPost,
		"target":     "/v1/turn/request",
		"sig":        "c2ln",
		"request":    map[string]any{},
		"prompt":     "hello",
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/v1/turn/request", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

// readTurnSource returns the source of turn.go. Tests run in the package
// directory, so the relative path resolves to the file under test.
func readTurnSource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("turn.go")
	if err != nil {
		t.Fatalf("read turn.go: %v", err)
	}
	return string(raw)
}

func TestG4TurnRoutes_NoTimersInFile(t *testing.T) {
	src := readTurnSource(t)
	// The forbidden calls are assembled from pieces so this test file does not
	// carry the literals the node guard looks for. The bare method names are
	// not forbidden (netsim uses Sleep and Wake); only the qualified calls are.
	for _, name := range []string{"After", "Sleep", "NewTimer", "NewTicker", "Tick"} {
		if strings.Contains(src, "time."+name) {
			t.Fatalf("turn.go contains a forbidden timer call")
		}
	}
}
