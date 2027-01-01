package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G2-39aR2 (M3): the proof endpoint says why with its status, set before the body is written. A refusal is 401
// pop_refused; a session the node does not know is 404 unknown_session; an ended one is 401 session_ended.

type popSvc struct {
	fakePasskeyService
	err error
}

func (p *popSvc) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error { return p.err }

func popStatus(t *testing.T, err error) (int, map[string]any) {
	t.Helper()
	s := testAPIServer(t)
	defer s.Close()
	RegisterPasskey(s, &popSvc{fakePasskeyService: fakePasskeyService{host: "sign.example"}, err: err})
	w := postPasskey(t, PasskeyHandler(s), "/v1/session/pop", map[string]any{
		"session_id": "sess-1", "nonce": "nonce-1", "method": "GET", "target": "/v1/feed", "sig": "AAAA",
	})
	var m map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &m); e != nil {
		t.Fatalf("body %q: %v", w.Body.String(), e)
	}
	return w.Code, m
}

func TestG239aR2_PopRefusalIsA401WithTheCodeInTheBody(t *testing.T) {
	for name, err := range map[string]error{"bad signature": session.ErrPoPSig, "other": http.ErrAbortHandler} {
		code, m := popStatus(t, err)
		if code != http.StatusUnauthorized || m["error"] != "pop_refused" {
			t.Errorf("%s: status %d body %v", name, code, m)
		}
	}
}

func TestG239aR2_PopOfAnUnknownSessionIs404(t *testing.T) {
	code, m := popStatus(t, session.ErrSessionUnknown)
	if code != http.StatusNotFound || m["error"] != "unknown_session" {
		t.Fatalf("status %d body %v", code, m)
	}
}

func TestG239aR2_PopOfAnEndedSessionIs401SessionEnded(t *testing.T) {
	for _, err := range []error{session.ErrSessionEnded, session.ErrSessionExpired, session.ErrSessionRevoked, session.ErrSessionReplaced} {
		code, m := popStatus(t, err)
		if code != http.StatusUnauthorized || m["error"] != "session_ended" {
			t.Errorf("%v: status %d body %v", err, code, m)
		}
	}
}

func TestG239aR2_PopSuccessIsA200(t *testing.T) {
	code, m := popStatus(t, nil)
	if code != http.StatusOK || m["ok"] != true {
		t.Fatalf("status %d body %v", code, m)
	}
}
