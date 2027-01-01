package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/session"
)

type reloadStub struct {
	ended bool
	err   error
	got   string
	calls int
}

func (f *reloadStub) Reload(sessionID string) (bool, error) {
	f.calls++
	f.got = sessionID
	return f.ended, f.err
}

func reloadRequest(t *testing.T, h http.Handler, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "/v1/session/reload", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestG2ReloadHandler_SharedSessionEnded(t *testing.T) {
	svc := &reloadStub{ended: true}
	s := &Server{}
	RegisterReload(s, svc)
	h := ReloadHandler(s)

	w := reloadRequest(t, h, http.MethodPost, `{"session_id":"device-1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["ended"] != true {
		t.Fatalf("body = %s, want ended true", w.Body.String())
	}
	if len(out) != 1 {
		t.Fatalf("body leaks more than ended: %s", w.Body.String())
	}
	if svc.got != "device-1" || svc.calls != 1 {
		t.Fatalf("service saw %q %d times", svc.got, svc.calls)
	}
}

func TestG2ReloadHandler_PersonalSessionStays(t *testing.T) {
	svc := &reloadStub{ended: false}
	s := &Server{}
	RegisterReload(s, svc)

	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":"device-2"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"ended":false`) {
		t.Fatalf("body = %s, want ended false", w.Body.String())
	}
}

func TestG2ReloadHandler_UnknownSessionAnswersEndedFalse(t *testing.T) {
	svc := &reloadStub{ended: false, err: session.ErrSessionUnknown}
	s := &Server{}
	RegisterReload(s, svc)

	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":"device-9"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"ended":false`) {
		t.Fatalf("body = %s, want ended false", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "device-9") || strings.Contains(strings.ToLower(w.Body.String()), "unknown") {
		t.Fatalf("body leaks the session id: %s", w.Body.String())
	}
}

func TestG2ReloadHandler_RefusesUnknownField(t *testing.T) {
	svc := &reloadStub{ended: true}
	s := &Server{}
	RegisterReload(s, svc)

	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":"device-1","owner":"owner-1"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if svc.calls != 0 {
		t.Fatal("the service ran for a refused body")
	}
}

func TestG2ReloadHandler_RefusesBadJSON(t *testing.T) {
	s := &Server{}
	RegisterReload(s, &reloadStub{ended: true})

	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestG2ReloadHandler_RefusesOversizedBody(t *testing.T) {
	s := &Server{}
	RegisterReload(s, &reloadStub{ended: true})

	body := `{"session_id":"` + strings.Repeat("a", passkeyBodyMax) + `"}`
	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, body)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", w.Code)
	}
}

func TestG2ReloadHandler_RefusesGet(t *testing.T) {
	svc := &reloadStub{ended: true}
	s := &Server{}
	RegisterReload(s, svc)

	w := reloadRequest(t, ReloadHandler(s), http.MethodGet, "")
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}
	if svc.calls != 0 {
		t.Fatal("the service ran for a GET")
	}
}

func TestG2ReloadHandler_NoServiceIsUnavailable(t *testing.T) {
	s := &Server{}
	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":"device-1"}`)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestG2IsReloadPath(t *testing.T) {
	if !IsReloadPath("/v1/session/reload") {
		t.Fatal("the reload path is not recognised")
	}
	for _, p := range []string{"/v1/session/end", "/v1/session/", "/v1/session/reload/x", "/v1/pos", ""} {
		if IsReloadPath(p) {
			t.Fatalf("%q must not be the reload path", p)
		}
	}
}

func TestG2ReloadHandler_EndedSessionDoesNotLeak(t *testing.T) {
	svc := &reloadStub{ended: true, err: session.ErrSessionRevoked}
	s := &Server{}
	RegisterReload(s, svc)

	w := reloadRequest(t, ReloadHandler(s), http.MethodPost, `{"session_id":"device-1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"ended":true`) {
		t.Fatalf("body = %s, want ended true", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "revoked") {
		t.Fatalf("body leaks the end reason: %s", w.Body.String())
	}
}
