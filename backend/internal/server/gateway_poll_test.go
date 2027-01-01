package server

import (
	"encoding/json"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
)

type pollAnswer struct {
	Cursor string            `json:"cursor"`
	Events []json.RawMessage `json:"events"`
	Closed string            `json:"closed"`
}

func pollOnce(t *testing.T, e *env, cookie, cursor string) (resp, pollAnswer) {
	t.Helper()
	r := e.do("POST", "/api/gateway/poll", map[string]string{"cursor": cursor}, reqOpt{cookie: cookie})
	var a pollAnswer
	if r.status == 200 {
		r.json(t, &a)
	}
	return r, a
}

func eventType(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var ev struct {
		T string `json:"t"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	return ev.T
}

// The HTTP long-poll gateway (for desktop windows that cannot open a WebSocket) delivers READY first, just like /ws.
func TestGatewayPoll_OpenSendsReady(t *testing.T) {
	e := newEnv(t, nil)
	r, a := pollOnce(t, e, e.login("u-owner"), "")
	wantStatus(t, r, 200, "")
	if a.Cursor == "" || len(a.Events) != 1 || eventType(t, a.Events[0]) != "READY" {
		t.Fatalf("open = %+v, want a cursor and one READY", a)
	}
	var ev model.Event
	_ = json.Unmarshal(a.Events[0], &ev)
	b, _ := json.Marshal(ev.D)
	var rp model.ReadyPayload
	if err := json.Unmarshal(b, &rp); err != nil || rp.UserID != "u-owner" {
		t.Fatalf("READY payload %s (%v), want u-owner", b, err)
	}
}

// Events published after READY reach the next poll of the same cursor.
func TestGatewayPoll_LaterEventsArrive(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	_, a := pollOnce(t, e, c, "")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "hello there"}, reqOpt{cookie: c}), 200, "")
	done := make(chan pollAnswer, 1)
	go func() { _, b := pollOnce(t, e, c, a.Cursor); done <- b }()
	select {
	case b := <-done:
		found := false
		for _, ev := range b.Events {
			if eventType(t, ev) == "MESSAGE_CREATE" {
				found = true
			}
		}
		if !found || b.Cursor != a.Cursor {
			t.Fatalf("poll = %+v, want MESSAGE_CREATE on the same cursor", b)
		}
	case <-time.After(pollWait + 5*time.Second):
		t.Fatal("poll did not return")
	}
}

// The poll gateway refuses anonymous callers, requests without the CSRF header, and foreign origins.
func TestGatewayPoll_Refusals(t *testing.T) {
	e := newEnv(t, nil)
	wantStatus(t, e.do("POST", "/api/gateway/poll", map[string]string{}, reqOpt{}), 401, "Sign in")
	c := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/gateway/poll", map[string]string{}, reqOpt{cookie: c, noCSRF: true}), 403, "")
	wantStatus(t, e.do("POST", "/api/gateway/poll", map[string]string{}, reqOpt{cookie: c, origin: str("http://elsewhere.invalid")}), 403, "Origin")
}

// A cursor only works for the session that opened it, and a logged-out session's subscription ends.
func TestGatewayPoll_CursorBoundToSession(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	_, a := pollOnce(t, e, owner, "")
	_, b := pollOnce(t, e, e.login("u-madam"), a.Cursor)
	if b.Closed != "ended" || len(b.Events) != 0 {
		t.Fatalf("foreign session poll = %+v, want closed ended with no events", b)
	}
	wantStatus(t, e.do("POST", "/api/auth/logout", map[string]string{}, reqOpt{cookie: owner}), 200, "")
	r, d := pollOnce(t, e, owner, a.Cursor)
	if r.status == 200 && d.Closed != "ended" {
		t.Fatalf("after logout poll = %d %+v, want refused or ended", r.status, d)
	}
}
