package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/hub"
	"skeinworks/shim/internal/model"
)

// The gateway rides github.com/coder/websocket behind the chi-routed GET /ws: the first frame is READY for the
// signed-in person.
func TestGateway_AcceptSendsReady(t *testing.T) {
	e := newEnv(t, nil)
	conn, _, err := e.dial(e.login("u-owner"), e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	ev := next(t, conn)
	var rp model.ReadyPayload
	if err := json.Unmarshal(ev.D.(json.RawMessage), &rp); err != nil {
		t.Fatal(err)
	}
	if ev.T != "READY" || rp.UserID != "u-owner" {
		t.Fatalf("first frame = %s %+v, want READY for u-owner", ev.T, rp)
	}
}

// An anonymous or foreign-origin dial is refused by the gateway itself with the JSON error shape, before any upgrade.
func TestGateway_RefusalsAreJSONBeforeUpgrade(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	for _, tc := range []struct {
		name, cookie, origin string
		want                 int
	}{
		{"anonymous", "", e.origin, http.StatusUnauthorized},
		{"foreign origin", c, "http://evil.example", http.StatusForbidden},
		{"no origin", c, "", http.StatusForbidden},
	} {
		conn, res, err := e.dial(tc.cookie, tc.origin, "")
		if err == nil {
			conn.CloseNow()
			t.Errorf("%s: upgrade accepted", tc.name)
			continue
		}
		if res == nil || res.StatusCode != tc.want || !strings.Contains(res.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%s: response %v, want JSON %d", tc.name, res, tc.want)
		}
	}
}

// wsHarness runs a gateway-shaped server around a real hub: it registers a client, lets arrange end it the way the
// hub would, then mirrors the gateway's close-on-Done path (closeDone) so the dialer sees the real close frame.
func wsHarness(t *testing.T, arrange func(h *hub.Hub, c *hub.Client)) *httptest.Server {
	t.Helper()
	h := hub.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		c := h.Register("u-ws", "s-ws", []byte(`{"t":"READY"}`))
		defer h.Unregister(c)
		arrange(h, c)
		ctx := r.Context()
		for {
			select {
			case <-c.Done:
				closeDone(conn, c)
				return
			case f := <-c.Send:
				if err := conn.Write(ctx, websocket.MessageText, f); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dialWS(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(context.Background(), url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn
}

// readCloseErr drains frames until the server closes the socket and returns the error that ended the read.
func readCloseErr(t *testing.T, conn *websocket.Conn) error {
	t.Helper()
	for {
		_, _, err := conn.Read(context.Background())
		if err == nil {
			continue
		}
		return err
	}
}

// assertClose checks the close frame the dialer saw. The typed close error is preferred; when the read error comes
// back wrapped, the frame's own text (built with the same library) is matched instead.
func assertClose(t *testing.T, err error, code websocket.StatusCode, reason string) {
	t.Helper()
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		if ce.Code != code || ce.Reason != reason {
			t.Fatalf("close = %d %q, want %d %q", ce.Code, ce.Reason, code, reason)
		}
		return
	}
	msg := err.Error()
	want := (&websocket.CloseError{Code: code, Reason: reason}).Error()
	if strings.Contains(msg, want) {
		return
	}
	if strings.Contains(msg, reason) &&
		(strings.Contains(msg, code.String()) || strings.Contains(msg, strconv.Itoa(int(code)))) {
		return
	}
	t.Fatalf("close error = %v, want %s", err, want)
}

// A client whose send buffer fills up is marked overflowed by the hub and closed with application code 4001
// "resync", so the browser knows to reconnect and reload instead of being dropped silently.
func TestGateway_OverflowClosesWithResync(t *testing.T) {
	srv := wsHarness(t, func(h *hub.Hub, c *hub.Client) {
	fill:
		for {
			select {
			case c.Send <- []byte("fill"):
			default:
				break fill // buffer is full; the next publish must overflow
			}
		}
		h.Publish([]byte("over"), nil)
	})
	conn := dialWS(t, srv)
	assertClose(t, readCloseErr(t, conn), websocket.StatusCode(4001), "resync")
}

// A session end (logout, re-login) is not an overflow: the close stays the policy-violation "session ended".
func TestGateway_SessionEndKeepsPolicyViolation(t *testing.T) {
	srv := wsHarness(t, func(h *hub.Hub, c *hub.Client) {
		h.Unregister(c)
	})
	conn := dialWS(t, srv)
	assertClose(t, readCloseErr(t, conn), websocket.StatusPolicyViolation, "session ended")
}
