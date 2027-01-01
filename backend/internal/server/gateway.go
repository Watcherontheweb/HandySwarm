package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"skeinworks/shim/internal/modelname"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/hub"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// closeDone closes the socket after the hub ended the client. A client dropped because its send buffer overflowed
// gets application close code 4001 "resync", so the browser knows to reconnect and reload; every other hub close
// (logout, re-login, shutdown) keeps the policy-violation "session ended".
func closeDone(conn *websocket.Conn, c *hub.Client) {
	if c.Overflowed() {
		_ = conn.Close(websocket.StatusCode(4001), "resync")
	} else {
		_ = conn.Close(websocket.StatusPolicyViolation, "session ended")
	}
}

// pushMessageEvent tells the sockets that may see the room about one message the node appended. The event carries the
// row the node answered with and nothing else: no key, no code, no plaintext beyond the body the sender typed. It is
// published like every other event (model.Event frame through the hub), to the room's audience only.
func (s *Server) pushMessageEvent(row messageRow, aud map[string]bool) {
	b, err := json.Marshal(model.Event{T: "MESSAGE_CREATE", D: row})
	if err != nil {
		return
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.hub.Publish(b, aud)
}

// gateway is GET /ws. Order of checks: no credentials in the URL, allowed Origin, valid session cookie; only then is
// the connection upgraded. The first frame is READY for the signed-in user; after that the client only receives
// events it is allowed to see (see audGuild/audChannel). The gateway is server → client only.
func (s *Server) gateway(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		q, _ := url.ParseQuery(r.URL.RawQuery)
		for _, k := range []string{"token", "access_token", "auth", "session"} {
			if q.Has(k) {
				writeErr(w, http.StatusBadRequest, "Credentials in the URL are refused; the session cookie is the only credential")
				return
			}
		}
	}
	if st, msg := s.checkRequest(r, true); st != 0 {
		writeErr(w, st, msg)
		return
	}
	me, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if se := s.passkeySession(sid); se != nil && !peerOwnsSession(r, se) { // the device the session signed in on
		writeErr(w, http.StatusForbidden, popWrongDevice)
		return
	}
	u, _ := url.Parse(r.Header.Get("Origin"))
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{u.Host}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(4096)
	passkey := s.passkeySession(sid) != nil
	if passkey && !s.wsHandshake(r.Context(), conn, sid) { // no event before a valid connect proof
		return
	}

	var client *hub.Client
	s.pubMu.Lock() // no commit can publish between READY's snapshot and the registration
	_ = s.view(func(db *store.DB) error {
		rdy := s.buildReady(db, me)
		b, _ := json.Marshal(model.Event{T: "READY", D: rdy})
		client = s.hub.Register(me, sid, modelname.ScrubBytes(b))
		return nil
	})
	s.pubMu.Unlock()
	defer s.hub.Unregister(client)
	if s.opt.Demo {
		s.demo.Do(s.crossTalk)
	}

	var ctx context.Context
	var frames <-chan []byte
	if passkey {
		// A passkey socket reads client frames (nonce requests and proved frames); this reader takes the place of
		// CloseRead's, so the socket still has exactly one reader goroutine.
		ctx, frames = readFrames(s.ctx, conn)
	} else {
		ctx = conn.CloseRead(s.ctx) // we never expect client frames; this handles pings/close and cancels on disconnect
	}
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	recheck := time.NewTicker(s.opt.SessionCheck) // host commands (recover-owner) revoke sessions without the hub
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-client.Done:
			closeDone(conn, client)
			return
		case frame := <-client.Send:
			if err := conn.Write(ctx, websocket.MessageText, frame); err != nil {
				return
			}
		case b, ok := <-frames:
			if !ok || s.wsIdleLocked(ctx, conn, sid) || !s.wsClientFrame(ctx, conn, sid, b) {
				return
			}
			s.wsFrameActivity(ctx, sid, b) // idle lock (G2-50)
		case <-recheck.C:
			if _, ok := s.sessionUser(sid); !ok {
				conn.Close(websocket.StatusPolicyViolation, "session ended")
				return
			}
			if passkey && (!s.wsHeartbeat(ctx, conn, sid) || s.wsIdleLocked(ctx, conn, sid)) {
				return
			}
		case <-ping.C:
			if err := conn.Ping(ctx); err != nil {
				return
			}
		}
	}
}

// readFrames reads client frames of a passkey socket until the socket or parent ends. The returned context is
// cancelled, and the channel closed, when reading stops.
func readFrames(parent context.Context, conn *websocket.Conn) (context.Context, <-chan []byte) {
	ctx, cancel := context.WithCancel(parent)
	out := make(chan []byte)
	go func() {
		defer cancel()
		defer close(out)
		for {
			_, b, err := conn.Read(ctx)
			if err != nil {
				return
			}
			select {
			case out <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ctx, out
}
