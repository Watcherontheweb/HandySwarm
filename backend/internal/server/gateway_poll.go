package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"skeinworks/shim/internal/modelname"
	"time"

	"skeinworks/shim/internal/hub"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// Gateway over ordinary HTTP requests (long polling), for windows whose embedded browser cannot open a WebSocket to
// the app's own origin. The Windows desktop window serves the page from its asset origin, and that browser engine
// never hands WebSocket connections to the asset handler, so ws://<asset origin>/ws never reaches the node and the
// page would wait for READY forever. Plain HTTP requests do reach it, so the page can ask for the same gateway
// events with POST /api/gateway/poll instead.
//
// The checks are the ones GET /ws makes, in the same order: allowed Origin (and the CSRF header every unsafe request
// carries), a valid session cookie, and the device binding of a passkey session. A passkey session must also prove
// possession on every poll, exactly as it does for every other API call, so no separate connect proof is needed.
//
// Protocol: POST {"cursor":""} opens a subscription; the answer carries the new cursor and READY as its first event.
// Each later POST {"cursor":"..."} waits up to pollWait for events and returns whatever arrived (possibly nothing).
// "closed" is "resync" when the subscription overflowed and "ended" when the session ended; the cursor is then dead
// and the page opens a new subscription. A subscription nobody polls for pollIdle is dropped.

const (
	pollWait       = 20 * time.Second
	pollIdle       = 90 * time.Second
	pollMaxPerUser = 16
	pollMaxBatch   = 256
)

type pollSub struct {
	sid    string
	user   string
	client *hub.Client
	last   time.Time
	busy   bool
}

type pollRequest struct {
	Cursor string `json:"cursor"`
}

type pollResponse struct {
	Cursor string            `json:"cursor"`
	Events []json.RawMessage `json:"events"`
	Closed string            `json:"closed,omitempty"`
}

func newPollCursor() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// dropIdlePolls removes subscriptions nobody has polled for pollIdle. Caller holds pollMu.
func (s *Server) dropIdlePolls(now time.Time) {
	for k, p := range s.polls {
		if !p.busy && now.Sub(p.last) > pollIdle {
			s.hub.Unregister(p.client)
			delete(s.polls, k)
		}
	}
}

func (s *Server) gatewayPoll(w http.ResponseWriter, r *http.Request) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	me, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if st, msg := s.checkPoP(w, r, sid); st != 0 {
		writeErr(w, st, msg)
		return
	}
	var in pollRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in)
	}
	now := s.opt.Now()

	if in.Cursor == "" {
		var client *hub.Client
		s.pubMu.Lock()
		_ = s.view(func(db *store.DB) error {
			rdy := s.buildReady(db, me)
			b, _ := json.Marshal(model.Event{T: "READY", D: rdy})
			client = s.hub.Register(me, sid, modelname.ScrubBytes(b))
			return nil
		})
		s.pubMu.Unlock()
		cursor := newPollCursor()
		s.pollMu.Lock()
		if s.polls == nil {
			s.polls = map[string]*pollSub{}
		}
		s.dropIdlePolls(now)
		mine := 0
		for _, p := range s.polls {
			if p.user == me {
				mine++
			}
		}
		if mine >= pollMaxPerUser {
			// Drop this user's least recently polled idle subscription to make room.
			var oldest string
			for k, p := range s.polls {
				if p.user == me && !p.busy && (oldest == "" || p.last.Before(s.polls[oldest].last)) {
					oldest = k
				}
			}
			if oldest != "" {
				s.hub.Unregister(s.polls[oldest].client)
				delete(s.polls, oldest)
			}
		}
		s.polls[cursor] = &pollSub{sid: sid, user: me, client: client, last: now}
		s.pollMu.Unlock()
		s.writePoll(w, cursor, client, true, r)
		return
	}

	s.pollMu.Lock()
	s.dropIdlePolls(now)
	p := s.polls[in.Cursor]
	if p == nil || p.sid != sid {
		s.pollMu.Unlock()
		writeJSON(w, http.StatusOK, pollResponse{Events: []json.RawMessage{}, Closed: "ended"})
		return
	}
	if p.busy {
		s.pollMu.Unlock()
		writeErr(w, http.StatusConflict, "This gateway cursor is already being polled")
		return
	}
	p.busy = true
	client := p.client
	s.pollMu.Unlock()

	s.writePoll(w, in.Cursor, client, false, r)

	s.pollMu.Lock()
	p.busy = false
	p.last = s.opt.Now()
	s.pollMu.Unlock()
}

// writePoll gathers the frames already queued (waiting up to pollWait for the first one unless immediate) and
// answers. A subscription whose hub client ended is removed and reported closed.
func (s *Server) writePoll(w http.ResponseWriter, cursor string, client *hub.Client, immediate bool, r *http.Request) {
	out := pollResponse{Cursor: cursor, Events: []json.RawMessage{}}
	closed := false
	if !immediate && len(client.Send) == 0 {
		t := time.NewTimer(pollWait)
		select {
		case b := <-client.Send:
			out.Events = append(out.Events, json.RawMessage(b))
		case <-client.Done:
			closed = true
		case <-r.Context().Done():
		case <-s.ctx.Done():
		case <-t.C:
		}
		t.Stop()
	}
	for len(out.Events) < pollMaxBatch {
		select {
		case b := <-client.Send:
			out.Events = append(out.Events, json.RawMessage(b))
			continue
		default:
		}
		break
	}
	select {
	case <-client.Done:
		closed = true
	default:
	}
	if closed {
		out.Closed = "ended"
		if client.Overflowed() {
			out.Closed = "resync"
		}
		s.pollMu.Lock()
		if p := s.polls[cursor]; p != nil && p.client == client {
			delete(s.polls, cursor)
		}
		s.pollMu.Unlock()
		s.hub.Unregister(client)
		out.Cursor = ""
	}
	writeJSON(w, http.StatusOK, out)
}
