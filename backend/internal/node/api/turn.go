// G4-08: node turn routes. Three HTTP routes on the node, behind the same
// peer-credential check and session proof of possession as /v1/conv/*:
//
//	POST /v1/turn/request        accept a turn request, answer 202 {"id": ...}
//	POST /v1/turn/{id}/stream    stream the turn as NDJSON, one object per line
//	POST /v1/turn/{id}/cancel    cancel a turn, answer 204
//
// FLAG (slice flag 2): the stream route is POST, not GET. The conv read route
// takes its proof of possession from the JSON body (POST /v1/conv/read), not
// from headers, so the same rule is kept here: POST /v1/turn/{id}/stream with
// the PoP fields in the body. A browser EventSource reader cannot carry a body,
// so it uses the POST route with a fetch-based reader instead.
//
// No timers or sleeps live in this file (CONTRACT R5): the stream loop reads
// request contexts and the service channel only. No error string carries a
// prompt or any plaintext (CONTRACT 6).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/turn"
)

const turnPrefix = "/v1/turn/"

// TurnPoP is the proof-of-possession check the turn routes need. It is the
// same interface the conversation routes use.
type TurnPoP = ConvPoP

// TurnService is the node's turn runtime seam: queue a request, stream its
// events, cancel it. A nil service makes every route answer 503.
type TurnService interface {
	// Request queues a turn and returns its id.
	Request(sessionID string, req turn.Request, prompt string) (id string, err error)
	// Stream returns the event channel for a turn. The channel is closed after
	// the terminal event.
	Stream(ctx context.Context, sessionID, id string) (<-chan runtime.Event, error)
	// Cancel cancels a turn. Cancelling after the end is a no-op. An unknown
	// id for this session returns ErrTurnNotFound.
	Cancel(sessionID, id string) error
}

// ErrTurnNotFound is returned by a TurnService for an id that does not exist
// in the given session's scope. The routes map it to 404.
var ErrTurnNotFound = errors.New("api: turn not found")

// TurnConfig builds the turn handler.
type TurnConfig struct {
	PoP TurnPoP
	Svc TurnService
}

var turnRegistry sync.Map // *Server -> *turnAPI

// RegisterTurn mounts the turn endpoints under /v1/turn/ on s, behind the same
// peer-credential check as every other route.
func RegisterTurn(s *Server, cfg TurnConfig) error {
	if s == nil {
		return errors.New("api: no server")
	}
	h := NewTurnHandler(cfg)
	turnRegistry.Store(s, h)
	return Mount(s, turnPrefix, h)
}

// TurnHandler returns the turn handler wired into s; without one every call
// answers 503.
func TurnHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := turnRegistry.Load(s); ok {
			if h, ok := v.(http.Handler); ok {
				return h
			}
		}
	}
	return NewTurnHandler(TurnConfig{})
}

// IsTurnPath reports whether path is one of the turn endpoints.
func IsTurnPath(path string) bool { return strings.HasPrefix(path, turnPrefix) }

// NewTurnHandler serves POST /v1/turn/{request,{id}/stream,{id}/cancel}.
func NewTurnHandler(cfg TurnConfig) http.Handler { return &turnAPI{cfg: cfg} }

type turnAPI struct{ cfg TurnConfig }

func (a *turnAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Svc == nil || a.cfg.PoP == nil {
		convErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if r.Method != http.MethodPost {
		convErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, turnPrefix)
	switch {
	case rest == "request":
		a.request(w, r)
	case strings.HasSuffix(rest, "/stream"):
		a.stream(w, r)
	case strings.HasSuffix(rest, "/cancel"):
		a.cancel(w, r)
	default:
		convErr(w, http.StatusNotFound, "not_found")
	}
}

// pop checks the proof of possession exactly as the conv routes do, before any
// turn work. The status says why and is chosen before any body is written.
func (a *turnAPI) pop(w http.ResponseWriter, f *convPoPFields, method, target string) bool {
	if f.SessionID == "" || f.Nonce == "" || f.Sig == "" {
		convErr(w, http.StatusBadRequest, "bad_request")
		return false
	}
	if f.Method != method || f.Target != target {
		convErr(w, http.StatusUnauthorized, "pop_refused")
		return false
	}
	sig, err := b64decode(f.Sig)
	if err != nil {
		convErr(w, http.StatusBadRequest, "bad_request")
		return false
	}
	if err := a.cfg.PoP.VerifyPoP(f.SessionID, f.Nonce, method, target, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			convErr(w, http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			convErr(w, http.StatusUnauthorized, "session_ended")
		default:
			convErr(w, http.StatusUnauthorized, "pop_refused")
		}
		return false
	}
	return true
}

type turnRequestBody struct {
	convPoPFields
	Request turn.Request `json:"request"`
	Prompt  string       `json:"prompt"`
}

func (a *turnAPI) request(w http.ResponseWriter, r *http.Request) {
	var body turnRequestBody
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	target := turnPrefix + "request"
	if !a.pop(w, &body.convPoPFields, http.MethodPost, target) {
		return
	}
	id, err := a.cfg.Svc.Request(body.SessionID, body.Request, body.Prompt)
	if err != nil {
		convErr(w, turnStatus(err), turnCode(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
}

type turnIDBody struct {
	convPoPFields
}

func (a *turnAPI) stream(w http.ResponseWriter, r *http.Request) {
	var body turnIDBody
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, turnPrefix), "/stream")
	if !a.pop(w, &body.convPoPFields, http.MethodPost, r.URL.Path) {
		return
	}
	ch, err := a.cfg.Svc.Stream(r.Context(), body.SessionID, id)
	if err != nil {
		if errors.Is(err, ErrTurnNotFound) {
			convErr(w, http.StatusNotFound, "not_found")
			return
		}
		convErr(w, http.StatusInternalServerError, "refused")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	for {
		select {
		case <-r.Context().Done():
			// The client disconnected. The run keeps its own context; cancel is
			// its own route. Return without calling anything.
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if err := enc.Encode(ev); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			if turnTerminal(ev.Type) {
				return
			}
		}
	}
}

func (a *turnAPI) cancel(w http.ResponseWriter, r *http.Request) {
	var body turnIDBody
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, turnPrefix), "/cancel")
	if !a.pop(w, &body.convPoPFields, http.MethodPost, r.URL.Path) {
		return
	}
	if err := a.cfg.Svc.Cancel(body.SessionID, id); err != nil {
		if errors.Is(err, ErrTurnNotFound) {
			convErr(w, http.StatusNotFound, "not_found")
			return
		}
		convErr(w, http.StatusInternalServerError, "refused")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// turnTerminal reports whether an event type ends a run.
func turnTerminal(t string) bool {
	return t == runtime.EventDone || t == runtime.EventFailed || t == runtime.EventCanceled
}

// TurnRefusal is an error a TurnService may return to choose its own status and fixed code, for refusals the api
// package cannot name (the node's own: turns off, gateway not ready, pool full). The code is a short fixed word; the
// error text is never sent.
type TurnRefusal interface {
	error
	TurnStatus() int
	TurnCode() string
}

// turnStatus maps a service refusal to a status without putting the reason in
// the body beyond a fixed code. The 500 case carries no error text that could
// hold a prompt.
func turnStatus(err error) int {
	var tr TurnRefusal
	if errors.As(err, &tr) {
		return tr.TurnStatus()
	}
	switch {
	case errors.Is(err, turn.ErrStaleLease):
		return http.StatusConflict
	case errors.Is(err, runtime.ErrToolsNotAllowed),
		errors.Is(err, turn.ErrConsumed),
		errors.Is(err, turn.ErrSupersededByPost),
		errors.Is(err, turn.ErrLeaseSuperseded),
		errors.Is(err, turn.ErrSessionEnded),
		errors.Is(err, turn.ErrCredentialRevoked),
		errors.Is(err, turn.ErrNotEntitled),
		errors.Is(err, turn.ErrNoLease):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func turnCode(err error) string {
	var tr TurnRefusal
	if errors.As(err, &tr) {
		return tr.TurnCode()
	}
	switch {
	case errors.Is(err, turn.ErrStaleLease):
		return "stale_lease"
	case errors.Is(err, runtime.ErrToolsNotAllowed):
		return "tools_not_allowed"
	case errors.Is(err, turn.ErrConsumed):
		return "consumed"
	case errors.Is(err, turn.ErrSupersededByPost):
		return "superseded"
	case errors.Is(err, turn.ErrLeaseSuperseded):
		return "lease_superseded"
	case errors.Is(err, turn.ErrSessionEnded):
		return "session_ended"
	case errors.Is(err, turn.ErrCredentialRevoked):
		return "credential_revoked"
	case errors.Is(err, turn.ErrNotEntitled):
		return "not_entitled"
	case errors.Is(err, turn.ErrNoLease):
		return "no_lease"
	default:
		return "refused"
	}
}
