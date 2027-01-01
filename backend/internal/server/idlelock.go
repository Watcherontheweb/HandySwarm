package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/coder/websocket"
)

// Idle screen lock per GUI window (G2-50), the GUI half. The node decides (IdleLockNode); this file only asks it, at
// the three places the brief names and with no timer of its own:
//
//   - every request, in idleGate (mounted in routes()), before the proof-of-possession check: a locked passkey
//     session gets 423 {"error":"locked","locked":true} for every API path and the websocket upgrade, and the session
//     probe answers {"signed_in":true,"locked":true} with no user data. Only the unlock routes, sign-out and the
//     reload check (which only removes power) pass;
//   - every client frame and the websocket's existing SessionCheck recheck (gateway.go): a locked socket gets
//     {"t":"locked"} and is closed with policy violation "locked", so no more content reaches the window;
//   - user input: POST /api/auth/activity (the front end's input reporter, proved like any API call), every proved
//     state-changing API request (noteActivity, called from api() after checkPoP) and every proved state-changing
//     frame. Reads, polls, the probe and read-only frames never count.
//
// Unlocking reuses the FX9 popup flow: POST /api/auth/unlock/start opens an unlock request at the node and returns
// {signing_host, request_id, nonce} for the popup the window opens on a user click; GET /api/auth/unlock/result
// asks the node what became of it. The locked window never navigates. The lock does not end the session, does not
// stop agent jobs and does not touch approvals; a password session never reaches any of this.
//
// G2-50b: PUT /api/settings/idle-lock only LOWERS the limit (the node signs it). A raise or never answers 409 and
// takes the same popup flow from an unlocked window: POST /api/settings/idle-lock/start {limit_ms, never} opens a
// limit change at the node and returns {signing_host, request_id, nonce}; the person confirms on the signing page with
// their own passkey (user verified); GET /api/settings/idle-lock/result asks the node what became of it. Both are
// ordinary proved API calls, so a locked window gets 423 for them like everything else.
//
// Exempt from the lock (idleExempt, plus the probe): exactly what the lock screen uses. The unlock start and result
// (no proof: a locked session gets no nonce), sign-out, and the passkey reload check (it only removes power); the
// probe GET /api/auth/session answers {"signed_in":true,"locked":true} and nothing else. Everything else, the proof
// nonce included, is 423.

const (
	idleActivityPath = "/api/auth/activity"
	idleSettingPath  = "/api/settings/idle-lock"
	unlockStartPath  = "/api/auth/unlock/start"
	unlockResultPath = "/api/auth/unlock/result"
	limitStartPath   = idleSettingPath + "/start"
	limitResultPath  = idleSettingPath + "/result"
	idleSettingMax   = 1 << 10
)

// idleExempt is what a locked window may still call (method and path).
var idleExempt = map[string]bool{
	"POST " + unlockStartPath:       true,
	"GET " + unlockResultPath:       true,
	"HEAD " + unlockResultPath:      true,
	"POST /api/auth/logout":         true,
	"POST /api/auth/passkey/reload": true,
}

// idleKey keys a window's pending unlock request: one per server and session.
type idleKey struct {
	s   *Server
	sid string
}

// idlePending holds the request id of each session's open unlock request. The id is not a secret (the popup's nonce
// never reaches this map) and an entry only lets that same session ask the node about its own request.
var idlePending sync.Map

// limitKey keys a session's pending limit change, kept apart from its unlock request.
type limitKey struct {
	s   *Server
	sid string
}

// idleNode returns the node's idle lock when the passkey node has one.
func (s *Server) idleNode() IdleLockNode {
	if s.opt.Passkey == nil {
		return nil
	}
	n, _ := s.opt.Passkey.(IdleLockNode)
	return n
}

// idleSession returns the node and the session id when r carries a passkey session the lock applies to.
func (s *Server) idleSession(r *http.Request) (IdleLockNode, string, bool) {
	n := s.idleNode()
	if n == nil {
		return nil, "", false
	}
	_, sid, ok := s.sessionFrom(r)
	if !ok || s.passkeySession(sid) == nil {
		return nil, "", false
	}
	return n, sid, true
}

func writeLocked(w http.ResponseWriter) {
	writeJSON(w, http.StatusLocked, map[string]any{"error": "locked", "locked": true})
}

// idleGate refuses every request of a locked window except the exempt ones. A node that cannot answer fails closed;
// a session the node no longer knows passes on to the proof check, which ends it.
func (s *Server) idleGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !(isAPIPath(r.URL.Path) || r.URL.Path == "/ws") || idleExempt[r.Method+" "+r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		n, sid, ok := s.idleSession(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		locked, err := n.LockState(r.Context(), sid)
		switch {
		case errors.Is(err, ErrIdleUnknown), errors.Is(err, ErrIdleSessionEnded):
			next.ServeHTTP(w, r)
			return
		case err != nil:
			s.opt.Logf("idle lock: the node could not check a session")
			writeErr(w, http.StatusServiceUnavailable, "Session check unavailable")
			return
		case !locked:
			next.ServeHTTP(w, r)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/api/auth/session" {
			writeJSON(w, http.StatusOK, map[string]bool{"signed_in": true, "locked": true})
			return
		}
		writeLocked(w)
	})
}

// noteActivity counts a proved state-changing request as user input. api() calls it after the proof check.
func (s *Server) noteActivity(r *http.Request, sid string) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.URL.Path == idleActivityPath {
		return
	}
	n := s.idleNode()
	if n == nil || s.passkeySession(sid) == nil {
		return
	}
	if err := n.Activity(r.Context(), sid); err != nil {
		s.opt.Logf("idle lock: the node could not note activity")
	}
}

// idleRoutes registers the idle-lock routes (called from routes()). Like the passkey routes they exist only with a
// passkey node, so without one the route table is unchanged.
func (s *Server) idleRoutes() {
	if s.opt.Passkey == nil {
		return
	}
	s.handle("POST "+idleActivityPath, s.api(s.idleActivity))
	s.handle("GET "+idleSettingPath, s.api(s.idleSettingGet))
	s.handle("PUT "+idleSettingPath, s.api(s.idleSettingPut))
	s.handle("POST "+limitStartPath, s.api(s.limitStart))
	s.handle("GET "+limitResultPath, s.api(s.limitResult))
	s.handle("POST "+unlockStartPath, s.unlockStart)
	s.handle("GET "+unlockResultPath, s.unlockResult)
}

// idleActivity: POST /api/auth/activity -> {}. The front end reports user input at most every 30 seconds.
func (s *Server) idleActivity(r *http.Request, _ string) (any, error) {
	n, sid, ok := s.idleSession(r)
	if !ok {
		return struct{}{}, nil
	}
	if err := n.Activity(r.Context(), sid); err != nil {
		return nil, idleHTTPErr(err)
	}
	return struct{}{}, nil
}

func idleHTTPErr(err error) error {
	switch {
	case errors.Is(err, ErrIdleLocked):
		return fail(http.StatusLocked, "locked")
	case errors.Is(err, ErrIdleLimitRefused):
		return fail(http.StatusBadRequest, "Choose whole minutes from 1 to 240")
	case errors.Is(err, ErrIdleNeverRefused):
		return fail(http.StatusForbidden, "Never is only for a household of one")
	case errors.Is(err, ErrIdleNeedsPasskey):
		return fail(http.StatusConflict, "Raising the limit needs your passkey")
	case errors.Is(err, ErrIdleUnlockRefused):
		return fail(http.StatusForbidden, "Change it from the device you signed in on")
	case errors.Is(err, ErrIdleSessionEnded), errors.Is(err, ErrIdleUnknown):
		return fail(http.StatusUnauthorized, "Session ended")
	}
	return fail(http.StatusServiceUnavailable, "Idle lock unavailable")
}

// idleSettingGet: GET /api/settings/idle-lock -> {limit_ms, never, never_allowed} for the signed-in person.
func (s *Server) idleSettingGet(r *http.Request, me string) (any, error) {
	n, _, ok := s.idleSession(r)
	if !ok {
		return nil, fail(http.StatusNotFound, "No idle lock for this session")
	}
	info, err := n.IdleLimit(r.Context(), me)
	if err != nil {
		return nil, idleHTTPErr(err)
	}
	return info, nil
}

type idleSettingBody struct {
	LimitMs int64 `json:"limit_ms"`
	Never   bool  `json:"never"`
}

func readIdleSetting(r *http.Request) (idleSettingBody, error) {
	var body idleSettingBody
	raw, err := io.ReadAll(io.LimitReader(r.Body, idleSettingMax+1))
	if err != nil || len(raw) > idleSettingMax {
		return body, fail(http.StatusRequestEntityTooLarge, "Request too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.More() {
		return body, fail(http.StatusBadRequest, "Malformed idle-lock setting")
	}
	return body, nil
}

// idleSettingPut: PUT /api/settings/idle-lock {limit_ms, never} -> {}. Lowering only: the node signs one ledger entry
// and it applies at once. A raise or never answers 409 "needs your passkey" (use the limit change below).
func (s *Server) idleSettingPut(r *http.Request, _ string) (any, error) {
	n, sid, ok := s.idleSession(r)
	if !ok {
		return nil, fail(http.StatusNotFound, "No idle lock for this session")
	}
	body, err := readIdleSetting(r)
	if err != nil {
		return nil, err
	}
	if err := n.SetIdleLimit(r.Context(), sid, body.LimitMs, body.Never); err != nil {
		return nil, idleHTTPErr(err)
	}
	return struct{}{}, nil
}

// limitDevice returns the session's node, id and client node when r comes from the device the session signed in on.
func (s *Server) limitDevice(r *http.Request) (IdleLockNode, string, string, error) {
	n, sid, ok := s.idleSession(r)
	if !ok {
		return nil, "", "", fail(http.StatusNotFound, "No idle lock for this session")
	}
	se := s.passkeySession(sid)
	peer, ok := peerFrom(r)
	if !ok || peer.NodeID == "" || se == nil || peer.NodeID != se.ClientPeerID {
		return nil, "", "", fail(http.StatusForbidden, "Change it from the device you signed in on")
	}
	return n, sid, peer.NodeID, nil
}

// limitStart: POST /api/settings/idle-lock/start {limit_ms, never} -> {signing_host, request_id, nonce}. Opens a
// passkey limit change; it grants nothing: only the person's passkey on the signing page changes the limit.
func (s *Server) limitStart(r *http.Request, _ string) (any, error) {
	n, sid, node, err := s.limitDevice(r)
	if err != nil {
		return nil, err
	}
	origin := r.Header.Get("Origin")
	if !s.originAllowed(origin) {
		return nil, fail(http.StatusForbidden, "Origin not allowed")
	}
	body, err := readIdleSetting(r)
	if err != nil {
		return nil, err
	}
	ticket, err := n.OpenLimitChange(r.Context(), sid, node, strings.TrimSuffix(origin, "/"), body.LimitMs, body.Never)
	if err != nil {
		return nil, idleHTTPErr(err)
	}
	idlePending.Store(limitKey{s, sid}, ticket.RequestID)
	return map[string]string{"signing_host": s.popupSigningHost(r, ticket.SigningHost), "request_id": ticket.RequestID, "nonce": ticket.Nonce}, nil
}

// limitResult: GET /api/settings/idle-lock/result -> {state}: "pending", "done", "refused" or "expired".
func (s *Server) limitResult(r *http.Request, _ string) (any, error) {
	n, sid, node, err := s.limitDevice(r)
	if err != nil {
		return nil, err
	}
	key := limitKey{s, sid}
	v, ok := idlePending.Load(key)
	if !ok {
		return nil, fail(http.StatusNotFound, "No change in progress")
	}
	state, err := n.LimitChangeResult(r.Context(), sid, v.(string), node)
	switch {
	case errors.Is(err, ErrIdleUnlockRefused):
		state = "refused"
	case err != nil:
		return nil, idleHTTPErr(err)
	}
	if state != "pending" {
		idlePending.Delete(key)
	}
	return map[string]string{"state": state}, nil
}

// unlockSession checks an unlock call: a same-origin request with a passkey session, from the device it signed in on.
func (s *Server) unlockSession(w http.ResponseWriter, r *http.Request) (IdleLockNode, string, string, bool) {
	if s.idleNode() == nil {
		writeErr(w, http.StatusNotFound, "Not found")
		return nil, "", "", false
	}
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return nil, "", "", false
	}
	n, sid, ok := s.idleSession(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return nil, "", "", false
	}
	se := s.passkeySession(sid)
	peer, ok := peerFrom(r)
	if !ok || peer.NodeID == "" || se == nil || peer.NodeID != se.ClientPeerID {
		writeErr(w, http.StatusForbidden, "Unlock from the device you signed in on")
		return nil, "", "", false
	}
	return n, sid, peer.NodeID, true
}

// unlockStart: POST /api/auth/unlock/start -> {signing_host, request_id, nonce}. Needs no proof (a locked session
// gets no nonce); it grants nothing: only the passkey on the signing page unlocks.
func (s *Server) unlockStart(w http.ResponseWriter, r *http.Request) {
	n, sid, node, ok := s.unlockSession(w, r)
	if !ok {
		return
	}
	origin := r.Header.Get("Origin")
	if !s.originAllowed(origin) {
		writeErr(w, http.StatusForbidden, "Origin not allowed")
		return
	}
	ticket, err := n.OpenUnlock(r.Context(), sid, node, strings.TrimSuffix(origin, "/"))
	switch {
	case errors.Is(err, ErrIdleNotLocked):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "This window is not locked", "code": "not_locked"})
		return
	case err != nil:
		s.opt.Logf("idle lock: the node could not open an unlock")
		writeErr(w, http.StatusServiceUnavailable, "Unlock is unavailable")
		return
	}
	idlePending.Store(idleKey{s, sid}, ticket.RequestID)
	writeJSON(w, http.StatusOK, map[string]string{"signing_host": s.popupSigningHost(r, ticket.SigningHost), "request_id": ticket.RequestID, "nonce": ticket.Nonce})
}

// unlockResult: GET /api/auth/unlock/result -> {state, unlocked}. unlocked is true only when the node says the request
// is done and the session is no longer locked.
func (s *Server) unlockResult(w http.ResponseWriter, r *http.Request) {
	n, sid, node, ok := s.unlockSession(w, r)
	if !ok {
		return
	}
	key := idleKey{s, sid}
	v, ok := idlePending.Load(key)
	if !ok {
		writeErr(w, http.StatusNotFound, "No unlock in progress")
		return
	}
	state, err := n.UnlockResult(r.Context(), sid, v.(string), node)
	switch {
	case errors.Is(err, ErrIdleUnlockRefused):
		state = "refused"
	case err != nil:
		writeErr(w, http.StatusServiceUnavailable, "Unlock is unavailable")
		return
	}
	unlocked := false
	if state == "done" {
		locked, err := n.LockState(r.Context(), sid)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Unlock is unavailable")
			return
		}
		unlocked = !locked
	}
	if state != "pending" {
		idlePending.Delete(key)
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "unlocked": unlocked})
}

// wsIdleLocked is the socket's lock check (each client frame and each recheck). On true the socket is already
// closed: after {"t":"locked"} with policy violation "locked", or, when the node cannot answer, "try again later".
func (s *Server) wsIdleLocked(ctx context.Context, conn *websocket.Conn, sid string) bool {
	n := s.idleNode()
	if n == nil {
		return false
	}
	locked, err := n.LockState(ctx, sid)
	switch {
	case errors.Is(err, ErrIdleUnknown), errors.Is(err, ErrIdleSessionEnded):
		return false // the heartbeat and proof checks end it
	case err != nil:
		s.wsClose(conn, wsUnavailable)
		return true
	case !locked:
		return false
	}
	b, _ := json.Marshal(map[string]string{"t": "locked"})
	_ = conn.Write(ctx, websocket.MessageText, b)
	_ = conn.Close(websocket.StatusPolicyViolation, "locked")
	return true
}

// wsFrameActivity counts a proved state-changing frame as user input (called after wsClientFrame accepted it).
func (s *Server) wsFrameActivity(ctx context.Context, sid string, b []byte) {
	var f struct {
		T string `json:"t"`
	}
	if json.Unmarshal(b, &f) != nil || f.T == "" || f.T == "pop_nonce" || frameReadOnly(f.T) {
		return
	}
	if n := s.idleNode(); n != nil {
		if err := n.Activity(ctx, sid); err != nil {
			s.opt.Logf("idle lock: the node could not note activity")
		}
	}
}
