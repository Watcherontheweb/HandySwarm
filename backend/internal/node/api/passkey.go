package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/session"
)

const passkeyBodyMax = 64 << 10

// PasskeyService is the node-side session service the passkey endpoints need.
type PasskeyService interface {
	SigningHost() string
	OpenSignIn(ctx context.Context, sessionPub []byte, clientNode, browserInstance, tier, guiOrigin string) (requestID, nonce string, err error)
	Result(requestID, clientNode string) (state string, cert session.Certificate, err error)
	CompleteSignIn(requestID, clientNode string, cert []byte) (state string, outCert session.Certificate, err error)
	BeginSession(requestID, sessionID, browserInstance string) (replaced []string, err error)
	IssueNonce(sessionID string) (string, error)
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
	Touch(sessionID string) (session.SessionStatus, error)
	Heartbeat(sessionID string) (session.SessionStatus, error)
	End(sessionID string) error
}

var passkeyRegistry sync.Map // *Server -> PasskeyService

// RegisterPasskey wires svc into s. The G2-32 server's ServeHTTP should consult
// PasskeyHandler(s) for passkey paths; until that line lands, tests drive the
// handler directly.
func RegisterPasskey(s *Server, svc PasskeyService) {
	passkeyRegistry.Store(s, svc)
}

// PasskeyHandler returns the passkey handler for s, or a handler that answers
// 503 when no service is wired.
func PasskeyHandler(s *Server) http.Handler {
	v, _ := passkeyRegistry.Load(s)
	svc, _ := v.(PasskeyService)
	return &passkeyAPI{svc: svc}
}

// IsPasskeyPath reports whether path is one of the passkey endpoints.
func IsPasskeyPath(path string) bool {
	return strings.HasPrefix(path, "/v1/signin/") || strings.HasPrefix(path, "/v1/session/")
}

type passkeyAPI struct {
	svc PasskeyService
}

type passkeyError struct {
	code string
	stat int
}

func (e *passkeyError) Error() string { return e.code }

func writePasskeyErr(w http.ResponseWriter, stat int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(stat)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func decodePasskeyBody(r *http.Request, dst any) *passkeyError {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, passkeyBodyMax))
	if err != nil {
		return &passkeyError{code: "too_large", stat: http.StatusRequestEntityTooLarge}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	return nil
}

func b64decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func b64encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *passkeyAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	var err *passkeyError
	switch r.URL.Path {
	case "/v1/signin/open":
		err = a.signinOpen(w, r)
	case "/v1/signin/result":
		err = a.signinResult(w, r)
	case "/v1/signin/complete":
		err = a.signinComplete(w, r)
	case "/v1/signin/begin":
		err = a.signinBegin(w, r)
	case "/v1/session/nonce":
		err = a.sessionNonce(w, r)
	case "/v1/session/pop":
		err = a.sessionPoP(w, r)
	case "/v1/session/touch":
		err = a.sessionTouch(w, r)
	case "/v1/session/heartbeat":
		err = a.sessionHeartbeat(w, r)
	case "/v1/session/end":
		err = a.sessionEnd(w, r)
	default:
		err = &passkeyError{code: "not_found", stat: http.StatusNotFound}
	}
	if err != nil {
		writePasskeyErr(w, err.stat, err.code)
	}
}

func (a *passkeyAPI) signinOpen(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionPub      string `json:"session_pub"`
		ClientNode      string `json:"client_node"`
		BrowserInstance string `json:"browser_instance"`
		Tier            string `json:"tier"`
		GUIOrigin       string `json:"gui_origin"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	pub, err := b64decode(body.SessionPub)
	if err != nil {
		return &passkeyError{code: "bad_key", stat: http.StatusBadRequest}
	}
	rid, nonce, err := a.svc.OpenSignIn(r.Context(), pub, body.ClientNode, body.BrowserInstance, body.Tier, body.GUIOrigin)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrBadSessionPub):
			return &passkeyError{code: "bad_key", stat: http.StatusBadRequest}
		case errors.Is(err, session.ErrTierMismatch):
			return &passkeyError{code: "tier_mismatch", stat: http.StatusForbidden}
		case errors.Is(err, session.ErrBadOrigin):
			return &passkeyError{code: "origin_refused", stat: http.StatusForbidden}
		default:
			return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
		}
	}
	writeJSON(w, map[string]string{"signing_host": a.svc.SigningHost(), "request_id": rid, "nonce": nonce})
	return nil
}

func certView(c session.Certificate) map[string]any {
	shared := session.IsShared(c.DeviceTier, c.PersonalTo, c.Principal)
	var endsAt, idle int64
	if !shared {
		endsAt = c.IssuedAtMs + session.DefaultPersonalMaxMs
	} else {
		idle = session.DefaultSharedIdleMs
	}
	return map[string]any{
		"principal":     c.Principal,
		"session_pub":   b64encode(c.SessionPub),
		"node":          c.Node,
		"client_node":   c.ClientNode,
		"device_id":     c.ClientNode,
		"shared_device": shared,
		"issued_at_ms":  c.IssuedAtMs,
		"ends_at_ms":    endsAt,
		"idle_limit_ms": idle,
		"scope":         c.Scope,
	}
}

func (a *passkeyAPI) signinResult(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		RequestID  string `json:"request_id"`
		ClientNode string `json:"client_node"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	state, cert, err := a.svc.Result(body.RequestID, body.ClientNode)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrSignInUnknown):
			return &passkeyError{code: "unknown", stat: http.StatusNotFound}
		case errors.Is(err, session.ErrSignInExpired):
			return &passkeyError{code: "expired", stat: http.StatusConflict}
		default:
			return &passkeyError{code: "refused", stat: http.StatusForbidden}
		}
	}
	resp := map[string]any{"state": state}
	if state == "done" {
		resp["cert"] = certView(cert)
	}
	writeJSON(w, resp)
	return nil
}

func (a *passkeyAPI) signinComplete(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		RequestID  string `json:"request_id"`
		ClientNode string `json:"client_node"`
		Cert       string `json:"cert"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	certBytes, err := b64decode(body.Cert)
	if err != nil {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	state, cert, err := a.svc.CompleteSignIn(body.RequestID, body.ClientNode, certBytes)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrSignInUnknown):
			return &passkeyError{code: "unknown", stat: http.StatusNotFound}
		case errors.Is(err, session.ErrSignInExpired):
			return &passkeyError{code: "expired", stat: http.StatusConflict}
		default:
			return &passkeyError{code: "refused", stat: http.StatusForbidden}
		}
	}
	resp := map[string]any{"state": state}
	if state == "done" {
		resp["cert"] = certView(cert)
	}
	writeJSON(w, resp)
	return nil
}

func (a *passkeyAPI) signinBegin(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		RequestID       string `json:"request_id"`
		SessionID       string `json:"session_id"`
		BrowserInstance string `json:"browser_instance"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	replaced, err := a.svc.BeginSession(body.RequestID, body.SessionID, body.BrowserInstance)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrSignInUnknown):
			return &passkeyError{code: "unknown", stat: http.StatusNotFound}
		case errors.Is(err, session.ErrSignInExpired):
			return &passkeyError{code: "expired", stat: http.StatusConflict}
		case errors.Is(err, session.ErrSignInPending):
			return &passkeyError{code: "pending", stat: http.StatusConflict}
		default:
			return &passkeyError{code: "refused", stat: http.StatusForbidden}
		}
	}
	if replaced == nil {
		replaced = []string{}
	}
	writeJSON(w, map[string]any{"replaced": replaced})
	return nil
}

func (a *passkeyAPI) sessionNonce(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	nonce, err := a.svc.IssueNonce(body.SessionID)
	if err != nil {
		if errors.Is(err, session.ErrSessionUnknown) {
			return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
		}
		return &passkeyError{code: "session_ended", stat: http.StatusUnauthorized}
	}
	writeJSON(w, map[string]string{"nonce": nonce})
	return nil
}

func (a *passkeyAPI) sessionPoP(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		Method    string `json:"method"`
		Target    string `json:"target"`
		Sig       string `json:"sig"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	// The status says why, and is chosen here, before any body is written: the proof was refused (401 pop_refused), the
	// node has no such session (404 unknown_session) or it is over (401 session_ended).
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, body.Method, body.Target, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return &passkeyError{code: "session_ended", stat: http.StatusUnauthorized}
		default:
			return &passkeyError{code: "pop_refused", stat: http.StatusUnauthorized}
		}
	}
	writeJSON(w, map[string]any{"ok": true})
	return nil
}

func (a *passkeyAPI) sessionTouch(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	st, err := a.svc.Touch(body.SessionID)
	if err != nil {
		if errors.Is(err, session.ErrSessionUnknown) {
			return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
		}
		writeJSON(w, map[string]any{"ended": true, "reason": st.Reason})
		return nil
	}
	writeJSON(w, map[string]any{"ended": st.Ended, "reason": st.Reason})
	return nil
}

func (a *passkeyAPI) sessionHeartbeat(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	st, err := a.svc.Heartbeat(body.SessionID)
	if err != nil {
		if errors.Is(err, session.ErrSessionUnknown) {
			return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
		}
		writeJSON(w, map[string]any{"ended": true, "reason": st.Reason})
		return nil
	}
	writeJSON(w, map[string]any{"ended": st.Ended, "reason": st.Reason})
	return nil
}

func (a *passkeyAPI) sessionEnd(w http.ResponseWriter, r *http.Request) *passkeyError {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		return e
	}
	if err := a.svc.End(body.SessionID); err != nil {
		if errors.Is(err, session.ErrSessionUnknown) {
			return &passkeyError{code: "unknown_session", stat: http.StatusNotFound}
		}
		return &passkeyError{code: "session_ended", stat: http.StatusUnauthorized}
	}
	writeJSON(w, map[string]any{})
	return nil
}
