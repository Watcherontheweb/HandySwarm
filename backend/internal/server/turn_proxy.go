package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
)

// G4-11: the GUI server's proxy for the node's turn API. The node (G4-08) serves POST /v1/turn/request (202 and the
// id), POST /v1/turn/{id}/stream (NDJSON, one event per line: started, chunk, done, failed or canceled, with the
// fields type, text and error) and POST /v1/turn/{id}/cancel (204), each with the session's proof of possession in
// the JSON body: {session_id, nonce, method, target, sig}, where method is POST and target is the node path. This file
// adds POST /api/turn/request, /api/turn/{id}/stream and /api/turn/{id}/cancel.
//
// The browser signs the node's method and path (POST and /v1/turn/...), not the /api path, and sends the nonce and
// signature in the X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers. The server never signs for the node and never holds
// a key: it checks that the request comes from the device the session signed in on and that the proof is well formed,
// then builds the node's body from the session id it knows from the cookie, the browser's nonce and signature, and the
// fixed method and target of the route. The node verifies and spends the nonce; a proof for any other path or method
// fails there, and a refusal is a 401 here. A session with no session key (a password session) is refused.
//
// Prompt and answer text pass through and are never logged or quoted in an error. Nothing here waits: cancel is
// forwarded the moment it arrives, and the file has no timer.

// TurnNode is the node's turn API as the GUI server reaches it: one request, the response left open for the caller
// to read (a stream stays open until the turn ends).
type TurnNode interface {
	Do(ctx context.Context, method, path string, h http.Header, body []byte) (*http.Response, error)
}

const (
	maxTurnRequest = 1 << 20 // bytes of a turn request body
	maxTurnAnswer  = 1 << 20 // bytes of a non-stream answer
	maxTurnLine    = 1 << 20 // bytes of one stream line
)

var turnIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// turnEvent is one stream line as the browser sees it: only the three fields the contract names.
type turnEvent struct {
	Type  string `json:"type"`
	Text  string `json:"text,omitempty"`
	Error string `json:"error,omitempty"`
}

func turnTerminal(t string) bool { return t == "done" || t == "failed" || t == "canceled" }

// turnKnown: "card" (G5-27b) is a type-only event that says a new tool proposal waits; it never ends the stream.
func turnKnown(t string) bool {
	return t == "started" || t == "chunk" || t == "card" || turnTerminal(t)
}

// AttachTurnProxy adds the /api/turn/* routes to s, answering from node. Process wiring calls it once, before the
// server takes requests (cmd/skein-shim; it lands outside this slice).
func AttachTurnProxy(s *Server, node TurnNode) {
	s.handle("POST /api/turn/request", func(w http.ResponseWriter, r *http.Request) {
		s.turnRelay(w, r, node, "", false)
	})
	s.handle("POST /api/turn/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		if id := r.PathValue("id"); turnIDPattern.MatchString(id) {
			s.turnStream(w, r, node, id)
			return
		}
		writeErr(w, http.StatusNotFound, "No such turn")
	})
	s.handle("POST /api/turn/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if id := r.PathValue("id"); turnIDPattern.MatchString(id) {
			s.turnRelay(w, r, node, id, true)
			return
		}
		writeErr(w, http.StatusNotFound, "No such turn")
	})
}

// turnProof is the part of the node's body that carries the proof.
type turnProof struct {
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	Method    string `json:"method"`
	Target    string `json:"target"`
	Sig       string `json:"sig"`
}

// relayAuth runs the checks every route of this file shares and returns the proof to forward for the node path target.
// It answers the refusal itself and returns ok false when the request may not go on.
func (s *Server) relayAuth(w http.ResponseWriter, r *http.Request, target string) (turnProof, bool) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return turnProof{}, false
	}
	_, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return turnProof{}, false
	}
	se := s.passkeySession(sid)
	if se == nil { // no session key, so nothing to prove with
		writeErr(w, http.StatusUnauthorized, popFailed)
		return turnProof{}, false
	}
	if !peerOwnsSession(r, se) {
		writeErr(w, http.StatusForbidden, popWrongDevice)
		return turnProof{}, false
	}
	nonce := r.Header.Get(popNonceHeader)
	if _, ok := decodeSig(r.Header.Get(popSigHeader)); nonce == "" || len(nonce) > popMaxNonce || !ok {
		writeErr(w, http.StatusUnauthorized, popFailed)
		return turnProof{}, false
	}
	return turnProof{SessionID: sid, Nonce: nonce, Method: http.MethodPost, Target: target, Sig: r.Header.Get(popSigHeader)}, true
}

// nodeBody is the node's JSON body: the proof fields and the route's own fields.
func nodeBody(p turnProof, extra map[string]any) []byte {
	m := map[string]any{"session_id": p.SessionID, "nonce": p.Nonce, "method": p.Method, "target": p.Target, "sig": p.Sig}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

// relayStatus is the answer for a node status the browser is not shown as it is. It never quotes the node.
func relayStatus(w http.ResponseWriter, status int) {
	switch status {
	case http.StatusUnauthorized:
		writeErr(w, http.StatusUnauthorized, popFailed)
	case http.StatusNotFound:
		writeErr(w, http.StatusNotFound, "No such turn")
	case http.StatusConflict:
		writeErr(w, http.StatusConflict, "The turn is not in a state that takes this")
	case http.StatusBadRequest:
		writeErr(w, http.StatusBadRequest, "The node refused this turn request")
	case http.StatusRequestEntityTooLarge:
		writeErr(w, http.StatusRequestEntityTooLarge, "The turn request is too large")
	default:
		writeErr(w, http.StatusServiceUnavailable, "the node is not answering")
	}
}

// relayCodes is the fixed list of refusal codes the node may give a turn call and the browser may be shown. The page
// turns each into one plain sentence. Any other code, and any node text, is never passed on: the answer is then the
// fixed text relayStatus gives for the status.
var relayCodes = map[string]bool{
	"stale_lease": true, "tools_not_allowed": true, "consumed": true, "superseded": true, "lease_superseded": true,
	"session_ended": true, "credential_revoked": true, "not_entitled": true, "no_lease": true, "turns_off": true,
	"gateway_not_ready": true, "pool_full": true, "unavailable": true, "unknown_session": true, "not_found": true,
	"pop_refused": true, "bad_request": true,
}

// relayStatuses are the node statuses passed through with a listed code; any other status is answered by relayStatus.
var relayStatuses = map[int]bool{
	http.StatusBadRequest: true, http.StatusUnauthorized: true, http.StatusNotFound: true, http.StatusConflict: true,
	http.StatusRequestEntityTooLarge: true, http.StatusTooManyRequests: true, http.StatusServiceUnavailable: true,
}

// relayNode answers the browser for a node refusal. When the node's JSON answer names one of relayCodes with one of
// relayStatuses, the browser gets that status and {"error": code}; otherwise it gets relayStatus's fixed text.
func relayNode(w http.ResponseWriter, res *http.Response) {
	var body struct {
		Error string `json:"error"`
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 512))
	if err == nil && json.Unmarshal(raw, &body) == nil && relayCodes[body.Error] && relayStatuses[res.StatusCode] {
		writeErr(w, res.StatusCode, body.Error)
		return
	}
	relayStatus(w, res.StatusCode)
}

// turnRelay forwards one POST (a request, or the cancel of turn id) and answers the browser. The browser sends
// {conversation, prompt} for a request and {} for a cancel; the node answers 202 with the id, or 204.
func (s *Server) turnRelay(w http.ResponseWriter, r *http.Request, node TurnNode, id string, cancel bool) {
	path, want := "/v1/turn/request", http.StatusAccepted
	if cancel {
		path, want = "/v1/turn/"+id+"/cancel", http.StatusNoContent
	}
	proof, ok := s.relayAuth(w, r, path)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTurnRequest))
	if err != nil || !json.Valid(raw) {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	var extra map[string]any
	if !cancel {
		var in struct {
			Conversation string `json:"conversation"`
			Prompt       string `json:"prompt"`
		}
		if json.Unmarshal(raw, &in) != nil || in.Conversation == "" || in.Prompt == "" {
			writeErr(w, http.StatusBadRequest, "Bad request")
			return
		}
		extra = map[string]any{"request": map[string]any{"Conversation": in.Conversation}, "prompt": in.Prompt}
	}
	s.noteActivity(r, proof.SessionID)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	res, err := node.Do(r.Context(), http.MethodPost, path, h, nodeBody(proof, extra))
	if err != nil {
		s.opt.Logf("turn: the node did not answer")
		relayStatus(w, 0)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		relayNode(w, res)
		return
	}
	if cancel {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte("{\"ok\":true}"))
		return
	}
	got, err := io.ReadAll(io.LimitReader(res.Body, maxTurnAnswer+1))
	var obj map[string]json.RawMessage
	if err != nil || len(got) > maxTurnAnswer || json.Unmarshal(got, &obj) != nil {
		s.opt.Logf("turn: the node's answer was not understood")
		relayStatus(w, 0)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(got)
}

// turnStream forwards the NDJSON stream of turn id line by line, flushing each line as it arrives. Lines are
// re-encoded with only the contract's fields; an event of an unknown type ends the stream with a failed event, and so
// does a stream that ends without a terminal event.
func (s *Server) turnStream(w http.ResponseWriter, r *http.Request, node TurnNode, id string) {
	path := "/v1/turn/" + id + "/stream"
	proof, ok := s.relayAuth(w, r, path)
	if !ok {
		return
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	res, err := node.Do(r.Context(), http.MethodPost, path, h, nodeBody(proof, nil))
	if err != nil {
		s.opt.Logf("turn: the node did not answer")
		relayStatus(w, 0)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		relayNode(w, res)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush() // the headers go now, so the browser's stream is open before the first event
	send := func(ev turnEvent) bool {
		b, _ := json.Marshal(ev)
		if _, err := w.Write(append(b, '\n')); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), maxTurnLine)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev turnEvent
		if json.Unmarshal(line, &ev) != nil || !turnKnown(ev.Type) {
			send(turnEvent{Type: "failed", Error: "The node sent something unexpected"})
			return
		}
		if !send(ev) || turnTerminal(ev.Type) {
			return
		}
	}
	if r.Context().Err() == nil {
		send(turnEvent{Type: "failed", Error: "The stream ended early"})
	}
}

// TurnClient reaches the node's turn API over its Unix socket. Like SetBClient it makes exactly one request per call
// and sets no timer of its own; callers bound a call with their context.
type TurnClient struct{ hc *http.Client }

var _ TurnNode = (*TurnClient)(nil)

// NewTurnClient returns a client for the node socket at socketPath.
func NewTurnClient(socketPath string) (*TurnClient, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("turn: no socket path")
	}
	var d net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
		Proxy:              nil,
	}
	return &TurnClient{hc: &http.Client{Transport: tr}}, nil
}

// SetConnectCheck makes check run before every request of c, as for SetBClient. A nil check removes nothing.
func (c *TurnClient) SetConnectCheck(check func() error) {
	if check == nil {
		return
	}
	c.hc.Transport = guardedTransport{base: c.hc.Transport, check: check}
}

// Do makes one request to the node and returns the open response; the caller closes the body.
func (c *TurnClient) Do(ctx context.Context, method, path string, h http.Header, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://skein-node"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	return c.hc.Do(req)
}
