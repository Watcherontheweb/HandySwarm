package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// G4-21 (D119): the GUI server's relay for approving a pending change. The node prepares the approval entry and
// answers its entry-hash challenge (POST /v1/pending/prepare); the page signs exactly that challenge with the
// approver's own passkey in the browser, user verification required; the node verifies the assertion against the entry
// hash and commits the entry (POST /v1/pending/decide). This file adds POST /api/pending/prepare and POST
// /api/pending/approve, which relay those two steps.
//
// Like the turn routes, each carries the browser's proof in the X-Skein-Pop-Nonce and X-Skein-Pop-Sig headers, signed
// over POST and the node path. The server builds the node's body from the session id it knows from the cookie (a
// session id in the browser's body is ignored), the browser's nonce and signature, and the route's own fields. It
// never signs and holds no key; the node verifies everything. A session with no session key is refused. Decline is
// never sent to the node (D120): both routes refuse any decision but "approve" with a 400 before the node is asked.
//
// A refusal from the node (400, 401, 403, 404, 409) reaches the page with its own status and a fixed message that
// never quotes the node; anything else (the node down, an answer that cannot be read, 5xx) is a 503. Nothing here waits
// or retries: one request in, one request to the node, one answer out.

// ApprovalAssertion is the passkey assertion the page made over the node's challenge, all base64url without padding.
type ApprovalAssertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// PrepareRequest is step 1 as the node reads it.
type PrepareRequest struct {
	SessionID, Nonce, Sig string
	Entry, Decision       string
}

// Prepared is the node's answer to step 1: the prepared entry's id and hash, the challenge to sign, and the credential
// the assertion must come from.
type Prepared struct {
	PrepareID    string `json:"prepare_id"`
	EntryHash    string `json:"entry_hash"`
	Challenge    string `json:"challenge"`
	CredentialID string `json:"credential_id"`
	RPID         string `json:"rp_id,omitempty"`
}

// ApprovalDecision is step 2 as the node reads it.
type ApprovalDecision struct {
	SessionID, Nonce, Sig string
	PrepareID, Entry      string
	Decision              string
	Assertion             ApprovalAssertion
}

// ApprovalError is a refusal by the node: its status, and nothing else.
type ApprovalError struct {
	Status int
	Code   string
}

func (e *ApprovalError) Error() string {
	return fmt.Sprintf("approve: the node refused (%d)", e.Status)
}

// ApprovalNode is the node's approval endpoints as the GUI server reaches them. A refusal is an *ApprovalError; any
// other error means the node did not answer.
type ApprovalNode interface {
	Prepare(ctx context.Context, p PrepareRequest) (Prepared, error)
	// Decide returns the committed entry's hash.
	Decide(ctx context.Context, d ApprovalDecision) (string, error)
}

const (
	maxApprovalRequest = 16 << 10
	maxApprovalAnswer  = 64 << 10
	maxApprovalEntry   = 512
	maxApprovalID      = 256
	maxApprovalField   = 4 << 10
	nodePreparePath    = "/v1/pending/prepare"
	nodeDecidePath     = "/v1/pending/decide"
)

// AttachApprovalRelay adds POST /api/pending/prepare and POST /api/pending/approve to s, answering from node. Process
// wiring calls it once, before the server takes requests (cmd/skein-shim).
func AttachApprovalRelay(s *Server, node ApprovalNode) {
	s.handle("POST /api/pending/prepare", func(w http.ResponseWriter, r *http.Request) { s.prepareRelay(w, r, node) })
	s.handle("POST /api/pending/approve", func(w http.ResponseWriter, r *http.Request) { s.approveRelay(w, r, node) })
}

func b64urlField(v string) bool {
	if v == "" || len(v) > maxApprovalField {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return err == nil
}

// plainText reports whether v is non-empty, no longer than max and free of control characters.
func plainText(v string, max int) bool {
	if v == "" || len(v) > max {
		return false
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// approvalBody reads the browser's JSON body strictly. A session id is accepted and dropped: the server's is the
// cookie's.
func approvalBody(r *http.Request, dst any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxApprovalRequest))
	if err != nil {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && !dec.More()
}

// approvalRefusal answers a node refusal with its own status and a fixed message.
func approvalRefusal(w http.ResponseWriter, status int) {
	switch status {
	case http.StatusBadRequest:
		writeErr(w, status, "Bad request")
	case http.StatusUnauthorized:
		writeErr(w, status, popFailed)
	case http.StatusForbidden:
		writeErr(w, status, "Not allowed")
	case http.StatusNotFound:
		writeErr(w, status, "No such approval")
	case http.StatusConflict:
		writeErr(w, status, "The change is no longer open")
	default:
		writeErr(w, http.StatusServiceUnavailable, "the node is not answering")
	}
}

// approvalFailed answers an error from the node client: a refusal keeps its status, anything else is a 503.
var allowedApprovalCodes = map[string]string{
	"needs_passkey_activation": "Activate your passkey for approvals first, then try again.",
	"no_approving_passkey":     "Your account has no approving passkey set up yet.",
	"no_personal_device":       "This computer is not registered as your personal device for approvals.",
	"no_passkey":               "Set up a passkey first in the Passkey menu.",
	"not_owner":                "Only the owner can activate an approving passkey here.",
	"not_local_only":           "Local passkey activation is only available on a local-only computer.",
	"proposal_used":            "This request was already answered.",
	"proposal_not_found":       "This request is no longer open.",
	"agent_not_in_room":        "That agent is not a member of this room.",
}

func (s *Server) approvalFailed(w http.ResponseWriter, err error) {
	var ae *ApprovalError
	if errors.As(err, &ae) {
		if msg, ok := allowedApprovalCodes[ae.Code]; ok && ae.Status >= 400 && ae.Status < 500 {
			writeJSON(w, ae.Status, map[string]string{"error": msg, "code": ae.Code})
			return
		}
		approvalRefusal(w, ae.Status) // a 5xx refusal falls to the 503 default
		return
	}
	s.opt.Logf("approve: the node did not answer")
	approvalRefusal(w, 0)
}

func (s *Server) prepareRelay(w http.ResponseWriter, r *http.Request, node ApprovalNode) {
	p, ok := s.relayAuth(w, r, nodePreparePath)
	if !ok {
		return
	}
	var in struct {
		SessionID string `json:"session_id"` // ignored
		Entry     string `json:"entry"`
		Decision  string `json:"decision"`
	}
	if !approvalBody(r, &in) || in.Decision != "approve" || !plainText(in.Entry, maxApprovalEntry) {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	s.noteActivity(r, p.SessionID)
	out, err := node.Prepare(r.Context(), PrepareRequest{SessionID: p.SessionID, Nonce: p.Nonce, Sig: p.Sig, Entry: in.Entry, Decision: in.Decision})
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) approveRelay(w http.ResponseWriter, r *http.Request, node ApprovalNode) {
	p, ok := s.relayAuth(w, r, nodeDecidePath)
	if !ok {
		return
	}
	var in struct {
		SessionID string            `json:"session_id"` // ignored
		PrepareID string            `json:"prepare_id"`
		Entry     string            `json:"entry"`
		Decision  string            `json:"decision"`
		Assertion ApprovalAssertion `json:"assertion"`
	}
	a := &in.Assertion
	if !approvalBody(r, &in) || in.Decision != "approve" || !plainText(in.Entry, maxApprovalEntry) || !plainText(in.PrepareID, maxApprovalID) ||
		!b64urlField(a.CredentialID) || !b64urlField(a.AuthenticatorData) || !b64urlField(a.ClientDataJSON) || !b64urlField(a.Signature) {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	s.noteActivity(r, p.SessionID)
	hash, err := node.Decide(r.Context(), ApprovalDecision{SessionID: p.SessionID, Nonce: p.Nonce, Sig: p.Sig, PrepareID: in.PrepareID, Entry: in.Entry, Decision: in.Decision, Assertion: in.Assertion})
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"entry_hash": hash})
}

// ApprovalClient reaches the node's approval endpoints over its Unix socket. It makes exactly one request per call and
// sets no timer of its own; callers bound a call with their context.
type ApprovalClient struct{ hc *http.Client }

var _ ApprovalNode = (*ApprovalClient)(nil)

// NewApprovalClient returns a client for the node socket at socketPath.
func NewApprovalClient(socketPath string) (*ApprovalClient, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("approve: no socket path")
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
	return &ApprovalClient{hc: &http.Client{Transport: tr}}, nil
}

// SetConnectCheck makes check run before every request of c, as for SetBClient.
func (c *ApprovalClient) SetConnectCheck(check func() error) {
	if check == nil {
		return
	}
	c.hc.Transport = guardedTransport{base: c.hc.Transport, check: check}
}

// post sends one JSON body to a node path and returns the answer of a 200. A 400, 401, 403, 404 or 409 is an
// *ApprovalError; anything else is a plain error that carries no text from the node.
func (c *ApprovalClient) post(ctx context.Context, path string, body map[string]any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://skein-node"+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, errors.New("approve: the node socket could not be reached")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		got, err := io.ReadAll(io.LimitReader(res.Body, maxApprovalAnswer+1))
		if err != nil || len(got) > maxApprovalAnswer {
			return nil, errors.New("approve: the answer could not be read")
		}
		return got, nil
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		var eb struct {
			Error string `json:"error"`
		}
		rawErr, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		code := ""
		if json.Unmarshal(rawErr, &eb) == nil {
			if _, ok := allowedApprovalCodes[eb.Error]; ok {
				code = eb.Error
			}
		}
		return nil, &ApprovalError{Status: res.StatusCode, Code: code}
	default:
		return nil, fmt.Errorf("approve: status %d", res.StatusCode)
	}
}

// Prepare asks the node to prepare the approval entry for a pending change.
func (c *ApprovalClient) Prepare(ctx context.Context, p PrepareRequest) (Prepared, error) {
	got, err := c.post(ctx, nodePreparePath, map[string]any{"session_id": p.SessionID, "nonce": p.Nonce, "sig": p.Sig, "entry": p.Entry, "decision": p.Decision})
	if err != nil {
		return Prepared{}, err
	}
	var out Prepared
	if json.Unmarshal(got, &out) != nil || out.PrepareID == "" || out.EntryHash == "" || out.Challenge == "" || out.CredentialID == "" {
		return Prepared{}, errors.New("approve: the answer was not understood")
	}
	return out, nil
}

// Decide hands the passkey assertion to the node and returns the committed entry's hash.
func (c *ApprovalClient) Decide(ctx context.Context, d ApprovalDecision) (string, error) {
	got, err := c.post(ctx, nodeDecidePath, map[string]any{
		"session_id": d.SessionID, "nonce": d.Nonce, "sig": d.Sig, "prepare_id": d.PrepareID, "entry": d.Entry, "decision": d.Decision,
		"assertion": map[string]string{
			"credential_id": d.Assertion.CredentialID, "authenticator_data": d.Assertion.AuthenticatorData,
			"client_data_json": d.Assertion.ClientDataJSON, "signature": d.Assertion.Signature,
		},
	})
	if err != nil {
		return "", err
	}
	var out struct {
		EntryHash string `json:"entry_hash"`
	}
	if json.Unmarshal(got, &out) != nil || out.EntryHash == "" {
		return "", errors.New("approve: the answer was not understood")
	}
	return out.EntryHash, nil
}
