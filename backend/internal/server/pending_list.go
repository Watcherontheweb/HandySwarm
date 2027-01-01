package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// G4-12: POST /api/pending/list, the GUI route for the sidebar's pending panel (D98, D113). The node decides which
// pending changes the signed-in person may approve and which notices they have (POST /v1/pending/list); it wants a
// proof of possession over the label "pending" and its own path.
//
// The page signs that proof in the browser with its session key. This server only relays it: it adds the session id it
// knows from the cookie (a session id in the body is ignored) and the node verifies the proof. The server holds no key
// and has no way to sign: this file imports no signing or randomness package and no clock. A session with no session
// key has nothing to prove with and is refused. The route also carries the header proof every API route carries, so
// each call spends two node nonces: one for the header, one for the body.
//
// Request body: {"nonce": "...", "sig": "..."} (base64url signature). Answer: the node's list, re-encoded.

// PendingQuery is one pending-list question for the node.
type PendingQuery struct{ SessionID, Nonce, Sig string }

// PendingChange is one pending change the caller may approve. OffersSince is a count of offers, never a time.
type PendingChange struct {
	Entry       string `json:"entry"`
	Kind        string `json:"kind"`
	Author      string `json:"author"`
	Subject     string `json:"subject"`
	OffersSince uint64 `json:"offers_since"`
}

// PendingNoticeRow is one notice or banner for the caller.
type PendingNoticeRow struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Banner bool   `json:"banner"`
}

// PendingList is the node's answer for one session.
type PendingList struct {
	Changes      []PendingChange    `json:"changes"`
	Notices      []PendingNoticeRow `json:"notices"`
	SharedDevice bool               `json:"shared_device"`
}

// ErrPendingRefused means the node refused the proof or no longer knows the session.
var ErrPendingRefused = errors.New("pending: the node refused the proof")

// PendingNode is the node's pending list as the GUI server reaches it.
type PendingNode interface {
	List(ctx context.Context, q PendingQuery) (PendingList, error)
}

const (
	maxPendingRequest = 4 << 10
	maxPendingAnswer  = 1 << 20
)

// AttachPendingList adds POST /api/pending/list to s, answering from node. Process wiring calls it once, before the
// server takes requests (cmd/skein-shim; it lands outside this slice).
func AttachPendingList(s *Server, node PendingNode) {
	s.handle("POST /api/pending/list", s.api(func(r *http.Request, _ string) (any, error) {
		return s.pendingList(r, node)
	}))
}

func (s *Server) pendingList(r *http.Request, node PendingNode) (any, error) {
	_, sid, ok := s.sessionFrom(r)
	if !ok || s.passkeySession(sid) == nil { // a session with no session key cannot prove anything
		return nil, fail(http.StatusUnauthorized, popFailed)
	}
	var body struct {
		Nonce string `json:"nonce"`
		Sig   string `json:"sig"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxPendingRequest))
	if err != nil || json.Unmarshal(raw, &body) != nil {
		return nil, fail(http.StatusBadRequest, "Bad request")
	}
	if _, good := decodeSig(body.Sig); body.Nonce == "" || len(body.Nonce) > popMaxNonce || !good {
		return nil, fail(http.StatusUnauthorized, popFailed)
	}
	out, err := node.List(r.Context(), PendingQuery{SessionID: sid, Nonce: body.Nonce, Sig: body.Sig})
	if errors.Is(err, ErrPendingRefused) {
		return nil, fail(http.StatusUnauthorized, popFailed)
	}
	if err != nil {
		s.opt.Logf("pending: the node did not answer")
		return nil, fail(http.StatusServiceUnavailable, "the node is not answering")
	}
	if out.Changes == nil {
		out.Changes = []PendingChange{}
	}
	if out.Notices == nil {
		out.Notices = []PendingNoticeRow{}
	}
	return out, nil
}

// PendingClient reaches the node's pending list over its Unix socket. It makes exactly one request per call and sets
// no timer of its own; callers bound a call with their context.
type PendingClient struct{ hc *http.Client }

var _ PendingNode = (*PendingClient)(nil)

// NewPendingClient returns a client for the node socket at socketPath.
func NewPendingClient(socketPath string) (*PendingClient, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("pending: no socket path")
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
	return &PendingClient{hc: &http.Client{Transport: tr}}, nil
}

// SetConnectCheck makes check run before every request of c, as for SetBClient.
func (c *PendingClient) SetConnectCheck(check func() error) {
	if check == nil {
		return
	}
	c.hc.Transport = guardedTransport{base: c.hc.Transport, check: check}
}

// List asks the node for the pending list of the session in q.
func (c *PendingClient) List(ctx context.Context, q PendingQuery) (PendingList, error) {
	b, err := json.Marshal(map[string]string{"session_id": q.SessionID, "nonce": q.Nonce, "sig": q.Sig})
	if err != nil {
		return PendingList{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://skein-node/v1/pending/list", bytes.NewReader(b))
	if err != nil {
		return PendingList{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		return PendingList{}, errors.New("pending: the node socket could not be reached")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusNotFound:
		return PendingList{}, ErrPendingRefused
	default:
		return PendingList{}, fmt.Errorf("pending: status %d", res.StatusCode)
	}
	got, err := io.ReadAll(io.LimitReader(res.Body, maxPendingAnswer+1))
	if err != nil || len(got) > maxPendingAnswer {
		return PendingList{}, errors.New("pending: the answer could not be read")
	}
	var out PendingList
	dec := json.NewDecoder(bytes.NewReader(got))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil || dec.More() {
		return PendingList{}, errors.New("pending: the answer was not understood")
	}
	return out, nil
}
