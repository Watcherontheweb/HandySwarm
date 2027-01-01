package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/signing"
)

// SigningRequests is the part of the signing request store the node endpoints
// need. signing.Store satisfies it.
type SigningRequests interface {
	Open(sessionPub []byte, clientNode string, canonicalEntry []byte, sig []byte) (string, string, error)
	Result(requestID string) ([]byte, bool, error)
}

var signingRegistry sync.Map // *Server -> *signingAPI

// signingCommitter reaches the Server's committer without editing server.go.
// It is the same Committer the /v1/entries route uses.
func (s *Server) signingCommitter() Committer {
	if s == nil {
		return nil
	}
	return s.committer
}

type signingAPI struct {
	svc  SigningRequests
	host string
	srv  *Server

	mu        sync.Mutex
	committed map[string]signingCommitted
}

type signingCommitted struct {
	entryHash string
	foldPos   uint64
}

// RegisterSigning wires store into s. The server's ServeHTTP sends /v1/sign/ paths to SigningHandler(s).
func RegisterSigning(s *Server, store SigningRequests, signingHost string) {
	if s == nil {
		return
	}
	signingRegistry.Store(s, &signingAPI{
		svc:       store,
		host:      signingHost,
		srv:       s,
		committed: map[string]signingCommitted{},
	})
}

// SigningHandler returns the signing handler for s, or a handler that answers
// 503 when no store is wired.
func SigningHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := signingRegistry.Load(s); ok {
			if a, ok := v.(*signingAPI); ok {
				return a
			}
		}
	}
	return &signingAPI{committed: map[string]signingCommitted{}}
}

// IsSigningPath reports whether path is one of the signing endpoints.
func IsSigningPath(path string) bool {
	return strings.HasPrefix(path, "/v1/sign/")
}

func (a *signingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case "/v1/sign/open":
		a.open(w, r)
	case "/v1/sign/result":
		a.result(w, r)
	default:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *signingAPI) open(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionPub string `json:"session_pub"`
		ClientNode string `json:"client_node"`
		Entry      string `json:"entry"`
		Sig        string `json:"sig"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionPub == "" || body.ClientNode == "" || body.Entry == "" || body.Sig == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	pub, err := b64decode(body.SessionPub)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	entryBytes, err := b64decode(body.Entry)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	requestID, nonce, err := a.svc.Open(pub, body.ClientNode, entryBytes, sig)
	if err != nil {
		switch {
		case errors.Is(err, signing.ErrInvalidPoP):
			writePasskeyErr(w, http.StatusUnauthorized, "bad_proof")
		case errors.Is(err, signing.ErrInvalidArgument):
			writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		default:
			writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		}
		return
	}
	writeJSON(w, map[string]string{
		"request_id":   requestID,
		"nonce":        nonce,
		"signing_host": a.host,
	})
}

func (a *signingAPI) result(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequestID string `json:"request_id"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	signed, done, err := a.svc.Result(body.RequestID)
	if err == nil && !done {
		writeJSON(w, map[string]string{"state": "pending"})
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, signing.ErrRequestCancelled):
			writeJSON(w, map[string]string{"state": "cancelled"})
		case errors.Is(err, signing.ErrRequestExpired):
			writeJSON(w, map[string]string{"state": "expired"})
		case errors.Is(err, signing.ErrNoRequest):
			writePasskeyErr(w, http.StatusNotFound, "unknown")
		default:
			writePasskeyErr(w, http.StatusInternalServerError, "internal")
		}
		return
	}

	// The whole check-decode-commit-remember runs under one lock so a request id
	// can never be committed twice, even under concurrent polls.
	a.mu.Lock()
	if c, ok := a.committed[body.RequestID]; ok {
		a.mu.Unlock()
		writeJSON(w, map[string]any{
			"state":      "committed",
			"entry_hash": c.entryHash,
			"fold_pos":   c.foldPos,
		})
		return
	}
	var e entry.Entry
	if err := json.Unmarshal(signed, &e); err != nil {
		a.mu.Unlock()
		writePasskeyErr(w, http.StatusConflict, "refused")
		return
	}
	committer := a.srv.signingCommitter()
	if committer == nil {
		a.mu.Unlock()
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	hash, pos, err := committer.Commit(e)
	if err != nil {
		a.mu.Unlock()
		writePasskeyErr(w, http.StatusConflict, "refused")
		return
	}
	a.committed[body.RequestID] = signingCommitted{entryHash: hash, foldPos: pos}
	a.mu.Unlock()
	writeJSON(w, map[string]any{
		"state":      "committed",
		"entry_hash": hash,
		"fold_pos":   pos,
	})
}
