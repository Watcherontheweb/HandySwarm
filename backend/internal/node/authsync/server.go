// Package authsync is the pull-based authority-log sync protocol between two
// nodes (plan 4.10, 4.3). One node serves its authority heads, its per-signer
// chain tips, its entries by hash and its checkpoint chains over a strict JSON
// HTTP surface; the other node pulls, verifies every response and stores only
// what its own rules allow. Nothing here starts a goroutine or reads a clock:
// the caller drives the pull.
package authsync

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

// Route paths of the protocol.
const (
	PathHeads       = "/sync/v1/heads"
	PathSigner      = "/sync/v1/signer"
	PathEntry       = "/sync/v1/entry"
	PathCheckpoints = "/sync/v1/checkpoints"
)

// DefaultMaxBody is the request and response body limit when a config leaves
// MaxBody at zero.
const DefaultMaxBody = 1 << 20

// Errors of this package. Compare with errors.Is.
var (
	// ErrBadJSON reports a request body that is not one strict JSON object:
	// trailing data, a non-object or an unknown field.
	ErrBadJSON = errors.New("authsync: request body is not strict JSON")
	// ErrTooLarge reports a body over the configured limit.
	ErrTooLarge = errors.New("authsync: body too large")
	// ErrNotFound reports a hash, a signer or a node this server holds nothing
	// for.
	ErrNotFound = errors.New("authsync: not found")
	// ErrBadQuery reports a missing or malformed query parameter.
	ErrBadQuery = errors.New("authsync: bad query")
)

// Source is what a server serves from. *authlog.Log satisfies it.
type Source interface {
	Get(hash string) (entry.Entry, error)
	Heads() ([]string, error)
	Checkpoints() ([]authlog.Checkpoint, error)
	All() ([]entry.Entry, error)
}

// SignerTip is one signer's chain tip.
type SignerTip struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// HeadsResponse is the answer to PathHeads: the authority heads, the per-signer
// chain tips, the active quorum set and the serving node's identity.
type HeadsResponse struct {
	Node      string      `json:"node"`
	Household string      `json:"household"`
	Heads     []string    `json:"heads"`
	Signers   []SignerTip `json:"signers"`
	Quorum    []string    `json:"quorum"`
}

// EntryWithHash is one entry and the hash the server computed for it.
type EntryWithHash struct {
	Hash  string      `json:"hash"`
	Entry entry.Entry `json:"entry"`
}

// SignerResponse is the answer to PathSigner.
type SignerResponse struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	After   uint64          `json:"after"`
	Entries []EntryWithHash `json:"entries"`
}

// EntryResponse is the answer to PathEntry.
type EntryResponse struct {
	Hash  string      `json:"hash"`
	Entry entry.Entry `json:"entry"`
}

// CheckpointResponse is the answer to PathCheckpoints.
type CheckpointResponse struct {
	Node        string               `json:"node"`
	After       uint64               `json:"after"`
	Checkpoints []authlog.Checkpoint `json:"checkpoints"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// ServerConfig builds a Server. Source is required.
type ServerConfig struct {
	Source    Source
	Node      string
	Household string
	Quorum    []string
	MaxBody   int
}

// Server serves the protocol. It never logs a request body.
type Server struct {
	src       Source
	node      string
	household string
	quorum    []string
	maxBody   int
}

// NewServer returns a Server for cfg, or an error when cfg.Source is nil.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Source == nil {
		return nil, errors.New("authsync: server needs a source")
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	q := cfg.Quorum
	if q == nil {
		q = []string{}
	}
	return &Server{src: cfg.Source, node: cfg.Node, household: cfg.Household, quorum: append([]string(nil), q...), maxBody: maxBody}, nil
}

// Handler returns s as an http.Handler.
func (s *Server) Handler() http.Handler { return s }

// ServeHTTP routes one request. Unknown paths are 404, other methods 405, an
// oversized body 413 and a body that is not one strict JSON object 400.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil {
		writeError(w, http.StatusBadRequest, ErrBadQuery)
		return
	}
	if r.ContentLength > int64(s.maxBody) {
		writeError(w, http.StatusRequestEntityTooLarge, ErrTooLarge)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, int64(s.maxBody))
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if err := decodeStrictEmpty(r); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	default:
		writeError(w, http.StatusMethodNotAllowed, errors.New("authsync: method not allowed"))
		return
	}
	switch r.URL.Path {
	case PathHeads:
		s.serveHeads(w)
	case PathSigner:
		s.serveSigner(w, r.URL.Query())
	case PathEntry:
		s.serveEntry(w, r.URL.Query())
	case PathCheckpoints:
		s.serveCheckpoints(w, r.URL.Query())
	default:
		writeError(w, http.StatusNotFound, errors.New("authsync: unknown path"))
	}
}

// decodeStrictEmpty refuses any request body that is not one JSON object with
// no fields at all, so an unknown field or trailing data is a refusal.
func decodeStrictEmpty(r *http.Request) error {
	if r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var v struct{}
	if err := dec.Decode(&v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return ErrBadJSON
	}
	if dec.More() {
		return ErrBadJSON
	}
	return nil
}

func (s *Server) serveHeads(w http.ResponseWriter) {
	heads, err := s.src.Heads()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	all, err := s.src.All()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	type tip struct {
		seq  uint64
		hash string
	}
	tips := map[string]tip{}
	for _, e := range all {
		key := e.Signer.Kind + "\x00" + e.Signer.ID
		t, seen := tips[key]
		if seen && t.seq >= e.SignerSeq {
			continue
		}
		h, err := entry.Hash(e)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		tips[key] = tip{e.SignerSeq, h}
	}
	out := HeadsResponse{Node: s.node, Household: s.household, Heads: heads, Signers: []SignerTip{}, Quorum: append([]string(nil), s.quorum...)}
	for key, t := range tips {
		for i := 0; i < len(key); i++ {
			if key[i] == 0 {
				out.Signers = append(out.Signers, SignerTip{Kind: key[:i], ID: key[i+1:], Seq: t.seq, Hash: t.hash})
				break
			}
		}
	}
	sort.Slice(out.Signers, func(i, j int) bool {
		a, b := out.Signers[i], out.Signers[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.ID < b.ID
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) serveSigner(w http.ResponseWriter, q url.Values) {
	kind := q.Get("kind")
	id := q.Get("id")
	if kind == "" || id == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("%w: kind and id are required", ErrBadQuery))
		return
	}
	after, err := queryUint(q, "after")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	all, err := s.src.All()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	out := SignerResponse{Kind: kind, ID: id, After: after, Entries: []EntryWithHash{}}
	for _, e := range all {
		if e.Signer.Kind != kind || e.Signer.ID != id || e.SignerSeq <= after {
			continue
		}
		h, err := entry.Hash(e)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		out.Entries = append(out.Entries, EntryWithHash{Hash: h, Entry: e})
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Entry.SignerSeq < out.Entries[j].Entry.SignerSeq })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) serveEntry(w http.ResponseWriter, q url.Values) {
	hash := q.Get("hash")
	if hash == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("%w: hash is required", ErrBadQuery))
		return
	}
	e, err := s.src.Get(hash)
	if errors.Is(err, authlog.ErrNotFound) {
		writeError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	got, err := entry.Hash(e)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, EntryResponse{Hash: got, Entry: e})
}

func (s *Server) serveCheckpoints(w http.ResponseWriter, q url.Values) {
	node := q.Get("node")
	after, err := queryUint(q, "after")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cps, err := s.src.Checkpoints()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	out := CheckpointResponse{Node: node, After: after, Checkpoints: []authlog.Checkpoint{}}
	for _, c := range cps {
		if node != "" && c.Node != node {
			continue
		}
		if c.Seq <= after {
			continue
		}
		out.Checkpoints = append(out.Checkpoints, c)
	}
	writeJSON(w, http.StatusOK, out)
}

func queryUint(q url.Values, key string) (uint64, error) {
	raw := q.Get(key)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %s", ErrBadQuery, key)
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, errorResponse{Error: err.Error()})
}
