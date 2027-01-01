package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/convlog"
	"skeinworks/shim/internal/node/convread"
	"skeinworks/shim/internal/node/session"
)

// The conversation endpoints (G3-48, G3-49w). Every request carries a proof of
// possession of the session key, checked before the node touches a key.
// Responses carry plaintext only to the GUI process over the Unix socket;
// nothing here is logged and no error string carries a key, a wrap or a
// message body.
const (
	convBodyMax = 1 << 20
	convPrefix  = "/v1/conv/"
)

var convRegistry sync.Map // *Server -> *convAPI

// ConvPoP is the part of the session service the conversation endpoints need:
// the proof of possession check.
type ConvPoP interface {
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
}

// ConvService is the node's conversation reader: load the session's wrapped
// epoch keys, read and post.
type ConvService interface {
	LoadKeys(sessionID string, wraps []convread.WrappedEpochKey) error
	Read(sessionID, conversation string, since int64) ([]convread.Plain, error)
	Post(sessionID string, in convread.Inner, sig convread.Signature, s convread.Sealed) (int64, error)
}

// ConvEnvelopePoster is the optional part of the conversation service that
// appends an envelope the browser sealed and signed with its own epoch key
// (G3-49w). A service that does not implement it answers 503 on that shape of
// request; the single-call Post path above is kept for callers that already
// use it.
type ConvEnvelopePoster interface {
	PostEnvelope(sessionID string, e convlog.Entry, sig convlog.Signature) (int64, error)
}

// ConvConfig builds the conversation handler.
type ConvConfig struct {
	PoP ConvPoP
	Svc ConvService
	// Seal is the node's sealing step behind POST /v1/conv/seal (G3-49w). The
	// epoch content key of a live session is held node-side, so the node seals;
	// it never signs the inner record and never signs the envelope. Without it
	// the seal endpoint answers 503.
	Seal ConvSealService
	// Certs answers the session certificate of an inner author. The seal
	// endpoint verifies the browser's inner signature with it.
	Certs ConvSealCerts
	// Principals optionally binds a session id to its principal. When it is
	// set, the seal endpoint refuses an inner record whose author is not that
	// principal.
	Principals ConvSealPrincipals
	// ShimMessages optionally handles the GUI shim's GET/POST
	// /v1/conv/{conversation}/messages requests over the peer-credential-checked
	// Unix socket (X-Skein-GUI-Shim: 1). Nil leaves /v1/conv/* POST-only for
	// load-keys, read, seal, and post.
	ShimMessages http.Handler
}

// RegisterConv mounts the conversation endpoints under /v1/conv/ on s, behind
// the same peer-credential check as every other route.
func RegisterConv(s *Server, cfg ConvConfig) error {
	if s == nil {
		return errors.New("api: no server")
	}
	h := NewConvHandler(cfg)
	convRegistry.Store(s, h)
	return Mount(s, convPrefix, h)
}

// ConvHandler returns the conversation handler wired into s; without one every
// call answers 503.
func ConvHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := convRegistry.Load(s); ok {
			if h, ok := v.(http.Handler); ok {
				return h
			}
		}
	}
	return NewConvHandler(ConvConfig{})
}

// IsConvPath reports whether path is one of the conversation endpoints.
func IsConvPath(path string) bool { return strings.HasPrefix(path, convPrefix) }

// NewConvHandler serves POST /v1/conv/{load-keys,read,seal,post}.
func NewConvHandler(cfg ConvConfig) http.Handler { return &convAPI{cfg: cfg} }

type convAPI struct{ cfg ConvConfig }

type convPoPFields struct {
	SessionID string `json:"session_id"`
	Nonce     string `json:"nonce"`
	Method    string `json:"method"`
	Target    string `json:"target"`
	Sig       string `json:"sig"`
}

// convPostBody is the POST /v1/conv/post request. The inner/signature/sealed
// shape is the single-call path kept for existing callers; envelope/epoch_sig
// is the two-step path of G3-49w, where /v1/conv/seal returned the unsigned
// envelope and the browser signed it with its epoch key.
type convPostBody struct {
	convPoPFields
	Inner     convread.Inner     `json:"inner"`
	Signature convread.Signature `json:"signature"`
	Sealed    convread.Sealed    `json:"sealed"`
	Envelope  *convlog.Entry     `json:"envelope"`
	EpochSig  *convlog.Signature `json:"epoch_sig"`
}

func convErr(w http.ResponseWriter, stat int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(stat)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (a *convAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.cfg.ShimMessages != nil &&
		r.Header.Get("X-Skein-GUI-Shim") == "1" &&
		(r.Method == http.MethodGet || r.Method == http.MethodPost) &&
		strings.HasPrefix(r.URL.Path, convPrefix) &&
		strings.HasSuffix(r.URL.Path, "/messages") {
		a.cfg.ShimMessages.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost {
		convErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.cfg.Svc == nil || a.cfg.PoP == nil {
		convErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case convPrefix + "load-keys":
		a.loadKeys(w, r)
	case convPrefix + "read":
		a.read(w, r)
	case convPrefix + "seal":
		a.seal(w, r)
	case convPrefix + "post":
		a.post(w, r)
	default:
		convErr(w, http.StatusNotFound, "not_found")
	}
}

// pop checks the proof of possession of every request before any key is
// touched. The status says why and is chosen before any body is written.
func (a *convAPI) pop(w http.ResponseWriter, f *convPoPFields, method, target string) bool {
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

func (a *convAPI) loadKeys(w http.ResponseWriter, r *http.Request) {
	var body struct {
		convPoPFields
		Wraps []convread.WrappedEpochKey `json:"wraps"`
	}
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	if !a.pop(w, &body.convPoPFields, http.MethodPost, convPrefix+"load-keys") {
		return
	}
	if err := a.cfg.Svc.LoadKeys(body.SessionID, body.Wraps); err != nil {
		switch {
		case errors.Is(err, convread.ErrZeroed):
			convErr(w, http.StatusUnauthorized, "session_ended")
		case errors.Is(err, convread.ErrBadWrap):
			convErr(w, http.StatusBadRequest, "bad_request")
		default:
			convErr(w, http.StatusForbidden, "refused")
		}
		return
	}
	writeJSON(w, map[string]any{"loaded": true})
}

func (a *convAPI) read(w http.ResponseWriter, r *http.Request) {
	var body struct {
		convPoPFields
		Conversation string `json:"conversation"`
		Since        int64  `json:"since"`
	}
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	if !a.pop(w, &body.convPoPFields, http.MethodPost, convPrefix+"read") {
		return
	}
	plain, err := a.cfg.Svc.Read(body.SessionID, body.Conversation, body.Since)
	if err != nil {
		convErr(w, convStatus(err), convCode(err))
		return
	}
	if plain == nil {
		plain = []convread.Plain{}
	}
	writeJSON(w, map[string]any{"entries": plain})
}

func (a *convAPI) post(w http.ResponseWriter, r *http.Request) {
	var body convPostBody
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	if !a.pop(w, &body.convPoPFields, http.MethodPost, convPrefix+"post") {
		return
	}
	if body.Envelope != nil {
		a.postEnvelope(w, &body)
		return
	}
	seq, err := a.cfg.Svc.Post(body.SessionID, body.Inner, body.Signature, body.Sealed)
	if err != nil {
		convErr(w, convStatus(err), convCode(err))
		return
	}
	writeJSON(w, map[string]any{"seq": seq})
}

// decodeConvBody reads one strict JSON object of at most convBodyMax bytes.
func decodeConvBody(r *http.Request, dst any) *passkeyError {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, convBodyMax))
	if err != nil {
		return &passkeyError{code: "too_large", stat: http.StatusRequestEntityTooLarge}
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	return nil
}

// convStatus maps a refusal to a status without putting the reason in the body
// beyond a fixed code.
func convStatus(err error) int {
	switch {
	case errors.Is(err, convread.ErrZeroed):
		return http.StatusUnauthorized
	case errors.Is(err, convread.ErrNoSession):
		return http.StatusNotFound
	case errors.Is(err, convread.ErrNotEntitled), errors.Is(err, convread.ErrCut):
		return http.StatusForbidden
	default:
		return http.StatusConflict
	}
}

func convCode(err error) string {
	switch {
	case errors.Is(err, convread.ErrZeroed):
		return "session_ended"
	case errors.Is(err, convread.ErrNoSession):
		return "unknown_session"
	case errors.Is(err, convread.ErrNotLoaded):
		return "keys_not_loaded"
	case errors.Is(err, convread.ErrNotEntitled):
		return "not_entitled"
	case errors.Is(err, convread.ErrCut):
		return "cut"
	default:
		return "refused"
	}
}
