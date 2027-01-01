package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/recovery"
)

// RecoveryNode is the serving node's side of the sheet recovery ceremony; *recovery.NodeAdapter satisfies it. The
// terminal (skein-node recover) reaches it over the node socket, so there is one TokenStore and one Board per
// process, shared with the signing listener.
type RecoveryNode interface {
	ActiveSheet() (recovery.Active, error)
	PendingNew() (bool, error)
	OpenCeremony(req recovery.CeremonyRequest) (recovery.Ceremony, error)
	AwaitRegistration(ctx context.Context, token string) (recovery.Registration, error)
	Submit(e entry.Entry) (uint64, error)
}

const recoveryBodyMax = 256 << 10

var recoveryRegistry sync.Map // *Server -> RecoveryNode

// RegisterRecovery wires n into s, like RegisterPasskey. Server.ServeHTTP must hand IsRecoveryPath paths to
// RecoveryHandler(s) (G2-47).
func RegisterRecovery(s *Server, n RecoveryNode) { recoveryRegistry.Store(s, n) }

// RecoveryHandler returns the recovery handler wired into s; without one every call answers 503.
func RecoveryHandler(s *Server) http.Handler {
	v, _ := recoveryRegistry.Load(s)
	n, _ := v.(RecoveryNode)
	return NewRecoveryHandler(n)
}

// IsRecoveryPath reports whether path is one of the recovery endpoints.
func IsRecoveryPath(path string) bool { return strings.HasPrefix(path, "/v1/recover/") }

// NewRecoveryHandler serves the recovery endpoints over n: POST /v1/recover/{active,pending,open,await,submit}.
// Bodies are strict JSON; no field carries a sheet word, a seed or a key. /v1/recover/await holds the request until
// the page registered, the ceremony was refused, or the caller hung up (its request context: Ctrl-C at the
// terminal closes the connection).
func NewRecoveryHandler(n RecoveryNode) http.Handler { return &recoveryAPI{n: n} }

type recoveryAPI struct{ n RecoveryNode }

func recoveryErr(w http.ResponseWriter, stat int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(stat)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func recoveryDecode(r *http.Request, dst any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, recoveryBodyMax))
	if err != nil {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return false
	}
	_, err = dec.Token()
	return errors.Is(err, io.EOF)
}

func (a *recoveryAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		recoveryErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.n == nil {
		recoveryErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	var out any
	switch r.URL.Path {
	case "/v1/recover/active":
		var body struct{}
		if !recoveryDecode(r, &body) {
			recoveryErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		act, err := a.n.ActiveSheet()
		if err != nil {
			recoveryErr(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		out = act
	case "/v1/recover/pending":
		var body struct{}
		if !recoveryDecode(r, &body) {
			recoveryErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		p, err := a.n.PendingNew()
		if err != nil {
			recoveryErr(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		out = map[string]bool{"pending": p}
	case "/v1/recover/open":
		var req recovery.CeremonyRequest
		if !recoveryDecode(r, &req) {
			recoveryErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		cer, err := a.n.OpenCeremony(req)
		if err != nil {
			recoveryErr(w, http.StatusForbidden, "refused")
			return
		}
		out = cer
	case "/v1/recover/await":
		var req struct {
			Token string
		}
		if !recoveryDecode(r, &req) {
			recoveryErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		reg, err := a.n.AwaitRegistration(r.Context(), req.Token)
		if err != nil {
			recoveryErr(w, http.StatusForbidden, "refused")
			return
		}
		out = reg
	case "/v1/recover/submit":
		var e entry.Entry
		if !recoveryDecode(r, &e) {
			recoveryErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		pos, err := a.n.Submit(e)
		if err != nil {
			recoveryErr(w, http.StatusConflict, "refused")
			return
		}
		out = map[string]uint64{"fold_pos": pos}
	default:
		recoveryErr(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
