package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peerrecover"
)

// G3-36: the recoverer side of peer recovery on the node socket API (plan
// 4.6), mounted under /v1/peer-recover/. Every call carries the session's
// proof of possession (the set B headers) and the session must be live.
//
//   POST /v1/peer-recover/open        {target}: mints a fresh 256-bit code
//                                     (single use; the board stores only its
//                                     SHA-256, as onboard does) and a recovery
//                                     id, and builds the unsigned recovery.offer
//                                     draft (code_pub, code_hash) the
//                                     recoverer signs with their passkey. The
//                                     code is returned once, to be delivered
//                                     as QR or text; it is never logged.
//   GET  /v1/peer-recover/status/<id> the recovery's state (waiting,
//                                     registered, bound), only to the session
//                                     that opened it. It never carries the
//                                     read-back: the recoverer types what the
//                                     target's page shows.

const peerRecoverPrefix = "/v1/peer-recover/"

// Recovery states the board reports.
const (
	PeerRecoverWaiting    = "waiting"
	PeerRecoverRegistered = "registered"
	PeerRecoverBound      = "bound"
)

// PeerRecoverRecord is one opened recovery as the board keeps it: the code's
// hash only, never the code.
type PeerRecoverRecord struct {
	RecoveryID string `json:"recovery_id"`
	Recoverer  string `json:"recoverer"`
	SessionID  string `json:"session_id"`
	Target     string `json:"target"`
	CodeHash   string `json:"code_hash"`
	State      string `json:"state"`
}

// PeerRecoverBoard stores opened recoveries (the node's recovery board).
type PeerRecoverBoard interface {
	Open(rec PeerRecoverRecord) error
	Status(recoveryID string) (PeerRecoverRecord, error)
}

// PeerRecoverConfig wires the peer recovery API.
type PeerRecoverConfig struct {
	Sessions   SetBSessions
	Envelopes  SetBEnvelopes
	Board      PeerRecoverBoard
	Credential func(principal string) (string, bool)
	Rand       io.Reader // crypto/rand when nil
	Logger     func(string)
}

type peerRecoverAPI struct {
	cfg PeerRecoverConfig
	pop *setBAPI // the set B proof-of-possession check
	log func(string)
}

// NewPeerRecoverHandler returns the peer recovery handler.
func NewPeerRecoverHandler(cfg PeerRecoverConfig) (http.Handler, error) {
	if cfg.Sessions == nil || cfg.Envelopes == nil || cfg.Board == nil || cfg.Credential == nil {
		return nil, errors.New("api: the peer recovery API needs sessions, envelopes, the board and the credential choice")
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	logf := cfg.Logger
	if logf == nil {
		logf = func(string) {}
	}
	return &peerRecoverAPI{cfg: cfg, pop: &setBAPI{cfg: SetBConfig{Sessions: cfg.Sessions}}, log: logf}, nil
}

// RegisterPeerRecover mounts the peer recovery API on s under /v1/peer-recover/.
func RegisterPeerRecover(s *Server, cfg PeerRecoverConfig) error {
	h, err := NewPeerRecoverHandler(cfg)
	if err != nil {
		return err
	}
	return Mount(s, peerRecoverPrefix, h)
}

func (a *peerRecoverAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, peerRecoverPrefix)
	switch {
	case r.Method == http.MethodPost && rest == "open":
		info, ok := a.pop.session(w, r)
		if !ok {
			return
		}
		a.open(w, r, r.Header.Get(setBSessionHeader), info)
	case r.Method == http.MethodGet && strings.HasPrefix(rest, "status/"):
		if _, ok := a.pop.session(w, r); !ok {
			return
		}
		a.status(w, r.Header.Get(setBSessionHeader), strings.TrimPrefix(rest, "status/"))
	default:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *peerRecoverAPI) open(w http.ResponseWriter, r *http.Request, sessionID string, info SetBSessionInfo) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var req struct {
		Target string `json:"target"`
	}
	if err != nil || strictJSON(raw, &req) != nil || req.Target == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	cred, ok := a.cfg.Credential(info.Principal)
	if !ok {
		writePasskeyErr(w, http.StatusForbidden, "no_credential")
		return
	}
	code, err := peerrecover.NewCode(a.cfg.Rand)
	idb := make([]byte, 16)
	if err == nil {
		_, err = io.ReadFull(a.cfg.Rand, idb)
	}
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	id := hex.EncodeToString(idb)
	signer := entry.Signer{Kind: entry.SignerCredential, ID: cred}
	env, err := a.cfg.Envelopes.NextEnvelope(signer)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	body, err := json.Marshal(fold.RecoveryOfferBody{Target: req.Target, RecoveryID: id,
		CodePub: peerrecover.CodePub(code, env.Household, id), CodeHash: peerrecover.CodeHash(code)})
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	draft := entry.Entry{V: 1, Kind: fold.KindRecoveryOffer, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: body}
	draftJSON, err := json.Marshal(draft)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	if err := a.cfg.Board.Open(PeerRecoverRecord{RecoveryID: id, Recoverer: info.Principal, SessionID: sessionID,
		Target: req.Target, CodeHash: peerrecover.CodeHash(code), State: PeerRecoverWaiting}); err != nil {
		a.log("api: peer recovery open refused by the board")
		writePasskeyErr(w, http.StatusConflict, "refused")
		return
	}
	a.log("api: peer recovery opened")
	writeJSON(w, map[string]string{"recovery_id": id, "code": base64.RawURLEncoding.EncodeToString(code), "draft": string(draftJSON)})
}

func (a *peerRecoverAPI) status(w http.ResponseWriter, sessionID, id string) {
	rec, err := a.cfg.Board.Status(id)
	if err != nil || id == "" || rec.SessionID != sessionID {
		// Another session, even of the same person, learns nothing.
		writePasskeyErr(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, map[string]string{"recovery_id": rec.RecoveryID, "state": rec.State})
}
