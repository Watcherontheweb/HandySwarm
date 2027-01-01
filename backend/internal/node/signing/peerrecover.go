package signing

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"skeinworks/shim/internal/brand"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/peerrecover"
	"skeinworks/shim/internal/node/readback"
)

// Peer recovery ceremony on the signing hostname (G3-36, plan 4.6, 3.2, 3.8).
// NewPeerRecoverHandler wraps the hostname's handler and answers only its own
// paths:
//
//   - the target side under /recover/peer/: a standalone page (ruled, item 6)
//     opened from the code's QR or link in a fresh browser with no session;
//     same-origin COOP, it never navigates a GUI tab;
//       POST /recover/peer/start    {code_hash, tab}: the page hashes the code
//                                   itself (flag 1 default); the node never
//                                   receives the raw code. A per-peer bucket
//                                   runs before the hash is looked up (R4).
//       POST /recover/peer/register {credential, tab, ...attestation}: the
//                                   node builds the recovery.register entry.
//       POST /recover/peer/seal     {credential, tab, sig}: the code-key
//                                   signature made in page code; the answer
//                                   is the read-back of the new public key.
//   - the recoverer side under /signin/peer-recover/: opened from the GUI as a
//     popup (ruled, FX9 flow; COOP unsafe-none from KeepSignInOpener on
//     /signin/); the recoverer types the read-back the target shows:
//       POST /signin/peer-recover/confirm {nonce, tab, read_back}: a mismatch
//                                   refuses; a match opens the recovery.bind
//                                   signing request (the existing /sign/ flow).
//
// Every GET under these paths is the shared static shell. The page credential
// is bound to the tab and the client node that started it. Nothing here logs
// a code, hash, credential, nonce or read-back, and nothing reads a clock.
// Mount order for G3-56: KeepSignInOpener(NewPeerRecoverHandler(
// NewUnlockHandler(NewSignInHandler(G2-16 handler)))).

//go:embed page_peer_recover.js
var peerRecoverPageJS []byte

const (
	peerRecoverTargetPrefix    = "/recover/peer/"
	peerRecoverRecovererPrefix = "/signin/peer-recover/"
	peerRecoverAsset           = "/static/page_peer_recover.js"
	peerRecoverChallengeType   = "peer-recover-register"
	peerRecoverUsedMessage     = "this code was already used"
	peerRecoverMismatchMessage = "the read-back code does not match"
)

// ErrPeerCodeUsed is returned by PeerRecoverService.Start for a code that was
// already redeemed; the page then shows "This code was already used".
var ErrPeerCodeUsed = errors.New("signing: peer recovery code already used")

// PeerRecoverStart is the node's answer to a redeemed code.
type PeerRecoverStart struct {
	Household  string
	RecoveryID string
	Challenge  []byte // WebAuthn creation challenge
}

// PeerRecoverService is the node side of the ceremony (the recovery board).
// The client node always comes from the peer identity. An error refuses the
// call and says nothing about why.
type PeerRecoverService interface {
	// Start redeems the code by its SHA-256 (single use).
	Start(codeHash, clientNode string) (PeerRecoverStart, error)
	// Register checks the attestation and returns the unsigned
	// recovery.register entry the page signs with the code key.
	Register(recoveryID, clientNode, deviceTag string, clientDataJSON, attestationObject []byte) (entryJSON []byte, err error)
	// Seal checks the code-key signature, commits the registration and returns
	// the registered credential's public key.
	Seal(recoveryID, clientNode string, sig []byte) (pub []byte, err error)
	// Pending returns the recovery a recoverer's popup nonce names and the
	// public key registered for it.
	Pending(nonce, clientNode string) (recoveryID string, pub []byte, err error)
	// Bind opens the recovery.bind signing request for the recoverer.
	Bind(nonce, clientNode, tab string) (requestID string, err error)
}

// PeerRecoverConfig configures the ceremony wrapper.
type PeerRecoverConfig struct {
	Whois      peer.Whois
	Bucket     *peer.Bucket // flood control, as G2-16
	CodeBucket *peer.Bucket // per-peer code-entry bucket, before any comparison
	Service    PeerRecoverService
	Hostnames  []string
	RPID       string
	Logger     func(string)
}

type prCredential struct {
	recoveryID string
	tab        string
	node       string
	registered bool
}

type peerRecoverHandler struct {
	cfg   PeerRecoverConfig
	log   func(string)
	shell []byte
	mu    sync.Mutex
	creds map[string]*prCredential
}

// NewPeerRecoverHandler returns next with the peer recovery routes in front.
func NewPeerRecoverHandler(next http.Handler, cfg PeerRecoverConfig) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	logf := cfg.Logger
	if logf == nil {
		logf = func(string) {}
	}
	s := &peerRecoverHandler{cfg: cfg, log: logf, creds: map[string]*prCredential{}}
	if shell, err := shellAssets.ReadFile("shell.html"); err == nil {
		s.shell = shell
	}
	guard := &handler{hostnames: append([]string(nil), cfg.Hostnames...), log: cfg.Logger}
	own := guard.withSecurityHeaders(peer.Require(cfg.Whois, cfg.Bucket, guard.hostGuard(http.HandlerFunc(s.route))))
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, peerRecoverTargetPrefix) || strings.HasPrefix(p, peerRecoverRecovererPrefix) ||
			(p == peerRecoverAsset && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
			own.ServeHTTP(rw, r)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func (s *peerRecoverHandler) route(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.URL.Path == peerRecoverAsset {
			s.write(rw, r, "application/javascript; charset=utf-8", brand.Script(peerRecoverPageJS))
			return
		}
		// Shell-only GETs: the same static shell for every path and query.
		s.write(rw, r, "text/html; charset=utf-8", s.shell)
		return
	case http.MethodPost:
		switch r.URL.Path {
		case "/recover/peer/start":
			s.start(rw, r)
			return
		case "/recover/peer/register":
			s.register(rw, r)
			return
		case "/recover/peer/seal":
			s.seal(rw, r)
			return
		case "/signin/peer-recover/confirm":
			s.confirm(rw, r)
			return
		}
	}
	http.NotFound(rw, r)
}

func (s *peerRecoverHandler) write(rw http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	rw.Header().Set("Content-Type", contentType)
	rw.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = rw.Write(b)
	}
}

func (s *peerRecoverHandler) refuse(rw http.ResponseWriter, route string) {
	s.log("signing: peer recovery " + route + " refused")
	writeJSONError(rw, http.StatusForbidden, "refused")
}

var prHashRe = regexp.MustCompile("^[0-9a-f]{64}$")

func validTab(tab string) bool { return tab != "" && len(tab) <= maxTabSessionIDLen }

type prStartRequest struct {
	CodeHash string `json:"code_hash"`
	Tab      string `json:"tab"`
}

type prStartResponse struct {
	Credential    string `json:"credential"`
	Household     string `json:"household"`
	RecoveryID    string `json:"recovery_id"`
	ChallengeType string `json:"challenge_type"`
	Challenge     string `json:"challenge"`
	RPID          string `json:"rp_id"`
	UserID        string `json:"user_id"`
}

func (s *peerRecoverHandler) start(rw http.ResponseWriter, r *http.Request) {
	node := clientNode(r)
	// R4: the per-peer bucket runs before anything is decoded or compared.
	if s.cfg.CodeBucket != nil && !s.cfg.CodeBucket.Allow(node) {
		s.log("signing: peer recovery start rate limited")
		rw.Header().Set("Retry-After", "1")
		writeJSONError(rw, http.StatusTooManyRequests, "rate limited")
		return
	}
	var req prStartRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	if !prHashRe.MatchString(req.CodeHash) || !validTab(req.Tab) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	st, err := s.cfg.Service.Start(req.CodeHash, node)
	if errors.Is(err, ErrPeerCodeUsed) {
		s.log("signing: peer recovery start: code already used")
		writeJSONError(rw, http.StatusConflict, peerRecoverUsedMessage)
		return
	}
	if err != nil || st.RecoveryID == "" || len(st.Challenge) == 0 {
		s.refuse(rw, "start")
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		s.refuse(rw, "start")
		return
	}
	cred := hex.EncodeToString(b)
	s.mu.Lock()
	s.creds[cred] = &prCredential{recoveryID: st.RecoveryID, tab: req.Tab, node: node}
	s.mu.Unlock()
	uid := sha256.Sum256(append([]byte("skein-peer-recover-user-v1\x00"), st.Challenge...))
	writeJSON(rw, http.StatusOK, prStartResponse{Credential: cred, Household: st.Household, RecoveryID: st.RecoveryID,
		ChallengeType: peerRecoverChallengeType, Challenge: base64.RawURLEncoding.EncodeToString(st.Challenge),
		RPID: s.cfg.RPID, UserID: base64.RawURLEncoding.EncodeToString(uid[:recoverUserIDBytes])})
}

// credential returns the page credential when it was issued to this tab and
// client node; another tab or node cannot resume it.
func (s *peerRecoverHandler) credential(cred, tab, node string) (*prCredential, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[cred]
	if !ok || c.tab != tab || c.node != node {
		return nil, false
	}
	return c, true
}

type prRegisterRequest struct {
	Credential        string `json:"credential"`
	Tab               string `json:"tab"`
	DeviceTag         string `json:"device_tag,omitempty"`
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
}

func (s *peerRecoverHandler) register(rw http.ResponseWriter, r *http.Request) {
	var req prRegisterRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	cd, err1 := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
	att, err2 := base64.RawURLEncoding.DecodeString(req.AttestationObject)
	if err1 != nil || err2 != nil || len(cd) == 0 || len(att) == 0 || !validTab(req.Tab) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	node := clientNode(r)
	c, ok := s.credential(req.Credential, req.Tab, node)
	if !ok || c.registered {
		s.refuse(rw, "register")
		return
	}
	raw, err := s.cfg.Service.Register(c.recoveryID, node, req.DeviceTag, cd, att)
	var e entry.Entry
	if err != nil || len(raw) == 0 || json.Unmarshal(raw, &e) != nil {
		s.refuse(rw, "register")
		return
	}
	hash, err := entry.Hash(e)
	if err != nil {
		s.refuse(rw, "register")
		return
	}
	s.mu.Lock()
	c.registered = true
	s.mu.Unlock()
	// The page signs the entry hash with the code key.
	writeJSON(rw, http.StatusOK, map[string]string{"entry": string(raw), "hash": hash})
}

type prSealRequest struct {
	Credential string `json:"credential"`
	Tab        string `json:"tab"`
	Sig        string `json:"sig"`
}

func (s *peerRecoverHandler) seal(rw http.ResponseWriter, r *http.Request) {
	var req prSealRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Sig)
	if err != nil || len(sig) == 0 || !validTab(req.Tab) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	node := clientNode(r)
	c, ok := s.credential(req.Credential, req.Tab, node)
	if !ok || !c.registered {
		s.refuse(rw, "seal")
		return
	}
	// Single use: the credential is spent whatever the node answers.
	s.mu.Lock()
	delete(s.creds, req.Credential)
	s.mu.Unlock()
	pub, err := s.cfg.Service.Seal(c.recoveryID, node, sig)
	if err != nil || len(pub) == 0 {
		s.refuse(rw, "seal")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]string{"read_back": peerrecover.ReadBack(pub)})
}

type prConfirmRequest struct {
	Nonce    string `json:"nonce"`
	Tab      string `json:"tab"`
	ReadBack string `json:"read_back"`
}

func (s *peerRecoverHandler) confirm(rw http.ResponseWriter, r *http.Request) {
	var req prConfirmRequest
	if !readJSONBody(rw, r, &req) {
		return
	}
	if req.Nonce == "" || req.ReadBack == "" || !validTab(req.Tab) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	node := clientNode(r)
	_, pub, err := s.cfg.Service.Pending(req.Nonce, node)
	if err != nil || len(pub) == 0 {
		s.refuse(rw, "confirm")
		return
	}
	if !readback.Match(req.ReadBack, peerrecover.ReadBack(pub)) {
		s.log("signing: peer recovery confirm: read-back mismatch")
		writeJSONError(rw, http.StatusForbidden, peerRecoverMismatchMessage)
		return
	}
	id, err := s.cfg.Service.Bind(req.Nonce, node, req.Tab)
	if err != nil || id == "" {
		s.refuse(rw, "confirm")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]string{"request_id": id, "sign_path": "/sign/" + id})
}
