package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
)

// popLabel starts every proof-of-possession preimage. The version lets a later
// format never collide with this one.
const popLabel = "skein-pop-v1"

// connectPath is the path a websocket connect proves at.
const connectPath = "ws/connect"

// framePathPrefix opens the path of a frame proof; the frame type follows it.
const framePathPrefix = "frame/"

// Refusals of VerifyPoP. Compare with errors.Is.
var (
	ErrPoPKey       = errors.New("session: proof of possession has no key")
	ErrPoPSig       = errors.New("session: proof of possession signature is wrong")
	ErrNonceUnknown = errors.New("session: nonce is not known")
	ErrNonceUsed    = errors.New("session: nonce already used")
	ErrNonceSession = errors.New("session: nonce belongs to another session")
)

// PopRequest is one proof of possession. The signature covers the labelled
// string popLabel | nonce | method | path, so a proof for one request can
// never be replayed as another.
type PoPRequest struct {
	SessionID  string
	SessionPub []byte
	Nonce      string
	Method     string
	Path       string
	Sig        []byte
}

// PopPreimage is the signed bytes of a proof of possession.
func PopPreimage(nonce, method, path string) []byte {
	return []byte(popLabel + "|" + nonce + "|" + method + "|" + path)
}

// PoPSigner signs a proof-of-possession preimage.
type PoPSigner interface {
	SignPoP(preimage []byte) ([]byte, error)
}

// Ed25519PoPSigner signs proofs with an Ed25519 key. Gate 2 wires no device,
// so tests use this or a fake.
type Ed25519PoPSigner struct {
	Priv ed25519.PrivateKey
}

// SignPoP signs the preimage.
func (s Ed25519PoPSigner) SignPoP(preimage []byte) ([]byte, error) {
	if len(s.Priv) == 0 {
		return nil, errors.New("session: signer has no key")
	}
	return ed25519.Sign(s.Priv, preimage), nil
}

// ConnectPoP builds the proof a websocket presents at connect.
func ConnectPoP(sessionID string, pub []byte, signer PoPSigner) (PoPRequest, error) {
	return newPoP(sessionID, pub, "GET", connectPath, signer)
}

// FramePoP builds the proof a websocket presents for a state-changing frame.
// Only the frame helpers live here: no server wiring is in this slice.
func FramePoP(sessionID string, pub []byte, frameType string, signer PoPSigner) (PoPRequest, error) {
	if frameType == "" {
		return PoPRequest{}, errors.New("session: frame proof needs a frame type")
	}
	return newPoP(sessionID, pub, "FRAME", framePathPrefix+frameType, signer)
}

func newPoP(sessionID string, pub []byte, method, path string, signer PoPSigner) (PoPRequest, error) {
	if signer == nil {
		return PoPRequest{}, errors.New("session: no proof signer")
	}
	if len(pub) == 0 {
		return PoPRequest{}, ErrPoPKey
	}
	return PoPRequest{SessionID: sessionID, SessionPub: append([]byte(nil), pub...), Method: method, Path: path}, nil
}

// Sign signs the request's preimage with the injected signer and fills Sig.
func (n *NonceIssuer) Sign(req PoPRequest, signer PoPSigner) (PoPRequest, error) {
	if signer == nil {
		return PoPRequest{}, errors.New("session: no proof signer")
	}
	sig, err := signer.SignPoP(PopPreimage(req.Nonce, req.Method, req.Path))
	if err != nil {
		return PoPRequest{}, err
	}
	req.Sig = sig
	return req, nil
}

type nonceRecord struct {
	sessionID string
	used      bool
}

// NonceIssuer hands out single-use nonces and checks proofs against them.
type NonceIssuer struct {
	mu   sync.Mutex
	live map[string]*nonceRecord
	seq  uint64
	rnd  io.Reader
}

// NewNonceIssuer builds an empty issuer.
func NewNonceIssuer() *NonceIssuer {
	return &NonceIssuer{live: map[string]*nonceRecord{}, rnd: rand.Reader}
}

// IssueNonce returns a fresh single-use nonce bound to a session.
func (n *NonceIssuer) IssueNonce(sessionID string) (string, error) {
	if sessionID == "" {
		return "", errors.New("session: nonce needs a session")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seq++
	buf := make([]byte, 16)
	if _, err := io.ReadFull(n.rnd, buf); err != nil {
		return "", err
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n.seq)
	nonce := hex.EncodeToString(append(b[:], buf...))
	n.live[nonce] = &nonceRecord{sessionID: sessionID}
	return nonce, nil
}

// VerifyPoP checks one proof and spends its nonce. The nonce is spent by the
// first attempt, whether or not the signature checks, so a proof can never be
// replayed and a bad signature cannot be retried against the same nonce.
func (n *NonceIssuer) VerifyPoP(req PoPRequest) error {
	if len(req.SessionPub) == 0 {
		return ErrPoPKey
	}
	if len(req.SessionPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: key is not Ed25519", ErrPoPKey)
	}
	n.mu.Lock()
	rec := n.live[req.Nonce]
	if rec == nil {
		n.mu.Unlock()
		return ErrNonceUnknown
	}
	if rec.used {
		n.mu.Unlock()
		return ErrNonceUsed
	}
	if req.SessionID != "" && rec.sessionID != req.SessionID {
		n.mu.Unlock()
		return ErrNonceSession
	}
	rec.used = true
	n.mu.Unlock()

	if !ed25519.Verify(ed25519.PublicKey(req.SessionPub), PopPreimage(req.Nonce, req.Method, req.Path), req.Sig) {
		return ErrPoPSig
	}
	return nil
}

// PopDigest is the SHA-256 of a preimage, for a log that must not carry a
// signature or a nonce.
func PopDigest(preimage []byte) string {
	h := sha256.Sum256(preimage)
	return hex.EncodeToString(h[:])
}
