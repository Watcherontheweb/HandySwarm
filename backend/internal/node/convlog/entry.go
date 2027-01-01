// Package convlog is the per-conversation log (plan 4.1, 4.9): one append-only log per conversation, holding content
// entries only, replicated only to entitled nodes. This file holds the entry envelope and its hash; store.go holds the
// verify-before-store SQLite log. Nothing here decrypts.
package convlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/canon"
)

// Entry kinds of a conversation log.
const (
	KindEpochCreate  = "epoch.create"
	KindEpochJoin    = "epoch.join"
	KindContent      = "content"
	KindEpochRotate  = "epoch.rotate"
	KindFaultNotice  = "fault.notice"
	KindRewrap       = "rewrap"
	KindTurnRequest  = "turn.request"
	KindTurnConsumed = "turn.consumed"
)

var kinds = map[string]bool{
	KindEpochCreate: true, KindEpochJoin: true, KindContent: true,
	KindEpochRotate: true, KindFaultNotice: true, KindRewrap: true,
	KindTurnRequest: true, KindTurnConsumed: true,
}

// Signer kinds of a conversation log. An epoch signer's ID is the unpadded base64url Ed25519 public key that an
// epoch.join published (plan 4.9: recipient-generated epoch signing keys).
const (
	SignerEpoch   = "epoch"
	SignerNode    = "node"
	SignerSession = "session"
)

// AlgEd25519 names the signature algorithm.
const AlgEd25519 = "ed25519"

// Version is the only entry version this code writes and accepts.
const Version = 1

// hashDomain is the domain prefix of conversation entry hashes; the entry kind is appended to it (plan 3.5: a type
// prefix), so a conversation entry never hashes like an authority entry ("skein-entry-v1:").
const hashDomain = "skein-conv-v1:"

// ErrBadSignature reports a signature that does not verify.
var ErrBadSignature = errors.New("convlog: bad signature")

// Signer names the key holder that signed an entry.
type Signer struct {
	Kind string `json:"kind"` // epoch, node or session
	ID   string `json:"id"`
}

// Signature is one signature over the entry hash. Signatures are not covered by the hash.
type Signature struct {
	Signer Signer `json:"signer"`
	Alg    string `json:"alg"`
	Sig    []byte `json:"sig"`
}

// Entry is the envelope of every conversation log entry.
type Entry struct {
	V              int             `json:"v"`
	Kind           string          `json:"kind"`
	Conversation   string          `json:"conversation"`
	Epoch          string          `json:"epoch"`
	Signer         Signer          `json:"signer"`
	SignerSeq      uint64          `json:"signer_seq"`
	PrevSignerHash string          `json:"prev_signer_hash"`
	Parents        []string        `json:"parents"`
	AuthorityHead  string          `json:"authority_head"` // the authority log head the entry cites
	Body           json.RawMessage `json:"body"`           // ciphertext for content entries
	Signatures     []Signature     `json:"signatures"`
}

// Hash returns the lower case hex entry hash: SHA-256 over "skein-conv-v1:" plus the kind, a zero byte and the
// canonical entry without its signatures. A nil parents list hashes like an empty one.
func Hash(e Entry) (string, error) {
	if e.Parents == nil {
		e.Parents = []string{}
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("convlog: marshal: %w", err)
	}
	sum, err := canon.EntryHash(hashDomain+e.Kind, raw)
	if err != nil {
		return "", fmt.Errorf("convlog: hash: %w", err)
	}
	return hex.EncodeToString(sum[:]), nil
}

// MessageID is the id of a message (plan 2): its entry hash, signatures excluded.
func MessageID(e Entry) (string, error) { return Hash(e) }

func hashBytes(e Entry) ([]byte, error) {
	h, err := Hash(e)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(h)
}

// SignEd25519 signs the raw hash bytes of *e with priv and appends the signature, recorded as made by s. On error e
// is unchanged.
func SignEd25519(e *Entry, s Signer, priv ed25519.PrivateKey) error {
	if e == nil {
		return errors.New("convlog: nil entry")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("convlog: bad ed25519 private key")
	}
	hb, err := hashBytes(*e)
	if err != nil {
		return err
	}
	e.Signatures = append(e.Signatures, Signature{Signer: s, Alg: AlgEd25519, Sig: ed25519.Sign(priv, hb)})
	return nil
}

// VerifyEd25519 checks that sig is an Ed25519 signature by pub over the raw hash bytes of e. Every failure wraps
// ErrBadSignature.
func VerifyEd25519(e Entry, sig Signature, pub ed25519.PublicKey) error {
	if sig.Alg != AlgEd25519 || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	hb, err := hashBytes(e)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, hb, sig.Sig) {
		return ErrBadSignature
	}
	return nil
}
