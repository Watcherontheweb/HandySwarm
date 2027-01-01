// Package entry defines the log entry envelope shared by every Gate 2 entry
// kind: its canonical hash, Ed25519 signing and verification, and the
// per-signer chain and duplicate rules. It is pure code with no storage.
package entry

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/canon"
)

// Signer kinds.
const (
	SignerCredential = "credential"
	SignerSession    = "session"
	SignerNode       = "node"
	SignerSheet      = "sheet"
)

// AlgEd25519 names the signature algorithm used by SignEd25519.
const AlgEd25519 = "ed25519"

// hashDomain is the domain prefix for entry hashes; the entry kind is
// appended to it.
const hashDomain = "skein-entry-v1:"

// ErrBadSignature reports a signature that does not verify.
var ErrBadSignature = errors.New("entry: bad signature")

// Signer names the key holder that authored an entry or a signature.
type Signer struct {
	Kind string `json:"kind"` // credential, session, node or sheet
	ID   string `json:"id"`
}

// Admission is the node admission block. The author signs it: it is covered by
// the entry hash.
type Admission struct {
	Node          string   `json:"node"`
	Parents       []string `json:"parents"`
	CheckpointSeq uint64   `json:"checkpoint_seq"`
	Nonce         string   `json:"nonce"`
}

// Signature is one signature over an entry hash. Signatures are not covered by
// the hash.
type Signature struct {
	Signer Signer          `json:"signer"`
	Alg    string          `json:"alg"`
	Sig    []byte          `json:"sig"`
	Client json.RawMessage `json:"client,omitempty"` // node-countersigned client record, may be empty
}

// Entry is the envelope every log entry kind uses.
type Entry struct {
	V              int             `json:"v"`
	Kind           string          `json:"kind"`
	Household      string          `json:"household"`
	Signer         Signer          `json:"signer"`
	SignerSeq      uint64          `json:"signer_seq"`
	PrevSignerHash string          `json:"prev_signer_hash"`
	Parents        []string        `json:"parents"`
	Body           json.RawMessage `json:"body"`
	Admission      *Admission      `json:"admission"`
	Signatures     []Signature     `json:"signatures"`
}

// AssertionVerifier checks a signature that this package cannot check itself,
// such as a passkey assertion. Callers inject an implementation. hash is the
// hex entry hash returned by Hash.
type AssertionVerifier interface {
	VerifyEntrySignature(e Entry, hash string, s Signature) error
}

// Hash returns the lower case hex entry hash: the canonical entry bytes under
// the domain "skein-entry-v1:" plus the entry kind. The admission block is
// covered; the signatures are not. A nil parents list hashes like an empty one.
func Hash(e Entry) (string, error) {
	if e.Parents == nil {
		e.Parents = []string{}
	}
	if e.Admission != nil {
		a := *e.Admission
		if a.Parents == nil {
			a.Parents = []string{}
		}
		e.Admission = &a
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("entry: marshal: %w", err)
	}
	sum, err := canon.EntryHash(hashDomain+e.Kind, raw)
	if err != nil {
		return "", fmt.Errorf("entry: hash: %w", err)
	}
	return hex.EncodeToString(sum[:]), nil
}

// hashBytes returns the raw hash bytes that signatures cover.
func hashBytes(e Entry) ([]byte, error) {
	h, err := Hash(e)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(h)
}

// SignEd25519 signs the raw hash bytes of *e with priv and appends the
// signature, recorded as made by s. On error e is unchanged.
func SignEd25519(e *Entry, s Signer, priv ed25519.PrivateKey) error {
	if e == nil {
		return errors.New("entry: nil entry")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("entry: bad ed25519 private key")
	}
	hb, err := hashBytes(*e)
	if err != nil {
		return err
	}
	sig := Signature{Signer: s, Alg: AlgEd25519, Sig: ed25519.Sign(priv, hb)}
	e.Signatures = append(e.Signatures, sig)
	return nil
}

// VerifyEd25519 checks that sig is a valid Ed25519 signature by pub over the
// raw hash bytes of e. Any failure to verify wraps ErrBadSignature.
func VerifyEd25519(e Entry, sig Signature, pub ed25519.PublicKey) error {
	if sig.Alg != AlgEd25519 {
		return fmt.Errorf("%w: algorithm %q is not %s", ErrBadSignature, sig.Alg, AlgEd25519)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad public key length", ErrBadSignature)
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
