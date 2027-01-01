package convlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/contentcrypto"
)

// InnerVersion is the version of the inner plaintext format.
const InnerVersion = 1

// InnerSignerKind names the key holder that makes an inner signature: the
// author's live browser session, never the node and never the epoch key.
const InnerSignerKind = "session"

const innerHashDomain = "skein-conv-inner-v1:"

// Refusals this file adds. Every one has its own negative test.
var (
	ErrInnerSignature     = errors.New("convlog: inner signature does not verify")
	ErrInnerMissing       = errors.New("convlog: entry carries no inner signature")
	ErrNoSessionCert      = errors.New("convlog: no session certificate for the inner author")
	ErrSessionKeyMismatch = fmt.Errorf("%w: inner session key is not the certified one", ErrInnerSignature)
	ErrInnerTamper        = errors.New("convlog: sealed inner content does not open")
)

// Inner is the plaintext a human's browser signs before the node seals it. The
// node encrypts it but cannot sign it: the signature is made with the session
// key of the live browser session, and the session certificate for that key
// comes from the authority projection.
type Inner struct {
	V          int    `json:"v"`
	Author     string `json:"author"`
	SessionPub []byte `json:"session_pub"`
	ClaimedMs  int64  `json:"claimed_ms"`
	Body       []byte `json:"body"`
}

// InnerCert binds a session public key to the principal whose browser holds the
// matching private key.
type InnerCert struct {
	Principal  string `json:"principal"`
	SessionPub []byte `json:"session_pub"`
}

// InnerAuthority is the read-only part of the authority projection this file
// needs: the session certificate of an inner author.
type InnerAuthority interface {
	InnerCert(principal string) (InnerCert, bool)
}

// InnerAuthorityFunc adapts a function to InnerAuthority.
type InnerAuthorityFunc func(principal string) (InnerCert, bool)

// InnerCert looks the session certificate up through fn.
func (f InnerAuthorityFunc) InnerCert(principal string) (InnerCert, bool) { return f(principal) }

// innerSealed is what travels inside the ciphertext: the inner plaintext and
// the author's signature over it.
type innerSealed struct {
	Inner Inner     `json:"inner"`
	Sig   Signature `json:"sig"`
}

// InnerPreimage returns the canonical bytes an inner signature covers.
func InnerPreimage(in Inner) ([]byte, error) {
	if in.V == 0 {
		in.V = InnerVersion
	}
	raw, err := canon.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("convlog: inner preimage: %w", err)
	}
	return raw, nil
}

// InnerHash returns the lower case hex hash of an inner plaintext.
func InnerHash(in Inner) (string, error) {
	raw, err := InnerPreimage(in)
	if err != nil {
		return "", err
	}
	sum, err := canon.EntryHash(innerHashDomain, raw)
	if err != nil {
		return "", fmt.Errorf("convlog: inner hash: %w", err)
	}
	return hex.EncodeToString(sum[:]), nil
}

func innerHashBytes(in Inner) ([]byte, error) {
	h, err := InnerHash(in)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(h)
}

// SignInner signs the inner plaintext with the author's session key. Only a
// live browser session holds that key: a node holding its own node key or the
// epoch key cannot call this for a human.
func SignInner(in Inner, sessionPriv ed25519.PrivateKey) (Signature, error) {
	if len(sessionPriv) != ed25519.PrivateKeySize {
		return Signature{}, errors.New("convlog: bad session private key")
	}
	if in.Author == "" {
		return Signature{}, errors.New("convlog: inner author is empty")
	}
	if len(in.SessionPub) != ed25519.PublicKeySize {
		return Signature{}, errors.New("convlog: inner session public key is the wrong length")
	}
	if in.V == 0 {
		in.V = InnerVersion
	}
	hb, err := innerHashBytes(in)
	if err != nil {
		return Signature{}, err
	}
	return Signature{
		Signer: Signer{Kind: InnerSignerKind, ID: in.Author},
		Alg:    AlgEd25519,
		Sig:    ed25519.Sign(sessionPriv, hb),
	}, nil
}

// VerifyInner checks an inner signature against the session certificate the
// authority projection holds. It refuses an empty signature, a signature not
// recorded as made by the inner author, a certificate for another principal, a
// certificate that binds a different session key, a claimed session key that is
// not the certified one, and any signature that does not verify.
func VerifyInner(in Inner, sig Signature, cert InnerCert) error {
	if in.V == 0 {
		in.V = InnerVersion
	}
	if in.V != InnerVersion {
		return fmt.Errorf("%w: inner version %d", ErrInnerSignature, in.V)
	}
	if len(sig.Sig) == 0 {
		return ErrInnerMissing
	}
	if sig.Alg != AlgEd25519 {
		return fmt.Errorf("%w: algorithm %q is not %s", ErrInnerSignature, sig.Alg, AlgEd25519)
	}
	if sig.Signer.Kind != InnerSignerKind {
		return fmt.Errorf("%w: signed by a %q key, not a session key", ErrInnerSignature, sig.Signer.Kind)
	}
	if in.Author == "" || cert.Principal == "" {
		return fmt.Errorf("%w: inner author or certificate principal is empty", ErrInnerSignature)
	}
	if sig.Signer.ID != in.Author {
		return fmt.Errorf("%w: signature is recorded as made by another author", ErrInnerSignature)
	}
	if cert.Principal != in.Author {
		return fmt.Errorf("%w: certificate is for another principal", ErrInnerSignature)
	}
	if len(cert.SessionPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: certificate session key is the wrong length", ErrInnerSignature)
	}
	if !innerBytesEqual(cert.SessionPub, in.SessionPub) {
		return ErrSessionKeyMismatch
	}
	hb, err := innerHashBytes(in)
	if err != nil {
		return err
	}
	if !ed25519.Verify(cert.SessionPub, hb, sig.Sig) {
		return ErrInnerSignature
	}
	return nil
}

// VerifyInnerFor looks the session certificate up in the authority projection
// and then verifies the inner signature with it.
func VerifyInnerFor(auth InnerAuthority, in Inner, sig Signature) error {
	if auth == nil {
		return errors.New("convlog: no authority projection")
	}
	cert, ok := auth.InnerCert(in.Author)
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoSessionCert, in.Author)
	}
	return VerifyInner(in, sig, cert)
}

// SealInner seals an inner plaintext together with the author's inner
// signature. The signature travels inside the ciphertext, so a node that only
// encrypts never sees a signature it could reuse for another author.
func SealInner(key [contentcrypto.KeySize]byte, nonce [contentcrypto.NonceSize]byte, in Inner, sig Signature, aad []byte) ([]byte, error) {
	if in.V == 0 {
		in.V = InnerVersion
	}
	if len(sig.Sig) == 0 {
		return nil, ErrInnerMissing
	}
	raw, err := canon.Marshal(innerSealed{Inner: in, Sig: sig})
	if err != nil {
		return nil, fmt.Errorf("convlog: seal inner: %w", err)
	}
	ct, err := contentcrypto.Seal(key, nonce, contentcrypto.PadBody(raw), aad)
	if err != nil {
		return nil, fmt.Errorf("convlog: seal inner: %w", err)
	}
	return ct, nil
}

// OpenInner opens sealed inner content and returns the inner plaintext and the
// inner signature it carries. Any failure to open wraps ErrInnerTamper.
func OpenInner(key [contentcrypto.KeySize]byte, commitment [contentcrypto.CommitmentSize]byte, nonce [contentcrypto.NonceSize]byte, ct, aad []byte) (Inner, Signature, error) {
	raw, err := contentcrypto.Open(key, commitment, nonce, ct, aad)
	if err != nil {
		return Inner{}, Signature{}, fmt.Errorf("%w: %v", ErrInnerTamper, err)
	}
	unpadded, err := contentcrypto.UnpadBody(raw)
	if err != nil {
		return Inner{}, Signature{}, fmt.Errorf("%w: %v", ErrInnerTamper, err)
	}
	var s innerSealed
	if err := json.Unmarshal(unpadded, &s); err != nil {
		return Inner{}, Signature{}, fmt.Errorf("%w: %v", ErrInnerTamper, err)
	}
	return s.Inner, s.Sig, nil
}

// SealedContent is one encrypted conversation record: the inner plaintext and
// the author's inner signature are inside the ciphertext, and the envelope is
// signed separately with the epoch signing key.
type SealedContent struct {
	Epoch      uint64 `json:"epoch"`
	Commitment []byte `json:"commitment"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
	AAD        []byte `json:"aad,omitempty"`
}

// SealContent seals an inner plaintext and its inner signature for one epoch
// key.
func SealContent(epoch uint64, key [contentcrypto.KeySize]byte, nonce [contentcrypto.NonceSize]byte, in Inner, sig Signature, aad []byte) (SealedContent, error) {
	ct, err := SealInner(key, nonce, in, sig, aad)
	if err != nil {
		return SealedContent{}, err
	}
	commitment := contentcrypto.Commitment(key)
	return SealedContent{
		Epoch:      epoch,
		Commitment: append([]byte(nil), commitment[:]...),
		Nonce:      append([]byte(nil), nonce[:]...),
		Ciphertext: ct,
		AAD:        append([]byte(nil), aad...),
	}, nil
}

// OpenContent opens sealed content and returns the inner plaintext and the
// inner signature it carries.
func (s SealedContent) OpenContent(key [contentcrypto.KeySize]byte) (Inner, Signature, error) {
	return s.open(key, s.AAD)
}

// OpenContentAs opens sealed content under a different associated data string,
// which must fail: a record cannot be moved to another slot.
func (s SealedContent) OpenContentAs(key [contentcrypto.KeySize]byte, aad []byte) (Inner, Signature, error) {
	return s.open(key, aad)
}

func (s SealedContent) open(key [contentcrypto.KeySize]byte, aad []byte) (Inner, Signature, error) {
	var c [contentcrypto.CommitmentSize]byte
	var n [contentcrypto.NonceSize]byte
	copy(c[:], s.Commitment)
	copy(n[:], s.Nonce)
	return OpenInner(key, c, n, s.Ciphertext, aad)
}

func innerBytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
