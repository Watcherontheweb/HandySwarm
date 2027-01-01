// Package contentcrypto holds the content primitives of the encrypted conversation logs (plan 4.9): a committing AEAD
// (XChaCha20-Poly1305 per entry plus a separate key-commitment value the epoch entry publishes), HPKE (RFC 9180) wraps
// of an epoch key to a recipient's content key, and the padding of bodies and wrap slots.
//
// Nothing here logs, reads a clock or starts a goroutine, and no error carries a key, a nonce or a plaintext: every
// refusal is one of the fixed errors below.
package contentcrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the size of an epoch (content) key.
	KeySize = chacha20poly1305.KeySize
	// NonceSize is the XChaCha20-Poly1305 nonce size: large enough for random nonces.
	NonceSize = chacha20poly1305.NonceSizeX
	// Overhead is the authentication tag added to every sealed body.
	Overhead = chacha20poly1305.Overhead
	// CommitmentSize is the size of a key commitment.
	CommitmentSize = sha256.Size

	commitLabel = "skein-key-commit-v1"
)

var (
	// ErrCommitment: the key does not match the published commitment. Checked before any decryption.
	ErrCommitment = errors.New("contentcrypto: key does not match the commitment")
	// ErrOpen: the ciphertext does not open under this key, nonce and associated data.
	ErrOpen = errors.New("contentcrypto: ciphertext does not open")
	// ErrSeal: the AEAD could not be set up.
	ErrSeal = errors.New("contentcrypto: cannot seal")
)

// Commitment is the key-commitment value of key: HMAC-SHA256 keyed with key over "skein-key-commit-v1". The epoch
// entry publishes it; Open refuses a key that does not match it, so one ciphertext cannot be made to open under two
// keys a reader would accept.
func Commitment(key [KeySize]byte) [CommitmentSize]byte {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(commitLabel))
	var c [CommitmentSize]byte
	copy(c[:], m.Sum(nil))
	return c
}

// Seal encrypts plaintext under key with XChaCha20-Poly1305, binding aad. A nonce must never repeat under one key.
func Seal(key [KeySize]byte, nonce [NonceSize]byte, plaintext, aad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, ErrSeal
	}
	return a.Seal(nil, nonce[:], plaintext, aad), nil
}

// Open checks key against the published commitment first, then decrypts ciphertext.
func Open(key [KeySize]byte, commitment [CommitmentSize]byte, nonce [NonceSize]byte, ciphertext, aad []byte) ([]byte, error) {
	c := Commitment(key)
	if !hmac.Equal(c[:], commitment[:]) {
		return nil, ErrCommitment
	}
	a, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, ErrOpen
	}
	pt, err := a.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}
