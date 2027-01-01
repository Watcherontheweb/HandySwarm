// Package peerrecover holds the code-derived key material of peer recovery
// (G3-35, plan 4.6): the recovery onboarding code (256 bits, single use) is
// turned into an Ed25519 key pair with a domain-separated HKDF-SHA256 label,
// so the offer can carry the public key and the code hash, the target's
// registration is signed with the private key, and nobody but the target ever
// sees the code. Nothing here reads a clock; randomness only comes from the
// reader a caller passes to NewCode.
package peerrecover

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"skeinworks/shim/internal/node/readback"
)

// Label is the HKDF label of the code key. No other use of the code shares it.
const Label = "skein-peer-recovery-v1"

// CodeBytes is the length of a recovery code: 256 bits.
const CodeBytes = 32

// ErrShortCode refuses a code that is not 256 bits.
var ErrShortCode = errors.New("peerrecover: a recovery code is 256 bits")

// NewCode draws a fresh 256-bit recovery code from r (crypto/rand when nil).
func NewCode(r io.Reader) ([]byte, error) {
	if r == nil {
		r = rand.Reader
	}
	code := make([]byte, CodeBytes)
	if _, err := io.ReadFull(r, code); err != nil {
		return nil, ErrShortCode
	}
	return code, nil
}

// info binds the key to the household and the recovery id.
func info(household, recoveryID string) string {
	return Label + "\x00" + household + "\x00" + recoveryID
}

// CodeKey derives the Ed25519 key of a recovery code, bound to the household
// and the recovery id: HKDF-SHA256 with the code as secret, no salt and the
// label, household and recovery id (each separated by a zero byte) as info,
// giving the 32-byte seed. It returns nil for a code that is not 256 bits.
func CodeKey(code []byte, household, recoveryID string) ed25519.PrivateKey {
	if len(code) != CodeBytes {
		return nil
	}
	seed, err := hkdf.Key(sha256.New, code, nil, info(household, recoveryID), ed25519.SeedSize)
	if err != nil {
		return nil
	}
	return ed25519.NewKeyFromSeed(seed)
}

// CodePub is the public half of CodeKey, or nil for a bad code.
func CodePub(code []byte, household, recoveryID string) ed25519.PublicKey {
	k := CodeKey(code, household, recoveryID)
	if k == nil {
		return nil
	}
	return k.Public().(ed25519.PublicKey)
}

// CodeHash is the SHA-256 of the code as lower case hex, as onboard hashes its
// codes.
func CodeHash(code []byte) string {
	sum := sha256.Sum256(code)
	return hex.EncodeToString(sum[:])
}

// ReadBack is the eight-character read-back code of a public key that the
// recoverer types to bind the target's ceremony (internal/node/readback).
func ReadBack(pub []byte) string { return readback.Code8(pub) }
