package contentcrypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
)

// Wraps (plan 4.9): an epoch key wrapped to a recipient's content key with HPKE (RFC 9180), suite DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, in base mode. A wrap is a format version byte followed by the HPKE
// output (encapsulated key, then the sealed epoch key). The version and a domain label are bound into the HPKE info.
// Every wrap has the same length, and so does a dummy wrap.
const (
	// WrapVersion is the first byte of every wrap.
	WrapVersion byte = 1
	// WrapSize is the length of every wrap: version, encapsulated key (32), sealed key (32) and tag (16).
	WrapSize = 1 + 32 + KeySize + 16
	// ContentKeySize is the size of a recipient's X25519 content key, public or private.
	ContentKeySize = 32

	wrapLabel  = "skein-wrap-v1:"
	dummyLabel = "skein-wrap-dummy"
)

var (
	// ErrBadPublicKey: the recipient public key is not an X25519 content key.
	ErrBadPublicKey = errors.New("contentcrypto: recipient public key is not valid")
	// ErrBadPrivateKey: the private key is not an X25519 content key.
	ErrBadPrivateKey = errors.New("contentcrypto: private key is not valid")
	// ErrWrapVersion: the wrap has a format version this code does not know.
	ErrWrapVersion = errors.New("contentcrypto: unknown wrap version")
	// ErrWrapFormat: the wrap has the wrong length.
	ErrWrapFormat = errors.New("contentcrypto: wrap is malformed")
	// ErrUnwrap: the wrap does not open for this key and info (including every dummy wrap).
	ErrUnwrap = errors.New("contentcrypto: wrap does not open")
	// ErrWrap: the wrap could not be made.
	ErrWrap = errors.New("contentcrypto: cannot wrap")
)

func suite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
}

func wrapInfo(info []byte) []byte {
	return append([]byte(wrapLabel), info...)
}

// Wrap wraps key to the recipient's X25519 public content key. info binds the wrap to its context (for instance the
// conversation and epoch); Unwrap needs the same info.
func Wrap(recipientPub []byte, key [KeySize]byte, info []byte) ([]byte, error) {
	kem, kdf, aead := suite()
	if len(recipientPub) != ContentKeySize {
		return nil, ErrBadPublicKey
	}
	pk, err := kem.NewPublicKey(recipientPub)
	if err != nil {
		return nil, ErrBadPublicKey
	}
	ct, err := hpke.Seal(pk, kdf, aead, wrapInfo(info), key[:])
	if err != nil || len(ct) != WrapSize-1 {
		return nil, ErrWrap
	}
	return append([]byte{WrapVersion}, ct...), nil
}

// Unwrap opens a wrap with the recipient's X25519 private content key.
func Unwrap(priv, wrapped, info []byte) ([KeySize]byte, error) {
	var key [KeySize]byte
	kem, kdf, aead := suite()
	if len(priv) != ContentKeySize {
		return key, ErrBadPrivateKey
	}
	sk, err := kem.NewPrivateKey(priv)
	if err != nil {
		return key, ErrBadPrivateKey
	}
	if len(wrapped) == 0 {
		return key, ErrWrapFormat
	}
	if wrapped[0] != WrapVersion {
		return key, ErrWrapVersion
	}
	if len(wrapped) != WrapSize {
		return key, ErrWrapFormat
	}
	pt, err := hpke.Open(sk, kdf, aead, wrapInfo(info), wrapped[1:])
	if err != nil || len(pt) != KeySize {
		return key, ErrUnwrap
	}
	copy(key[:], pt)
	clear(pt)
	return key, nil
}

// DummyWrap returns a wrap that opens for nobody and cannot be told from a real one by its length or version: a random
// key wrapped to a fresh key pair that is thrown away.
func DummyWrap() ([]byte, error) {
	kem, _, _ := suite()
	sk, err := kem.GenerateKey()
	if err != nil {
		return nil, ErrWrap
	}
	var key [KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, ErrWrap
	}
	w, err := Wrap(sk.PublicKey().Bytes(), key, []byte(dummyLabel))
	clear(key[:])
	return w, err
}
