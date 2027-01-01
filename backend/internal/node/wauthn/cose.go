package wauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
)

// COSE key type values (RFC 8152 section 14).
const (
	KtyOKP = 1
	KtyEC2 = 2
	KtyRSA = 3
)

// COSE algorithm values used by the attestation path.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// COSE curve values used by the attestation path.
const (
	CurveP256    = 1
	CurveEd25519 = 6
)

// COSE key parameter labels.
const (
	labelKty = 1
	labelAlg = 3
	labelCrv = -1
	labelX   = -2
	labelY   = -3
	labelN   = -1
	labelE   = -2
)

// minRSAKeyBits is the smallest accepted RSA modulus size.
const minRSAKeyBits = 2048

// Errors reported by the COSE key parser and the signature verifier.
var (
	// ErrUnsupportedKey reports a COSE key outside the accepted set.
	ErrUnsupportedKey = errors.New("wauthn: unsupported cose key")
	// ErrUnsupportedAlg reports a key whose algorithm is not implemented.
	ErrUnsupportedAlg = errors.New("wauthn: unsupported cose algorithm")
	// ErrBadSignature reports a signature that does not verify.
	ErrBadSignature = errors.New("wauthn: signature verification failed")
)

// Key is a parsed COSE public key together with the algorithm it is bound to.
type Key struct {
	Alg int
	Pub crypto.PublicKey
}

// ParseKey parses a COSE key. Only EC2 with ES256 on P-256, RSA with RS256 and
// a modulus of at least 2048 bits, and OKP with EdDSA on Ed25519 are accepted.
// Everything else yields ErrUnsupportedKey.
func ParseKey(b []byte) (Key, error) {
	v, err := DecodeAll(b)
	if err != nil {
		return Key{}, ErrUnsupportedKey
	}
	m, ok := v.(map[any]any)
	if !ok {
		return Key{}, ErrUnsupportedKey
	}
	kty, ok := intParam(m, labelKty)
	if !ok {
		return Key{}, ErrUnsupportedKey
	}
	alg, ok := intParam(m, labelAlg)
	if !ok {
		return Key{}, ErrUnsupportedKey
	}
	switch kty {
	case KtyEC2:
		return parseEC2(m, alg)
	case KtyRSA:
		return parseRSA(m, alg)
	case KtyOKP:
		return parseOKP(m, alg)
	default:
		return Key{}, ErrUnsupportedKey
	}
}

func parseEC2(m map[any]any, alg int64) (Key, error) {
	if alg != AlgES256 {
		return Key{}, ErrUnsupportedKey
	}
	crv, ok := intParam(m, labelCrv)
	if !ok || crv != CurveP256 {
		return Key{}, ErrUnsupportedKey
	}
	x, ok := bytesParam(m, labelX)
	if !ok || len(x) != 32 {
		return Key{}, ErrUnsupportedKey
	}
	y, ok := bytesParam(m, labelY)
	if !ok || len(y) != 32 {
		return Key{}, ErrUnsupportedKey
	}
	xi, yi := new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)
	if !elliptic.P256().IsOnCurve(xi, yi) {
		return Key{}, ErrUnsupportedKey
	}
	return Key{Alg: AlgES256, Pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: xi, Y: yi}}, nil
}

func parseRSA(m map[any]any, alg int64) (Key, error) {
	if alg != AlgRS256 {
		return Key{}, ErrUnsupportedKey
	}
	nb, ok := bytesParam(m, labelN)
	if !ok || len(nb) == 0 {
		return Key{}, ErrUnsupportedKey
	}
	n := new(big.Int).SetBytes(nb)
	if n.BitLen() < minRSAKeyBits {
		return Key{}, ErrUnsupportedKey
	}
	eb, ok := bytesParam(m, labelE)
	if !ok || len(eb) == 0 || len(eb) > 8 {
		return Key{}, ErrUnsupportedKey
	}
	e := new(big.Int).SetBytes(eb)
	if !e.IsUint64() {
		return Key{}, ErrUnsupportedKey
	}
	eu := e.Uint64()
	if eu < 3 || eu%2 == 0 {
		return Key{}, ErrUnsupportedKey
	}
	return Key{Alg: AlgRS256, Pub: &rsa.PublicKey{N: n, E: int(eu)}}, nil
}

func parseOKP(m map[any]any, alg int64) (Key, error) {
	if alg != AlgEdDSA {
		return Key{}, ErrUnsupportedKey
	}
	crv, ok := intParam(m, labelCrv)
	if !ok || crv != CurveEd25519 {
		return Key{}, ErrUnsupportedKey
	}
	x, ok := bytesParam(m, labelX)
	if !ok || len(x) != ed25519.PublicKeySize {
		return Key{}, ErrUnsupportedKey
	}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, x)
	return Key{Alg: AlgEdDSA, Pub: pub}, nil
}

// Verify checks sig over signed with the public key in k. The algorithm stored
// in k decides how the signature is checked, so a key never verifies under
// another algorithm.
func Verify(k Key, signed, sig []byte) error {
	switch k.Alg {
	case AlgES256:
		pub, ok := k.Pub.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve == nil || pub.Curve != elliptic.P256() {
			return ErrUnsupportedKey
		}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return ErrUnsupportedKey
		}
		sum := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return ErrBadSignature
		}
		return nil
	case AlgRS256:
		pub, ok := k.Pub.(*rsa.PublicKey)
		if !ok || pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.N.BitLen() < minRSAKeyBits || pub.E < 3 {
			return ErrUnsupportedKey
		}
		sum := sha256.Sum256(signed)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return ErrBadSignature
		}
		return nil
	case AlgEdDSA:
		pub, ok := k.Pub.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return ErrUnsupportedKey
		}
		if !ed25519.Verify(pub, signed, sig) {
			return ErrBadSignature
		}
		return nil
	default:
		return ErrUnsupportedAlg
	}
}

// MarshalKey writes the canonical COSE form of k. Keys that are not one of the
// three supported shapes marshal to nil.
func MarshalKey(k Key) []byte {
	switch pub := k.Pub.(type) {
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
			return nil
		}
		if pub.X.Sign() <= 0 || pub.Y.Sign() <= 0 || pub.X.BitLen() > 256 || pub.Y.BitLen() > 256 {
			return nil
		}
		out := encMapHead(nil, 5)
		out = encInt(out, labelKty)
		out = encInt(out, KtyEC2)
		out = encInt(out, labelAlg)
		out = encInt(out, AlgES256)
		out = encInt(out, labelCrv)
		out = encInt(out, CurveP256)
		out = encInt(out, labelX)
		out = encBytes(out, leftPad(pub.X, 32))
		out = encInt(out, labelY)
		out = encBytes(out, leftPad(pub.Y, 32))
		return out
	case *rsa.PublicKey:
		if pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.E < 3 {
			return nil
		}
		nb := pub.N.Bytes()
		if len(nb) == 0 || len(nb)*8 < minRSAKeyBits {
			return nil
		}
		eb := big.NewInt(int64(pub.E)).Bytes()
		out := encMapHead(nil, 4)
		out = encInt(out, labelKty)
		out = encInt(out, KtyRSA)
		out = encInt(out, labelAlg)
		out = encInt(out, AlgRS256)
		out = encInt(out, labelN)
		out = encBytes(out, nb)
		out = encInt(out, labelE)
		out = encBytes(out, eb)
		return out
	case ed25519.PublicKey:
		if len(pub) != ed25519.PublicKeySize {
			return nil
		}
		out := encMapHead(nil, 4)
		out = encInt(out, labelKty)
		out = encInt(out, KtyOKP)
		out = encInt(out, labelAlg)
		out = encInt(out, AlgEdDSA)
		out = encInt(out, labelCrv)
		out = encInt(out, CurveEd25519)
		out = encInt(out, labelX)
		out = encBytes(out, pub)
		return out
	default:
		return nil
	}
}

func intParam(m map[any]any, label int64) (int64, bool) {
	v, ok := m[label]
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	if !ok {
		return 0, false
	}
	return n, true
}

func bytesParam(m map[any]any, label int64) ([]byte, bool) {
	v, ok := m[label]
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, false
	}
	return b, true
}

func leftPad(n *big.Int, size int) []byte {
	b := n.Bytes()
	if len(b) >= size {
		out := make([]byte, size)
		copy(out, b[len(b)-size:])
		return out
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}
