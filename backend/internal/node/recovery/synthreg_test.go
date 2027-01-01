package recovery_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"skeinworks/shim/internal/node/wauthn"
)

// synthReg is a synthetic platform authenticator making a "none" attestation registration, byte by byte.
type synthReg struct {
	rpID, origin string
	credID       []byte
	pub          ed25519.PublicKey
}

func newSynthReg(tag byte, rpID, origin string) *synthReg {
	priv := ed25519.NewKeyFromSeed(append(make([]byte, 31), tag))
	id := make([]byte, 16)
	for i := range id {
		id[i] = tag
	}
	return &synthReg{rpID: rpID, origin: origin, credID: id, pub: priv.Public().(ed25519.PublicKey)}
}

func (s *synthReg) cose() []byte {
	return wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: s.pub})
}

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }

// make answers navigator.credentials.create for challenge.
func (s *synthReg) make(challenge []byte) (clientDataJSON, attestationObject []byte) {
	clientDataJSON = []byte(fmt.Sprintf("{\"type\":\"webauthn.create\",\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}",
		base64.RawURLEncoding.EncodeToString(challenge), s.origin))
	rp := sha256.Sum256([]byte(s.rpID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, wauthn.FlagUserPresent|wauthn.FlagUserVerified|wauthn.FlagHasAttested, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s.credID)))
	ad = append(ad, l[:]...)
	ad = append(ad, s.credID...)
	ad = append(ad, s.cose()...)
	att := cborHead(5, 3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(ad)...)
	return clientDataJSON, att
}
