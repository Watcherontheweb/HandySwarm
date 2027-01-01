package wauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
)

// The synthetic authenticator: it builds clientDataJSON, authenticator data and attestation objects byte by byte,
// with its own CBOR writing, and signs with a real ES256, RS256 or EdDSA key. It shares nothing with the code under
// test except the COSE key marshaller, which has its own round-trip tests.

const (
	synthRP     = "node-a.example"
	synthOrigin = "https://node-a.example"
)

func synthConfig() Config { return Config{RPID: synthRP, Origins: []string{synthOrigin}} }

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func sharedRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

type synthAuth struct {
	alg    int
	priv   any
	credID []byte
	be, bs bool
}

func newSynth(t *testing.T, alg int, be, bs bool) *synthAuth {
	t.Helper()
	s := &synthAuth{alg: alg, be: be, bs: bs}
	switch alg {
	case AlgES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.priv = k
	case AlgRS256:
		s.priv = sharedRSA(t)
	case AlgEdDSA:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.priv = k
	default:
		t.Fatalf("synthetic authenticator has no key type for alg %d", alg)
	}
	s.credID = make([]byte, 32)
	if _, err := rand.Read(s.credID); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *synthAuth) pub() any {
	switch k := s.priv.(type) {
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case *rsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	}
	return nil
}

func (s *synthAuth) coseKey(t *testing.T) []byte {
	t.Helper()
	b := MarshalKey(Key{Alg: s.alg, Pub: s.pub()})
	if b == nil {
		t.Fatalf("cannot marshal the synthetic key for alg %d", s.alg)
	}
	return b
}

func (s *synthAuth) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	switch k := s.priv.(type) {
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case *rsa.PrivateKey:
		sum := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, 5, sum[:]) // crypto.SHA256 == 5
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg)
	}
	t.Fatal("no signer")
	return nil
}

func (s *synthAuth) baseFlags() byte {
	f := FlagUserPresent | FlagUserVerified
	if s.be {
		f |= FlagBackupEligible
	}
	if s.bs {
		f |= FlagBackedUp
	}
	return f
}

func clientDataJSON(typ string, challenge []byte, origin string) []byte {
	return []byte(fmt.Sprintf("{\"type\":%q,\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}",
		typ, base64.RawURLEncoding.EncodeToString(challenge), origin))
}

func authDataPrefix(rp string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rp))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], count)
	return append(out, c[:]...)
}

// regParts is everything a registration is made of; tests change a field and call build to get one broken thing.
type regParts struct {
	Type    string
	Origin  string
	RP      string
	Flags   byte
	Count   uint32
	AAGUID  [16]byte
	CredID  []byte
	Key     []byte
	Ext     []byte // appended after the key
	Fmt     string
	AttStmt []byte // raw CBOR for attStmt
	Extra   bool   // add a fourth top-level member
	Trail   []byte // bytes after the attestation object
	Chal    []byte
}

func (s *synthAuth) reg(t *testing.T, chal []byte) regParts {
	t.Helper()
	var aaguid [16]byte
	copy(aaguid[:], []byte("synthetic-aaguid"))
	return regParts{
		Type: TypeCreate, Origin: synthOrigin, RP: synthRP,
		Flags: s.baseFlags() | FlagHasAttested, Count: 0, AAGUID: aaguid,
		CredID: s.credID, Key: s.coseKey(t), Fmt: "none", AttStmt: encMapHead(nil, 0), Chal: chal,
	}
}

func (p regParts) authData() []byte {
	out := authDataPrefix(p.RP, p.Flags, p.Count)
	out = append(out, p.AAGUID[:]...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(p.CredID)))
	out = append(out, l[:]...)
	out = append(out, p.CredID...)
	out = append(out, p.Key...)
	return append(out, p.Ext...)
}

func (p regParts) build() (clientData, attestation []byte) {
	n := 3
	if p.Extra {
		n = 4
	}
	att := encMapHead(nil, n)
	att = encText(att, "fmt")
	att = encText(att, p.Fmt)
	att = encText(att, "attStmt")
	att = append(att, p.AttStmt...)
	att = encText(att, "authData")
	att = encBytes(att, p.authData())
	if p.Extra {
		att = encText(att, "extra")
		att = encText(att, "x")
	}
	att = append(att, p.Trail...)
	return clientDataJSON(p.Type, p.Chal, p.Origin), att
}

func (p regParts) input() RegistrationInput {
	cd, att := p.build()
	return RegistrationInput{ClientDataJSON: cd, AttestationObject: att, ExpectedChallenge: p.Chal}
}

// asrtParts is everything an assertion is made of.
type asrtParts struct {
	Type   string
	Origin string
	RP     string
	Flags  byte
	Count  uint32
	Chal   []byte
	signer *synthAuth
	t      *testing.T
}

func (s *synthAuth) asrt(t *testing.T, chal []byte) asrtParts {
	return asrtParts{Type: TypeGet, Origin: synthOrigin, RP: synthRP, Flags: s.baseFlags(), Count: 1, Chal: chal, signer: s, t: t}
}

func (p asrtParts) input() AssertionInput {
	cd := clientDataJSON(p.Type, p.Chal, p.Origin)
	ad := authDataPrefix(p.RP, p.Flags, p.Count)
	h := sha256.Sum256(cd)
	sig := p.signer.sign(p.t, append(append([]byte{}, ad...), h[:]...))
	return AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig, ExpectedChallenge: p.Chal}
}
