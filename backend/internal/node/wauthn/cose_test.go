package wauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"
)

func testECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p-256 key: %v", err)
	}
	return k
}

func testRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return k
}

func testOKPKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return priv
}

func ec2KeyBytes(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	b := MarshalKey(Key{Alg: AlgES256, Pub: pub})
	if b == nil {
		t.Fatal("MarshalKey returned nil for p-256 key")
	}
	return b
}

func TestG2CoseParseEC2(t *testing.T) {
	priv := testECKey(t)
	k, err := ParseKey(ec2KeyBytes(t, &priv.PublicKey))
	if err != nil {
		t.Fatalf("ParseKey = %v, want ok", err)
	}
	if k.Alg != AlgES256 {
		t.Errorf("Alg = %d, want %d", k.Alg, AlgES256)
	}
	pub, ok := k.Pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("Pub = %T, want *ecdsa.PublicKey", k.Pub)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("curve is not P-256")
	}
	if pub.X.Cmp(priv.PublicKey.X) != 0 || pub.Y.Cmp(priv.PublicKey.Y) != 0 {
		t.Errorf("parsed point does not match the source key")
	}
}

func TestG2CoseParseRSA(t *testing.T) {
	priv := testRSAKey(t, 2048)
	b := MarshalKey(Key{Alg: AlgRS256, Pub: &priv.PublicKey})
	if b == nil {
		t.Fatal("MarshalKey returned nil for rsa key")
	}
	k, err := ParseKey(b)
	if err != nil {
		t.Fatalf("ParseKey = %v, want ok", err)
	}
	if k.Alg != AlgRS256 {
		t.Errorf("Alg = %d, want %d", k.Alg, AlgRS256)
	}
	pub, ok := k.Pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Pub = %T, want *rsa.PublicKey", k.Pub)
	}
	if pub.N.Cmp(priv.PublicKey.N) != 0 || pub.E != priv.PublicKey.E {
		t.Errorf("parsed modulus or exponent does not match")
	}
}

func TestG2CoseParseOKP(t *testing.T) {
	priv := testOKPKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	b := MarshalKey(Key{Alg: AlgEdDSA, Pub: pub})
	if b == nil {
		t.Fatal("MarshalKey returned nil for ed25519 key")
	}
	k, err := ParseKey(b)
	if err != nil {
		t.Fatalf("ParseKey = %v, want ok", err)
	}
	if k.Alg != AlgEdDSA {
		t.Errorf("Alg = %d, want %d", k.Alg, AlgEdDSA)
	}
	got, ok := k.Pub.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("Pub = %T, want ed25519.PublicKey", k.Pub)
	}
	if !bytes.Equal(got, pub) {
		t.Errorf("parsed key does not match the source key")
	}
}

func TestG2CoseRoundTripMarshalParse(t *testing.T) {
	ec := testECKey(t)
	rsaKey := testRSAKey(t, 2048)
	okp := testOKPKey(t)
	cases := []Key{
		{Alg: AlgES256, Pub: &ec.PublicKey},
		{Alg: AlgRS256, Pub: &rsaKey.PublicKey},
		{Alg: AlgEdDSA, Pub: okp.Public().(ed25519.PublicKey)},
	}
	for _, in := range cases {
		b := MarshalKey(in)
		if len(b) == 0 {
			t.Fatalf("MarshalKey returned empty output for alg %d", in.Alg)
		}
		out, err := ParseKey(b)
		if err != nil {
			t.Fatalf("ParseKey(MarshalKey(alg %d)) = %v", in.Alg, err)
		}
		if out.Alg != in.Alg {
			t.Errorf("alg round trip = %d, want %d", out.Alg, in.Alg)
		}
		if !bytes.Equal(MarshalKey(out), b) {
			t.Errorf("canonical form is not stable for alg %d", in.Alg)
		}
	}
}

func TestG2CoseVerifyES256(t *testing.T) {
	priv := testECKey(t)
	k, err := ParseKey(ec2KeyBytes(t, &priv.PublicKey))
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sum := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := Verify(k, signed, sig); err != nil {
		t.Fatalf("Verify = %v, want ok", err)
	}
}

func TestG2CoseVerifyRS256(t *testing.T) {
	priv := testRSAKey(t, 2048)
	b := MarshalKey(Key{Alg: AlgRS256, Pub: &priv.PublicKey})
	k, err := ParseKey(b)
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sum := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := Verify(k, signed, sig); err != nil {
		t.Fatalf("Verify = %v, want ok", err)
	}
}

func TestG2CoseVerifyEdDSA(t *testing.T) {
	priv := testOKPKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	k, err := ParseKey(MarshalKey(Key{Alg: AlgEdDSA, Pub: pub}))
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sig := ed25519.Sign(priv, signed)
	if err := Verify(k, signed, sig); err != nil {
		t.Fatalf("Verify = %v, want ok", err)
	}
}

func TestG2CoseVerifyFlippedSignatureByte(t *testing.T) {
	priv := testECKey(t)
	k, err := ParseKey(ec2KeyBytes(t, &priv.PublicKey))
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sum := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	bad := make([]byte, len(sig))
	copy(bad, sig)
	bad[len(bad)/2] ^= 0x01
	if err := Verify(k, signed, bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify with flipped signature = %v, want %v", err, ErrBadSignature)
	}
}

func TestG2CoseVerifyFlippedMessageByte(t *testing.T) {
	priv := testOKPKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	k, err := ParseKey(MarshalKey(Key{Alg: AlgEdDSA, Pub: pub}))
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sig := ed25519.Sign(priv, signed)
	bad := append([]byte(nil), signed...)
	bad[3] ^= 0x01
	if err := Verify(k, bad, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify with flipped message = %v, want %v", err, ErrBadSignature)
	}
}

func TestG2CoseVerifySignatureFromAnotherKey(t *testing.T) {
	a := testECKey(t)
	b := testECKey(t)
	kb, err := ParseKey(ec2KeyBytes(t, &b.PublicKey))
	if err != nil {
		t.Fatalf("ParseKey = %v", err)
	}
	signed := []byte("node-a.example attestation")
	sum := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, a, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := Verify(kb, signed, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify with foreign signature = %v, want %v", err, ErrBadSignature)
	}
}

func TestG2CoseVerifyNeverCrossesAlgorithms(t *testing.T) {
	ec := testECKey(t)
	rsaKey := testRSAKey(t, 2048)
	okp := testOKPKey(t)
	signed := []byte("node-a.example attestation")
	sum := sha256.Sum256(signed)
	ecSig, err := ecdsa.SignASN1(rand.Reader, ec, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	edSig := ed25519.Sign(okp, signed)

	cross := []struct {
		k   Key
		sig []byte
	}{
		{Key{Alg: AlgRS256, Pub: &ec.PublicKey}, rsaSig},
		{Key{Alg: AlgES256, Pub: &rsaKey.PublicKey}, ecSig},
		{Key{Alg: AlgEdDSA, Pub: &ec.PublicKey}, edSig},
		{Key{Alg: AlgES256, Pub: okp.Public().(ed25519.PublicKey)}, ecSig},
	}
	for _, c := range cross {
		if err := Verify(c.k, signed, c.sig); err == nil {
			t.Errorf("Verify(alg %d) = ok, want error", c.k.Alg)
		}
	}
	if err := Verify(Key{Alg: -999, Pub: &ec.PublicKey}, signed, ecSig); !errors.Is(err, ErrUnsupportedAlg) {
		t.Errorf("Verify with unknown alg = %v, want %v", err, ErrUnsupportedAlg)
	}
}

func TestG2CoseRefusesPointNotOnCurve(t *testing.T) {
	x := big.NewInt(2)
	y := big.NewInt(1)
	for i := 0; i < 64 && elliptic.P256().IsOnCurve(x, y); i++ {
		y.Add(y, big.NewInt(1))
	}
	if elliptic.P256().IsOnCurve(x, y) {
		t.Fatal("could not build an off curve point")
	}
	out := encMapHead(nil, 5)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	out = encInt(out, labelCrv)
	out = encInt(out, CurveP256)
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(x, 32))
	out = encInt(out, labelY)
	out = encBytes(out, leftPad(y, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(off curve point) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesRSA1024(t *testing.T) {
	priv := testRSAKey(t, 1024)
	if b := MarshalKey(Key{Alg: AlgRS256, Pub: &priv.PublicKey}); b != nil {
		t.Fatalf("MarshalKey accepted a 1024 bit modulus")
	}
	out := encMapHead(nil, 4)
	out = encInt(out, labelKty)
	out = encInt(out, KtyRSA)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgRS256)
	out = encInt(out, labelN)
	out = encBytes(out, priv.PublicKey.N.Bytes())
	out = encInt(out, labelE)
	out = encBytes(out, big.NewInt(65537).Bytes())
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(1024 bit rsa) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesEC2WithEdDSAAlg(t *testing.T) {
	priv := testECKey(t)
	out := encMapHead(nil, 5)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgEdDSA)
	out = encInt(out, labelCrv)
	out = encInt(out, CurveP256)
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(priv.PublicKey.X, 32))
	out = encInt(out, labelY)
	out = encBytes(out, leftPad(priv.PublicKey.Y, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(ec2 with alg -8) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesUnknownKty(t *testing.T) {
	for _, kty := range []int64{0, 4, 99, -1} {
		out := encMapHead(nil, 2)
		out = encInt(out, labelKty)
		out = encInt(out, kty)
		out = encInt(out, labelAlg)
		out = encInt(out, AlgES256)
		if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
			t.Fatalf("ParseKey(kty %d) = %v, want %v", kty, err, ErrUnsupportedKey)
		}
	}
}

func TestG2CoseRefusesMissingParams(t *testing.T) {
	priv := testECKey(t)
	out := encMapHead(nil, 4)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	out = encInt(out, labelCrv)
	out = encInt(out, CurveP256)
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(priv.PublicKey.X, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(ec2 without y) = %v, want %v", err, ErrUnsupportedKey)
	}
	out = encMapHead(nil, 1)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(without alg) = %v, want %v", err, ErrUnsupportedKey)
	}
	out = encMapHead(nil, 1)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(without kty) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesWrongCurve(t *testing.T) {
	priv := testECKey(t)
	out := encMapHead(nil, 5)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	out = encInt(out, labelCrv)
	out = encInt(out, 2)
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(priv.PublicKey.X, 32))
	out = encInt(out, labelY)
	out = encBytes(out, leftPad(priv.PublicKey.Y, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(p-384 crv) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesShortCoordinates(t *testing.T) {
	priv := testECKey(t)
	out := encMapHead(nil, 5)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	out = encInt(out, labelCrv)
	out = encInt(out, CurveP256)
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(priv.PublicKey.X, 31))
	out = encInt(out, labelY)
	out = encBytes(out, leftPad(priv.PublicKey.Y, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(31 byte x) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesBadExponent(t *testing.T) {
	priv := testRSAKey(t, 2048)
	nb := priv.PublicKey.N.Bytes()
	for _, e := range []int64{1, 2, 65538} {
		out := encMapHead(nil, 4)
		out = encInt(out, labelKty)
		out = encInt(out, KtyRSA)
		out = encInt(out, labelAlg)
		out = encInt(out, AlgRS256)
		out = encInt(out, labelN)
		out = encBytes(out, nb)
		out = encInt(out, labelE)
		out = encBytes(out, big.NewInt(e).Bytes())
		if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
			t.Fatalf("ParseKey(e %d) = %v, want %v", e, err, ErrUnsupportedKey)
		}
	}
}

func TestG2CoseRefusesNonMapInput(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x01},
		{0x82, 0x01, 0x02},
		{0x63, 'k', 'e', 'y'},
		{0x41, 0x01},
	}
	for _, in := range cases {
		if _, err := ParseKey(in); !errors.Is(err, ErrUnsupportedKey) {
			t.Fatalf("ParseKey(%x) = %v, want %v", in, err, ErrUnsupportedKey)
		}
	}
}

func TestG2CoseRefusesMalformedCBORKey(t *testing.T) {
	if _, err := ParseKey([]byte{0xa2, 0x01, 0x01, 0x01, 0x02}); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(duplicate keys) = %v, want %v", err, ErrUnsupportedKey)
	}
	if _, err := ParseKey([]byte{0xbf, 0x01, 0x02, 0xff}); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(indefinite map) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseRefusesWrongParamTypes(t *testing.T) {
	priv := testECKey(t)
	out := encMapHead(nil, 5)
	out = encInt(out, labelKty)
	out = encInt(out, KtyEC2)
	out = encInt(out, labelAlg)
	out = encInt(out, AlgES256)
	out = encInt(out, labelCrv)
	out = encText(out, "P-256")
	out = encInt(out, labelX)
	out = encBytes(out, leftPad(priv.PublicKey.X, 32))
	out = encInt(out, labelY)
	out = encBytes(out, leftPad(priv.PublicKey.Y, 32))
	if _, err := ParseKey(out); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("ParseKey(text crv) = %v, want %v", err, ErrUnsupportedKey)
	}
}

func TestG2CoseMarshalKeyUnsupported(t *testing.T) {
	if b := MarshalKey(Key{Alg: AlgES256, Pub: nil}); b != nil {
		t.Errorf("MarshalKey(nil pub) = %x, want nil", b)
	}
	if b := MarshalKey(Key{Alg: -1, Pub: "node-a"}); b != nil {
		t.Errorf("MarshalKey(unsupported) = %x, want nil", b)
	}
	if b := MarshalKey(Key{Alg: AlgEdDSA, Pub: ed25519.PublicKey{1, 2, 3}}); b != nil {
		t.Errorf("MarshalKey(short ed25519) = %x, want nil", b)
	}
}
