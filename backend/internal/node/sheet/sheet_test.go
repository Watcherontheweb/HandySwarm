package sheet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func newTestSeed(t *testing.T, pattern byte) *Seed {
	t.Helper()
	b := make([]byte, seedLen)
	for i := range b {
		b[i] = pattern + byte(i)
	}
	s, err := NewSeed(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	return s
}

func TestG2Sheet_NewSeedReads32(t *testing.T) {
	b := make([]byte, seedLen)
	for i := range b {
		b[i] = byte(i + 1)
	}
	s, err := NewSeed(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	s.Use(func(got []byte) {
		if !bytes.Equal(got, b) {
			t.Fatalf("seed bytes mismatch")
		}
	})
}

func TestG2Sheet_NewSeedShortReader(t *testing.T) {
	if _, err := NewSeed(bytes.NewReader(make([]byte, seedLen-1))); err == nil {
		t.Fatalf("expected error for short reader")
	}
}

func TestG2Sheet_NewSeedNilReader(t *testing.T) {
	if _, err := NewSeed(nil); err == nil {
		t.Fatalf("expected error for nil reader")
	}
}

func TestG2Sheet_DeriveDeterministic(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k1, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !bytes.Equal(k1.SignPriv, k2.SignPriv) {
		t.Fatalf("sign private keys differ")
	}
	if !bytes.Equal(k1.SignPub, k2.SignPub) {
		t.Fatalf("sign public keys differ")
	}
	if !bytes.Equal(k1.X25519.Bytes(), k2.X25519.Bytes()) {
		t.Fatalf("x25519 private keys differ")
	}
	if !bytes.Equal(k1.Recipient, k2.Recipient) {
		t.Fatalf("recipients differ")
	}
}

func TestG2Sheet_DeriveDifferentGeneration(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k1, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s, "household-1", 2)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(k1.SignPriv, k2.SignPriv) {
		t.Fatalf("generation change did not change sign key")
	}
	if bytes.Equal(k1.Recipient, k2.Recipient) {
		t.Fatalf("generation change did not change recipient")
	}
}

func TestG2Sheet_DeriveDifferentHousehold(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k1, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s, "household-2", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(k1.SignPriv, k2.SignPriv) {
		t.Fatalf("household change did not change sign key")
	}
	if bytes.Equal(k1.Recipient, k2.Recipient) {
		t.Fatalf("household change did not change recipient")
	}
}

func TestG2Sheet_DeriveDifferentSeed(t *testing.T) {
	s1 := newTestSeed(t, 0x10)
	s2 := newTestSeed(t, 0x80)
	k1, err := Derive(s1, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s2, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(k1.SignPriv, k2.SignPriv) {
		t.Fatalf("seed change did not change sign key")
	}
	if bytes.Equal(k1.Recipient, k2.Recipient) {
		t.Fatalf("seed change did not change recipient")
	}
}

func TestG2Sheet_DeriveNilSeed(t *testing.T) {
	if _, err := Derive(nil, "household-1", 1); err == nil {
		t.Fatalf("expected error for nil seed")
	}
}

func TestG2Sheet_SignVerify(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	msg := []byte("synthetic sheet message")
	sig := ed25519.Sign(k.SignPriv, msg)
	if !ed25519.Verify(k.SignPub, msg, sig) {
		t.Fatalf("signature did not verify")
	}
	if ed25519.Verify(k.SignPub, []byte("other message"), sig) {
		t.Fatalf("signature verified for wrong message")
	}
}

func TestG2Sheet_WrapRoundTrip(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	plaintext := []byte("synthetic secret content")
	wrapped, err := WrapTo(k.Recipient, plaintext)
	if err != nil {
		t.Fatalf("WrapTo: %v", err)
	}
	if len(wrapped) < 1+32+12 {
		t.Fatalf("wrapped output too short")
	}
	if wrapped[0] != 0x01 {
		t.Fatalf("unexpected wrap version byte")
	}
	got, err := Unwrap(k.X25519, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip mismatch")
	}
}

func TestG2Sheet_WrapWrongKey(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k1, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s, "household-2", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	wrapped, err := WrapTo(k1.Recipient, []byte("synthetic secret"))
	if err != nil {
		t.Fatalf("WrapTo: %v", err)
	}
	if _, err := Unwrap(k2.X25519, wrapped); err == nil {
		t.Fatalf("expected unwrap with wrong key to fail")
	}
}

func TestG2Sheet_WrapTruncated(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	wrapped, err := WrapTo(k.Recipient, []byte("synthetic secret"))
	if err != nil {
		t.Fatalf("WrapTo: %v", err)
	}
	if _, err := Unwrap(k.X25519, wrapped[:len(wrapped)-1]); err == nil {
		t.Fatalf("expected truncated unwrap to fail")
	}
	if _, err := Unwrap(k.X25519, wrapped[:10]); err == nil {
		t.Fatalf("expected too-short unwrap to fail")
	}
}

func TestG2Sheet_WrapFlippedByte(t *testing.T) {
	s := newTestSeed(t, 0x10)
	k, err := Derive(s, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	wrapped, err := WrapTo(k.Recipient, []byte("synthetic secret"))
	if err != nil {
		t.Fatalf("WrapTo: %v", err)
	}
	flipped := make([]byte, len(wrapped))
	copy(flipped, wrapped)
	flipped[len(flipped)-1] ^= 0x01
	if _, err := Unwrap(k.X25519, flipped); err == nil {
		t.Fatalf("expected flipped ciphertext byte to fail")
	}
	flippedNonce := make([]byte, len(wrapped))
	copy(flippedNonce, wrapped)
	flippedNonce[1+32] ^= 0x01
	if _, err := Unwrap(k.X25519, flippedNonce); err == nil {
		t.Fatalf("expected flipped nonce byte to fail")
	}
}

func TestG2Sheet_WrapBadRecipient(t *testing.T) {
	if _, err := WrapTo(make([]byte, 31), []byte("x")); err == nil {
		t.Fatalf("expected error for short recipient")
	}
}

func TestG2Sheet_Zero(t *testing.T) {
	s := newTestSeed(t, 0x10)
	s.Zero()
	s.Use(func(got []byte) {
		for _, b := range got {
			if b != 0 {
				t.Fatalf("seed not zeroed")
			}
		}
	})
}

func TestG2Sheet_Formatting(t *testing.T) {
	raw := make([]byte, seedLen)
	for i := range raw {
		raw[i] = byte(0xa0 + i)
	}
	s, err := NewSeed(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	hexed := hex.EncodeToString(raw)
	for _, verb := range []string{"%v", "%+v", "%#v", "%x"} {
		out := fmt.Sprintf(verb, s)
		if strings.Contains(out, hexed) || strings.Contains(out, string(raw)) {
			t.Fatalf("format %s leaked seed bytes", verb)
		}
		if !strings.Contains(out, "[sheet seed]") {
			t.Fatalf("format %s did not print placeholder", verb)
		}
	}
	if _, err := json.Marshal(s); err == nil {
		t.Fatalf("expected json.Marshal to fail")
	}
}

func TestG2Sheet_GenesisFingerprint(t *testing.T) {
	var h1, h2 [32]byte
	for i := range h1 {
		h1[i] = byte(i)
		h2[i] = byte(i + 1)
	}
	fp1 := GenesisFingerprint(h1)
	fp2 := GenesisFingerprint(h1)
	if fp1 != fp2 {
		t.Fatalf("fingerprint not deterministic")
	}
	if GenesisFingerprint(h2) == fp1 {
		t.Fatalf("fingerprint does not depend on hash")
	}
	var h3 [32]byte
	copy(h3[:], h1[:])
	h3[0] ^= 0x01
	if GenesisFingerprint(h3) == fp1 {
		t.Fatalf("fingerprint does not depend on all hash bytes")
	}
}

func TestG2Sheet_LockedNotFatal(t *testing.T) {
	s := newTestSeed(t, 0x10)
	_ = s.Locked()
}

func TestG2Sheet_DeriveUsesRand(t *testing.T) {
	s1, err := NewSeed(rand.Reader)
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	s2, err := NewSeed(rand.Reader)
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	k1, err := Derive(s1, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s2, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(k1.SignPriv, k2.SignPriv) {
		t.Fatalf("random seeds produced the same keys")
	}
}
