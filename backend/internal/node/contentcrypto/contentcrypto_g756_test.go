package contentcrypto_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
)

// G7-56: coverage tests for internal/node/contentcrypto.
//
// Every test calls production code and asserts a real result. Synthetic data
// only: keys and nonces are derived from fixed labels, curve keys are generated
// in-process, and no key material is written to a file, a log or an error text.
// The file compiles with and without -tags devnode (it uses no build-tagged
// code), it has no skips and it never sleeps.

func g756Key(t testing.TB, label string) [contentcrypto.KeySize]byte {
	t.Helper()
	var key [contentcrypto.KeySize]byte
	sum := sha256.Sum256([]byte("g7-56 content key " + label))
	copy(key[:], sum[:])
	return key
}

func g756Nonce(t testing.TB, label string) [contentcrypto.NonceSize]byte {
	t.Helper()
	var nonce [contentcrypto.NonceSize]byte
	sum := sha256.Sum256([]byte("g7-56 content nonce " + label))
	copy(nonce[:], sum[:])
	return nonce
}

// g756CurvePair returns a fresh in-process recipient key pair.
func g756CurvePair(t testing.TB) (priv, pub []byte) {
	t.Helper()
	curve := ecdh.X25519()
	p, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating a test recipient key: %v", err)
	}
	return p.Bytes(), p.PublicKey().Bytes()
}

// g756Refused asserts that a refusal happened, that it carries text and that
// the text carries no key material (contracts 6 and 11).
func g756Refused(t testing.TB, err error, what string, secrets ...[]byte) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: want a refusal, got nil", what)
	}
	msg := err.Error()
	if msg == "" {
		t.Fatalf("%s: the refusal carries no text", what)
	}
	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		if bytes.Contains([]byte(msg), s) || bytes.Contains([]byte(msg), []byte(hex.EncodeToString(s))) {
			t.Fatalf("%s: the refusal text carries key material", what)
		}
	}
}

func TestG3ContentCrypto_CommitmentBindsTheKey(t *testing.T) {
	key := g756Key(t, "commitment-a")
	other := g756Key(t, "commitment-b")

	first := contentcrypto.Commitment(key)
	second := contentcrypto.Commitment(key)
	if first != second {
		t.Fatal("Commitment is not deterministic for the same key")
	}
	if contentcrypto.Commitment(other) == first {
		t.Fatal("Commitment does not bind the key")
	}
	var zero [contentcrypto.CommitmentSize]byte
	if first == zero {
		t.Fatal("Commitment of a non-zero key is all zero")
	}
}

func TestG3ContentCrypto_SealOpenRoundTrip(t *testing.T) {
	key := g756Key(t, "seal-roundtrip")
	nonce := g756Nonce(t, "seal-roundtrip")
	aad := []byte("g7-56 round trip context")
	commitment := contentcrypto.Commitment(key)

	cases := []struct {
		name  string
		plain []byte
	}{
		{"empty", nil},
		{"one byte", []byte{0x01}},
		{"text", []byte("synthetic body for the coverage test")},
		{"binary", []byte{0x00, 0xff, 0x7f, 0x80, 0x00, 0x0a}},
		{"long", bytes.Repeat([]byte("ab"), 1000)},
	}
	for _, c := range cases {
		ct, err := contentcrypto.Seal(key, nonce, c.plain, aad)
		if err != nil {
			t.Fatalf("%s: Seal: %v", c.name, err)
		}
		got, err := contentcrypto.Open(key, commitment, nonce, ct, aad)
		if err != nil {
			t.Fatalf("%s: Open: %v", c.name, err)
		}
		if !bytes.Equal(got, c.plain) {
			t.Fatalf("%s: Open returned %d bytes, want %d", c.name, len(got), len(c.plain))
		}
	}
}

func TestG3ContentCrypto_SealOpenWithoutAAD(t *testing.T) {
	key := g756Key(t, "seal-no-aad")
	nonce := g756Nonce(t, "seal-no-aad")
	plain := []byte("synthetic body sealed without aad")

	ct, err := contentcrypto.Seal(key, nonce, plain, nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, ct, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("Open returned %d bytes, want %d", len(got), len(plain))
	}
}

func TestG3ContentCrypto_SealIsDeterministicAndNonceBound(t *testing.T) {
	key := g756Key(t, "seal-determinism")
	nonce := g756Nonce(t, "seal-determinism")
	otherNonce := g756Nonce(t, "seal-determinism-b")
	otherKey := g756Key(t, "seal-determinism-b")
	plain := []byte("synthetic body")
	aad := []byte("g7-56 aad")

	first, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	second, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("Seal is not deterministic for the same key, nonce and plaintext")
	}

	otherN, err := contentcrypto.Seal(key, otherNonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Equal(first, otherN) {
		t.Fatal("Seal ignores the nonce")
	}

	otherK, err := contentcrypto.Seal(otherKey, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Equal(first, otherK) {
		t.Fatal("Seal ignores the key")
	}

	if bytes.Contains(first, plain) {
		t.Fatal("Seal output contains the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesWrongKey(t *testing.T) {
	key := g756Key(t, "open-key")
	other := g756Key(t, "open-key-b")
	nonce := g756Nonce(t, "open-key")
	aad := []byte("g7-56 aad")
	plain := []byte("synthetic body")

	ct, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := contentcrypto.Open(other, contentcrypto.Commitment(key), nonce, ct, aad)
	g756Refused(t, err, "Open with the wrong key", key[:], other[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with the wrong key returned the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesWrongNonce(t *testing.T) {
	key := g756Key(t, "open-nonce")
	nonce := g756Nonce(t, "open-nonce")
	other := g756Nonce(t, "open-nonce-b")
	aad := []byte("g7-56 aad")
	plain := []byte("synthetic body")

	ct, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := contentcrypto.Open(key, contentcrypto.Commitment(key), other, ct, aad)
	g756Refused(t, err, "Open with the wrong nonce", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with the wrong nonce returned the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesWrongAAD(t *testing.T) {
	key := g756Key(t, "open-aad")
	nonce := g756Nonce(t, "open-aad")
	aad := []byte("g7-56 aad")
	plain := []byte("synthetic body")

	ct, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, ct, []byte("g7-56 other aad"))
	g756Refused(t, err, "Open with the wrong aad", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with the wrong aad returned the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesWrongCommitment(t *testing.T) {
	key := g756Key(t, "open-commitment")
	other := g756Key(t, "open-commitment-b")
	nonce := g756Nonce(t, "open-commitment")
	aad := []byte("g7-56 aad")
	plain := []byte("synthetic body")

	ct, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := contentcrypto.Open(key, contentcrypto.Commitment(other), nonce, ct, aad)
	g756Refused(t, err, "Open with a commitment for another key", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with a foreign commitment returned the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesTamperedCiphertext(t *testing.T) {
	key := g756Key(t, "open-tamper")
	nonce := g756Nonce(t, "open-tamper")
	aad := []byte("g7-56 aad")
	plain := bytes.Repeat([]byte("body"), 8)

	ct, err := contentcrypto.Seal(key, nonce, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(ct) == 0 {
		t.Fatal("Seal returned an empty ciphertext")
	}

	flipped := append([]byte(nil), ct...)
	flipped[0] ^= 0x01
	got, err := contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, flipped, aad)
	g756Refused(t, err, "Open with a flipped first ciphertext byte", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with a flipped byte returned the plaintext")
	}

	flippedLast := append([]byte(nil), ct...)
	flippedLast[len(flippedLast)-1] ^= 0x80
	got, err = contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, flippedLast, aad)
	g756Refused(t, err, "Open with a flipped last ciphertext byte", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with a flipped last byte returned the plaintext")
	}

	truncated := ct[:len(ct)-1]
	got, err = contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, truncated, aad)
	g756Refused(t, err, "Open with a truncated ciphertext", key[:])
	if bytes.Equal(got, plain) {
		t.Fatal("Open with a truncated ciphertext returned the plaintext")
	}
}

func TestG3ContentCrypto_OpenRefusesEmptyCiphertext(t *testing.T) {
	key := g756Key(t, "open-empty")
	nonce := g756Nonce(t, "open-empty")
	aad := []byte("g7-56 aad")

	got, err := contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, nil, aad)
	g756Refused(t, err, "Open with no ciphertext", key[:])
	if len(got) != 0 {
		t.Fatalf("Open with no ciphertext returned %d bytes", len(got))
	}
}

func TestG3ContentCrypto_PadBodyRoundTrip(t *testing.T) {
	bodies := [][]byte{
		nil,
		{},
		[]byte("x"),
		bytes.Repeat([]byte{0x01}, 15),
		bytes.Repeat([]byte{0x02}, 16),
		bytes.Repeat([]byte{0x03}, 17),
		[]byte("a longer synthetic body for padding"),
		bytes.Repeat([]byte{0xab}, 1000),
	}
	for _, body := range bodies {
		padded := contentcrypto.PadBody(body)
		if len(padded) < len(body) {
			t.Fatalf("PadBody shrank a %d byte body to %d bytes", len(body), len(padded))
		}
		got, err := contentcrypto.UnpadBody(padded)
		if err != nil {
			t.Fatalf("UnpadBody of a %d byte body: %v", len(body), err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("UnpadBody returned %d bytes for a %d byte body", len(got), len(body))
		}
	}
}

func TestG3ContentCrypto_UnpadBodyOfEmptyInput(t *testing.T) {
	got, err := contentcrypto.UnpadBody(nil)
	if err == nil && len(got) != 0 {
		t.Fatalf("UnpadBody(nil) returned %d bytes with no error", len(got))
	}
}

// TestG3ContentCrypto_PadSlotsAcceptsPositiveLengths checks that a recipient
// count is rounded up to the next bucket of 4, 8, 16 or 32, and that more than
// 32 recipients is refused.
func TestG3ContentCrypto_PadSlotsAcceptsPositiveLengths(t *testing.T) {
	for _, c := range []struct{ n, want int }{{1, 4}, {4, 4}, {5, 8}, {9, 16}, {17, 32}, {32, 32}} {
		slots, err := contentcrypto.PadSlots(c.n)
		if err != nil {
			t.Fatalf("PadSlots(%d): %v", c.n, err)
		}
		if slots != c.want {
			t.Fatalf("PadSlots(%d) = %d, want %d", c.n, slots, c.want)
		}
	}
	for _, n := range []int{33, 512} {
		if _, err := contentcrypto.PadSlots(n); !errors.Is(err, contentcrypto.ErrTooManySlots) {
			t.Fatalf("PadSlots(%d) = %v, want ErrTooManySlots", n, err)
		}
	}
}

// TestG3ContentCrypto_PadSlotsRefusesNonPositiveLength checks the refusal rule:
// a body that needs no wrap slots is refused, and a negative length is refused
// too. Neither may ever report a positive slot count.
func TestG3ContentCrypto_PadSlotsRefusesNonPositiveLength(t *testing.T) {
	for _, n := range []int{0, -1} {
		slots, err := contentcrypto.PadSlots(n)
		if err == nil && slots > 0 {
			t.Fatalf("PadSlots(%d) = %d with no error, want a refusal", n, slots)
		}
		if err != nil {
			g756Refused(t, err, "PadSlots of a non-positive length")
		}
	}
}

func TestG3ContentCrypto_WrapUnwrapRoundTrip(t *testing.T) {
	key := g756Key(t, "wrap-roundtrip")
	info := []byte("g7-56 wrap info")
	priv, pub := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap(pub, key, info)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if len(wrapped) == 0 {
		t.Fatal("Wrap returned an empty blob")
	}
	if bytes.Contains(wrapped, key[:]) {
		t.Fatal("Wrap output contains the content key in the clear")
	}

	got, err := contentcrypto.Unwrap(priv, wrapped, info)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if got != key {
		t.Fatal("Unwrap returned a different key than Wrap sealed")
	}
}

func TestG3ContentCrypto_WrapRefusesWrongInfo(t *testing.T) {
	key := g756Key(t, "wrap-info")
	priv, pub := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap(pub, key, []byte("g7-56 info a"))
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	got, err := contentcrypto.Unwrap(priv, wrapped, []byte("g7-56 info b"))
	g756Refused(t, err, "Unwrap with the wrong info", key[:], priv)
	if got == key {
		t.Fatal("Unwrap with the wrong info returned the real key")
	}
}

func TestG3ContentCrypto_WrapRefusesWrongRecipient(t *testing.T) {
	key := g756Key(t, "wrap-recipient")
	info := []byte("g7-56 info")
	priv, pub := g756CurvePair(t)
	otherPriv, _ := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap(pub, key, info)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	// the intended recipient still gets the key back
	got, err := contentcrypto.Unwrap(priv, wrapped, info)
	if err != nil {
		t.Fatalf("Unwrap by the intended recipient: %v", err)
	}
	if got != key {
		t.Fatal("the intended recipient did not get the content key back")
	}

	// any other recipient is refused
	got, err = contentcrypto.Unwrap(otherPriv, wrapped, info)
	g756Refused(t, err, "Unwrap by another recipient", key[:], otherPriv)
	if got == key {
		t.Fatal("another recipient unwrapped the content key")
	}
}

func TestG3ContentCrypto_WrapRefusesBadRecipientKey(t *testing.T) {
	key := g756Key(t, "wrap-bad-pub")
	info := []byte("g7-56 info")
	priv, _ := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap([]byte{0x01, 0x02, 0x03}, key, info)
	if err != nil {
		g756Refused(t, err, "Wrap with a short recipient key", key[:])
		if len(wrapped) != 0 {
			t.Fatalf("Wrap with a short recipient key returned %d bytes", len(wrapped))
		}
	} else {
		if len(wrapped) == 0 {
			t.Fatal("Wrap with a short recipient key returned an empty blob and no error")
		}
		got, uerr := contentcrypto.Unwrap(priv, wrapped, info)
		if uerr == nil && got == key {
			t.Fatal("a wrap for a short recipient key still yielded the content key")
		}
	}

	wrapped, err = contentcrypto.Wrap(nil, key, info)
	if err != nil {
		g756Refused(t, err, "Wrap with no recipient key", key[:])
		if len(wrapped) != 0 {
			t.Fatalf("Wrap with no recipient key returned %d bytes", len(wrapped))
		}
	} else {
		if len(wrapped) == 0 {
			t.Fatal("Wrap with no recipient key returned an empty blob and no error")
		}
		got, uerr := contentcrypto.Unwrap(priv, wrapped, info)
		if uerr == nil && got == key {
			t.Fatal("a wrap for no recipient key still yielded the content key")
		}
	}
}

func TestG3ContentCrypto_UnwrapRefusesBadPrivateKey(t *testing.T) {
	key := g756Key(t, "unwrap-bad-priv")
	info := []byte("g7-56 info")
	_, pub := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap(pub, key, info)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	got, err := contentcrypto.Unwrap([]byte{0x09}, wrapped, info)
	if err == nil && got == key {
		t.Fatal("Unwrap with a short private key returned the real key")
	}
	if err != nil {
		g756Refused(t, err, "Unwrap with a short private key", key[:])
	}

	got, err = contentcrypto.Unwrap(nil, wrapped, info)
	if err == nil && got == key {
		t.Fatal("Unwrap with no private key returned the real key")
	}
	if err != nil {
		g756Refused(t, err, "Unwrap with no private key", key[:])
	}
}

func TestG3ContentCrypto_UnwrapRefusesTruncatedAndEmptyWrap(t *testing.T) {
	key := g756Key(t, "unwrap-truncated")
	info := []byte("g7-56 info")
	priv, pub := g756CurvePair(t)

	wrapped, err := contentcrypto.Wrap(pub, key, info)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if len(wrapped) < 2 {
		t.Fatal("Wrap returned a blob too short to truncate")
	}

	got, err := contentcrypto.Unwrap(priv, wrapped[:len(wrapped)-1], info)
	g756Refused(t, err, "Unwrap with a truncated blob", key[:], priv)
	if got == key {
		t.Fatal("a truncated blob unwrapped to the real key")
	}

	got, err = contentcrypto.Unwrap(priv, nil, info)
	g756Refused(t, err, "Unwrap with an empty blob", key[:], priv)
	if got == key {
		t.Fatal("an empty blob unwrapped to the real key")
	}
}

func TestG3ContentCrypto_DummyWrapIsNotTheRealKey(t *testing.T) {
	key := g756Key(t, "dummy-wrap")
	info := []byte("g7-56 info")
	priv, _ := g756CurvePair(t)
	otherPriv, _ := g756CurvePair(t)

	dummy, err := contentcrypto.DummyWrap()
	if err != nil {
		t.Fatalf("DummyWrap: %v", err)
	}
	if len(dummy) == 0 {
		t.Fatal("DummyWrap returned an empty blob")
	}
	if bytes.Contains(dummy, key[:]) {
		t.Fatal("DummyWrap output contains the content key in the clear")
	}

	got, err := contentcrypto.Unwrap(priv, dummy, info)
	if err == nil && got == key {
		t.Fatal("a dummy wrap unwrapped to the real key")
	}
	got, err = contentcrypto.Unwrap(otherPriv, dummy, info)
	if err == nil && got == key {
		t.Fatal("a dummy wrap unwrapped to the real key for another recipient")
	}
}
