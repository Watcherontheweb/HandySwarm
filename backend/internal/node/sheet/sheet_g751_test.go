package sheet

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

// g751Seed builds a deterministic synthetic seed for tests. The bytes are
// filler only; they are never real secrets and are never logged.
func g751Seed(t *testing.T, fill byte) *Seed {
	t.Helper()
	s, err := NewSeed(bytes.NewReader(bytes.Repeat([]byte{fill}, 32)))
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	return s
}

// TestG3Sheet_SeedNeverPrints checks that no formatting or serialisation path
// can leak the seed bytes, and that MarshalJSON refuses with its contract text.
func TestG3Sheet_SeedNeverPrints(t *testing.T) {
	s := g751Seed(t, 0x11)
	if got := s.String(); got != "[sheet seed]" {
		t.Fatalf("String() = %q, want [sheet seed]", got)
	}
	if got := s.GoString(); got != "[sheet seed]" {
		t.Fatalf("GoString() = %q, want [sheet seed]", got)
	}
	for _, verb := range []string{"v", "s", "d", "q", "x"} {
		var buf strings.Builder
		fmt.Fprintf(&buf, "%"+verb, *s)
		if got := buf.String(); got != "[sheet seed]" {
			t.Fatalf("Format verb %%%s = %q, want [sheet seed]", verb, got)
		}
	}
	_, err := s.MarshalJSON()
	if err == nil {
		t.Fatal("MarshalJSON succeeded, want refusal")
	}
	if err.Error() != "sheet: seed must not be serialised" {
		t.Fatalf("MarshalJSON error = %q, want the documented refusal", err.Error())
	}
}

// TestG3Sheet_NewSeedRefusesBadReader checks the two documented NewSeed
// failure modes: a nil reader and a short reader.
func TestG3Sheet_NewSeedRefusesBadReader(t *testing.T) {
	if _, err := NewSeed(nil); err == nil {
		t.Fatal("NewSeed(nil) succeeded, want refusal")
	} else if err.Error() != "sheet: nil reader" {
		t.Fatalf("NewSeed(nil) error = %q, want the documented refusal", err.Error())
	}
	short := bytes.NewReader([]byte{0x01, 0x02, 0x03})
	if _, err := NewSeed(short); err == nil {
		t.Fatal("NewSeed(short) succeeded, want refusal")
	} else if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("NewSeed(short) error = %v, want io.ErrUnexpectedEOF", err)
	}
}

// TestG3Sheet_SeedUseAndZero checks Use hands over the live bytes, Zero wipes
// them, and the nil-receiver paths are safe.
func TestG3Sheet_SeedUseAndZero(t *testing.T) {
	s := g751Seed(t, 0x33)
	var got []byte
	s.Use(func(b []byte) { got = append([]byte(nil), b...) })
	if len(got) != 32 {
		t.Fatalf("Use gave %d bytes, want 32", len(got))
	}
	for _, b := range got {
		if b != 0x33 {
			t.Fatalf("Use byte = %#x, want 0x33", b)
		}
	}
	s.Zero()
	got = nil
	s.Use(func(b []byte) { got = append([]byte(nil), b...) })
	if len(got) != 32 {
		t.Fatalf("Use after Zero gave %d bytes, want 32", len(got))
	}
	for _, b := range got {
		if b != 0 {
			t.Fatalf("byte after Zero = %#x, want 0", b)
		}
	}
	s.Use(nil) // must not panic
	var nilSeed *Seed
	nilSeed.Use(func([]byte) { t.Error("Use ran on a nil seed") })
	nilSeed.Zero() // must not panic
	if nilSeed.Locked() {
		t.Fatal("Locked() on a nil seed = true, want false")
	}
}

// TestG3Sheet_WordListIsACopy checks WordList returns a fresh slice so a
// caller cannot mutate the package word list.
func TestG3Sheet_WordListIsACopy(t *testing.T) {
	wl := WordList()
	if len(wl) == 0 {
		t.Fatal("WordList() is empty")
	}
	first := wl[0]
	wl[0] = "not-a-sheet-word"
	again := WordList()
	if again[0] != first {
		t.Fatalf("WordList() is not a copy: first word became %q", again[0])
	}
}

// TestG3Sheet_DeriveIsDeterministic checks Derive is a pure function of the
// seed, household and generation, and that each input actually matters.
func TestG3Sheet_DeriveIsDeterministic(t *testing.T) {
	s1 := g751Seed(t, 0x44)
	s2 := g751Seed(t, 0x44)
	k1, err := Derive(s1, "household-a", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	k2, err := Derive(s2, "household-a", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !reflect.DeepEqual(k1, k2) {
		t.Fatal("Derive is not deterministic for the same seed, household and generation")
	}
	k1b, err := Derive(s1, "household-a", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !reflect.DeepEqual(k1, k1b) {
		t.Fatal("Derive differs when called twice on the same seed")
	}
	k3, err := Derive(s1, "household-a", 2)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if reflect.DeepEqual(k1, k3) {
		t.Fatal("Derive ignores the generation")
	}
	k4, err := Derive(s1, "household-b", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if reflect.DeepEqual(k1, k4) {
		t.Fatal("Derive ignores the household")
	}
}

// TestG3Sheet_Fingerprints checks the fingerprint helpers are deterministic
// and sensitive to their input.
func TestG3Sheet_Fingerprints(t *testing.T) {
	h1 := HouseholdFingerprint("household-a")
	h2 := HouseholdFingerprint("household-a")
	h3 := HouseholdFingerprint("household-b")
	if h1 != h2 {
		t.Fatal("HouseholdFingerprint is not deterministic")
	}
	if h1 == h3 {
		t.Fatal("HouseholdFingerprint ignores the household id")
	}
	g1 := GenesisFingerprint([32]byte{1})
	g2 := GenesisFingerprint([32]byte{1})
	g3 := GenesisFingerprint([32]byte{2})
	if g1 != g2 {
		t.Fatal("GenesisFingerprint is not deterministic")
	}
	if g1 == g3 {
		t.Fatal("GenesisFingerprint ignores the genesis hash")
	}
}

// TestG3Sheet_WrapRoundTrip checks WrapTo/Unwrap round-trip a payload and
// refuse a wrong key or a corrupted wrap.
func TestG3Sheet_WrapRoundTrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := priv.PublicKey().Bytes()
	plaintext := []byte("synthetic wrap test payload")
	wrapped, err := WrapTo(pub, plaintext)
	if err != nil {
		t.Fatalf("WrapTo: %v", err)
	}
	if len(wrapped) == 0 {
		t.Fatal("WrapTo returned an empty wrap")
	}
	out, err := Unwrap(priv, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(out, plaintext) {
		t.Fatal("Unwrap did not return the original payload")
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := Unwrap(other, wrapped); err == nil {
		t.Fatal("Unwrap with the wrong key succeeded, want refusal")
	}
	if _, err := Unwrap(priv, wrapped[:len(wrapped)-1]); err == nil {
		t.Fatal("Unwrap of a truncated wrap succeeded, want refusal")
	}
	if _, err := Unwrap(priv, nil); err == nil {
		t.Fatal("Unwrap of an empty wrap succeeded, want refusal")
	}
}

// TestG3Sheet_EncodeDecodeRoundTrip checks Encode produces list words that
// Decode accepts, and that Decode refuses malformed input.
func TestG3Sheet_EncodeDecodeRoundTrip(t *testing.T) {
	s := g751Seed(t, 0x55)
	fp := HouseholdFingerprint("household-a")
	words := Encode(s, 3, fp)
	if len(words) == 0 {
		t.Fatal("Encode returned no words")
	}
	list := WordList()
	inList := make(map[string]bool, len(list))
	for _, w := range list {
		inList[w] = true
	}
	for _, w := range words {
		if !inList[w] {
			t.Fatalf("Encode produced a word outside the word list")
		}
	}
	again := Encode(s, 3, fp)
	if !reflect.DeepEqual(words, again) {
		t.Fatal("Encode is not deterministic")
	}
	other := Encode(s, 3, GenesisFingerprint([32]byte{7}))
	if reflect.DeepEqual(words, other) {
		t.Fatal("Encode ignores the fingerprint")
	}
	p, err := Decode(words)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	p2, err := Decode(words)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !reflect.DeepEqual(p, p2) {
		t.Fatal("Decode is not deterministic")
	}
	if _, err := Decode(nil); err == nil {
		t.Fatal("Decode(nil) succeeded, want refusal")
	}
	if _, err := Decode([]string{}); err == nil {
		t.Fatal("Decode of an empty word list succeeded, want refusal")
	}
	if _, err := Decode(words[:len(words)-1]); err == nil {
		t.Fatal("Decode of a short word list succeeded, want refusal")
	}
	if _, err := Decode(append(append([]string{}, words...), words[0])); err == nil {
		t.Fatal("Decode of a long word list succeeded, want refusal")
	}
	bogus := append([]string{}, words...)
	bogus[0] = "not-a-word!!"
	_, err = Decode(bogus)
	if err == nil {
		t.Fatal("Decode of an unknown word succeeded, want refusal")
	}
	var uwe *UnknownWordError
	if !errors.As(err, &uwe) {
		t.Fatalf("Decode of an unknown word returned %T, want *UnknownWordError", err)
	}
}

// TestG3Sheet_QRPayloadRoundTrip checks QRPayload output parses back, and
// that malformed payloads are refused.
func TestG3Sheet_QRPayloadRoundTrip(t *testing.T) {
	s := g751Seed(t, 0x66)
	fp := GenesisFingerprint([32]byte{9})
	words := Encode(s, 2, fp)
	payload := QRPayload(words)
	if payload == "" {
		t.Fatal("QRPayload returned an empty payload")
	}
	if _, err := ParseQRPayload(payload); err != nil {
		t.Fatalf("ParseQRPayload of its own output: %v", err)
	}
	if _, err := ParseQRPayload(""); err == nil {
		t.Fatal("ParseQRPayload of an empty string succeeded, want refusal")
	}
	if _, err := ParseQRPayload("garbage"); err == nil {
		t.Fatal("ParseQRPayload of garbage succeeded, want refusal")
	}
	if _, err := ParseQRPayload(QRPayload(words[:1])); err == nil {
		t.Fatal("ParseQRPayload of a short word list succeeded, want refusal")
	}
}
