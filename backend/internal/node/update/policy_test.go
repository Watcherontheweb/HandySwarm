package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
)

var (
	testArtifact = []byte("synthetic artifact bytes")
	testWant     = Platform{OS: "linux", Arch: "amd64"}
	testFloor    = "1.0.0"
)

func testPriv(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func testKeySet(t *testing.T) (KeySet, []ed25519.PrivateKey) {
	t.Helper()
	var ks KeySet
	var privs []ed25519.PrivateKey
	for i := 0; i < KeyCount; i++ {
		p := testPriv(fmt.Sprintf("release-key-%d", i))
		privs = append(privs, p)
		ks.Keys[i] = p.Public().(ed25519.PublicKey)
	}
	return ks, privs
}

// sameKeySet reports whether two key sets hold the same keys in the same
// slots. KeySet holds slices, so it is compared element by element.
func sameKeySet(a, b KeySet) bool {
	for i := 0; i < KeyCount; i++ {
		if !bytes.Equal(a.Keys[i], b.Keys[i]) {
			return false
		}
	}
	return true
}

func testPayload() Payload {
	sum := sha256.Sum256(testArtifact)
	return Payload{
		AppID:   "app-a",
		Version: "1.2.0",
		OS:      "linux",
		Arch:    "amd64",
		SHA256:  hex.EncodeToString(sum[:]),
	}
}

// keyIndexOf returns the slot of ks that holds the public half of priv. A
// signature tagged with any other slot is ignored by Verify, so every helper
// below derives the slot from the key set instead of guessing it.
func keyIndexOf(t *testing.T, ks KeySet, priv ed25519.PrivateKey) int {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	for i := 0; i < KeyCount; i++ {
		if bytes.Equal(ks.Keys[i], pub) {
			return i
		}
	}
	t.Fatalf("the key set holds no slot for this key")
	return -1
}

func releasePreimage(t *testing.T, p Payload) []byte {
	t.Helper()
	pre, err := canonicalBytes(p, releaseDomain)
	if err != nil {
		t.Fatalf("canonicalize release payload: %v", err)
	}
	return pre
}

func rotatePreimage(t *testing.T, index int, newKey ed25519.PublicKey) []byte {
	t.Helper()
	stmt := rotateStatement{Index: index, NewKey: hex.EncodeToString(newKey)}
	pre, err := canonicalBytes(stmt, rotateDomain)
	if err != nil {
		t.Fatalf("canonicalize rotate statement: %v", err)
	}
	return pre
}

// signReleaseAt signs the canonical payload with priv and tags the signature
// with slot. Only a slot that holds priv's public half counts.
func signReleaseAt(t *testing.T, priv ed25519.PrivateKey, slot int, p Payload) Signature {
	t.Helper()
	return Signature{KeyIndex: slot, Sig: ed25519.Sign(priv, releasePreimage(t, p))}
}

// signRelease signs the canonical payload with priv and tags it with the slot
// of ks that holds priv's public half.
func signRelease(t *testing.T, ks KeySet, priv ed25519.PrivateKey, p Payload) Signature {
	t.Helper()
	return signReleaseAt(t, priv, keyIndexOf(t, ks, priv), p)
}

// signRotate signs the canonical replacement statement for slot with priv and
// tags the signature with the slot of ks that holds priv's public half.
func signRotate(t *testing.T, ks KeySet, priv ed25519.PrivateKey, slot int, newKey ed25519.PublicKey) Signature {
	t.Helper()
	return Signature{
		KeyIndex: keyIndexOf(t, ks, priv),
		Sig:      ed25519.Sign(priv, rotatePreimage(t, slot, newKey)),
	}
}

func TestG3Update_TwoOfThreePasses(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	if err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor); err != nil {
		t.Fatalf("two of three signatures must pass, got %v", err)
	}
}

func TestG3Update_OneOfThreeRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	sigs := []Signature{signRelease(t, ks, privs[0], p)}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("one of three signatures must be refused, got %v", err)
	}
}

func TestG3Update_SameKeyTwiceRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[0], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("the same key twice must be refused, got %v", err)
	}
}

func TestG3Update_UnknownKeyIgnored(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	// A signature tagged with an unknown slot is ignored, never counted, even
	// though its bytes are a valid signature by some key of the set.
	ghost := signReleaseAt(t, privs[1], 5, p)
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		ghost,
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("an unknown key must be ignored and never counted, got %v", err)
	}
}

func TestG3Update_InvalidSignatureIgnored(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		{KeyIndex: 1, Sig: bytes.Repeat([]byte{0}, ed25519.SignatureSize)},
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("an invalid signature must not count, got %v", err)
	}
}

func TestG3Update_WrongArchRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	p.Arch = "arm64"
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrCrossPlatform) {
		t.Fatalf("a wrong arch must be refused, got %v", err)
	}
}

func TestG3Update_WrongOSRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	p.OS = "windows"
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrCrossPlatform) {
		t.Fatalf("a wrong OS must be refused, got %v", err)
	}
}

func TestG3Update_WrongHashRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	other := sha256.Sum256([]byte("a different binary"))
	p.SHA256 = hex.EncodeToString(other[:])
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("a different binary must be refused, got %v", err)
	}
}

func TestG3Update_DowngradeRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	p.Version = "0.9.0"
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("a downgrade must be refused, got %v", err)
	}
}

func TestG3Update_EqualVersionRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	p := testPayload()
	p.Version = "1.0.0"
	sigs := []Signature{
		signRelease(t, ks, privs[0], p),
		signRelease(t, ks, privs[1], p),
	}
	err := Verify(ks, p, sigs, bytes.NewReader(testArtifact), testWant, testFloor)
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("an equal version must be refused, got %v", err)
	}
}

func TestG3Update_ReplaceKeyTwoOfThree(t *testing.T) {
	ks, privs := testKeySet(t)
	newKey := testPriv("release-key-new").Public().(ed25519.PublicKey)
	sigs := []Signature{
		signRotate(t, ks, privs[0], 1, newKey),
		signRotate(t, ks, privs[2], 1, newKey),
	}
	out, err := ReplaceKey(ks, 1, newKey, sigs)
	if err != nil {
		t.Fatalf("two of three replacement signatures must pass, got %v", err)
	}
	if !out.Keys[1].Equal(newKey) {
		t.Fatalf("the replaced slot must hold the new key")
	}
	if !out.Keys[0].Equal(ks.Keys[0]) || !out.Keys[2].Equal(ks.Keys[2]) {
		t.Fatalf("the other slots must be unchanged")
	}
}

func TestG3Update_ReplaceKeyOneRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	newKey := testPriv("release-key-new").Public().(ed25519.PublicKey)
	sigs := []Signature{signRotate(t, ks, privs[0], 1, newKey)}
	out, err := ReplaceKey(ks, 1, newKey, sigs)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("one replacement signature must be refused, got %v", err)
	}
	if !sameKeySet(out, ks) {
		t.Fatalf("a refused replacement must return the key set unchanged")
	}
}

func TestG3Update_ReplaceKeySameKeyTwiceRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	newKey := testPriv("release-key-new").Public().(ed25519.PublicKey)
	sigs := []Signature{
		signRotate(t, ks, privs[0], 1, newKey),
		signRotate(t, ks, privs[0], 1, newKey),
	}
	out, err := ReplaceKey(ks, 1, newKey, sigs)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("the same key twice must not replace a key, got %v", err)
	}
	if !sameKeySet(out, ks) {
		t.Fatalf("a refused replacement must return the key set unchanged")
	}
}

func TestG3Update_ReplaceKeyBadIndexRefused(t *testing.T) {
	ks, privs := testKeySet(t)
	newKey := testPriv("release-key-new").Public().(ed25519.PublicKey)
	sigs := []Signature{
		signRotate(t, ks, privs[0], 3, newKey),
		signRotate(t, ks, privs[1], 3, newKey),
	}
	_, err := ReplaceKey(ks, 3, newKey, sigs)
	if !errors.Is(err, ErrBadIndex) {
		t.Fatalf("an out-of-range index must be refused, got %v", err)
	}
}

func TestG3Update_ReplacedKeyNoLongerCounts(t *testing.T) {
	ks, privs := testKeySet(t)
	newKey := testPriv("release-key-new").Public().(ed25519.PublicKey)
	rotateSigs := []Signature{
		signRotate(t, ks, privs[0], 0, newKey),
		signRotate(t, ks, privs[1], 0, newKey),
	}
	out, err := ReplaceKey(ks, 0, newKey, rotateSigs)
	if err != nil {
		t.Fatalf("replacement must pass, got %v", err)
	}
	p := testPayload()
	// The old key at slot 0 no longer counts: old key 0 plus key 1 is only
	// one distinct valid signer and must be refused.
	oldSigs := []Signature{
		signReleaseAt(t, privs[0], 0, p),
		signReleaseAt(t, privs[1], 1, p),
	}
	if err := Verify(out, p, oldSigs, bytes.NewReader(testArtifact), testWant, testFloor); !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("a replaced key must no longer count, got %v", err)
	}
	// The new key plus key 1 is two distinct valid signers and passes.
	newSigs := []Signature{
		signReleaseAt(t, testPriv("release-key-new"), 0, p),
		signReleaseAt(t, privs[1], 1, p),
	}
	if err := Verify(out, p, newSigs, bytes.NewReader(testArtifact), testWant, testFloor); err != nil {
		t.Fatalf("the new key plus one other must pass, got %v", err)
	}
}
