package appstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/update"
)

func newTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	return priv
}

func testPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	return newTestKey(t).Public().(ed25519.PublicKey)
}

type testKeySet struct {
	ks   update.KeySet
	priv []ed25519.PrivateKey
}

// newTestKeySet fills the first n slots of the project release KeySet. The
// remaining slots stay nil, which is not a usable ed25519 key.
func newTestKeySet(t *testing.T, n int) testKeySet {
	t.Helper()
	k := testKeySet{}
	for i := 0; i < n; i++ {
		priv := newTestKey(t)
		k.priv = append(k.priv, priv)
		k.ks.Keys[i] = priv.Public().(ed25519.PublicKey)
	}
	return k
}

func (k testKeySet) sign(t *testing.T, p SignedPayload, idxs ...int) []Signature {
	t.Helper()
	out := make([]Signature, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, Signature{KeyID: strconv.Itoa(i), Sig: signPayload(t, k.priv[i], p)})
	}
	return out
}

func signPayload(t *testing.T, priv ed25519.PrivateKey, p SignedPayload) []byte {
	t.Helper()
	raw, err := SignedPayloadBytes(p)
	if err != nil {
		t.Fatalf("canonical payload failed: %v", err)
	}
	return ed25519.Sign(priv, raw)
}

func testPayload(t *testing.T, publisher string) SignedPayload {
	t.Helper()
	return SignedPayload{
		AppID:         "app-a",
		Version:       "1.0.0",
		OS:            "linux",
		Arch:          "amd64",
		PackageSHA256: strings.Repeat("ab", 32),
		Price:         Prices[0],
		Publisher:     publisher,
	}
}

func TestG9AppStore_ValidThirdPartyApp(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p,
		Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)},
		proj.sign(t, p, 0, 2),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)},
		proj.ks, "")
	if err != nil {
		t.Fatalf("valid third-party app refused: %v", err)
	}
}

func TestG9AppStore_ValidProjectApp(t *testing.T) {
	proj := newTestKeySet(t, 3)
	p := testPayload(t, PublisherProject)
	err := VerifyApp(p, Signature{}, proj.sign(t, p, 1, 2), nil, proj.ks, "")
	if err != nil {
		t.Fatalf("valid project app refused: %v", err)
	}
}

func TestG9AppStore_MissingPublisherSignatureRefused(t *testing.T) {
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{}, proj.sign(t, p, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": proj.ks.Keys[0]}, proj.ks, "")
	if !errors.Is(err, ErrMissingPublisherSignature) {
		t.Fatalf("want ErrMissingPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_WrongPublisherSignatureRefused(t *testing.T) {
	other := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, other, p)}, proj.sign(t, p, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": proj.ks.Keys[0]}, proj.ks, "")
	if !errors.Is(err, ErrBadPublisherSignature) {
		t.Fatalf("want ErrBadPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_UnknownPublisherRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)}, proj.sign(t, p, 0, 1),
		map[string]ed25519.PublicKey{"publisher-b": pub.Public().(ed25519.PublicKey)}, proj.ks, "")
	if !errors.Is(err, ErrUnknownPublisher) {
		t.Fatalf("want ErrUnknownPublisher, got %v", err)
	}
}

func TestG9AppStore_RevokedPublisherRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyAppWithRevocations(p,
		Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)},
		proj.sign(t, p, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)},
		proj.ks, "", map[string]bool{"publisher-a": true})
	if !errors.Is(err, ErrRevokedPublisher) {
		t.Fatalf("want ErrRevokedPublisher, got %v", err)
	}
}

func TestG9AppStore_TooFewProjectSignaturesRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)}, proj.sign(t, p, 0),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}, proj.ks, "")
	if !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("want ErrTooFewProjectSignatures, got %v", err)
	}
}

func TestG9AppStore_TooFewProjectKeysRefused(t *testing.T) {
	pub := newTestKey(t)
	ks := update.KeySet{}
	ks.Keys[0] = newTestKey(t).Public().(ed25519.PublicKey)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)},
		[]Signature{{KeyID: "0", Sig: signPayload(t, newTestKey(t), p)}, {KeyID: "1", Sig: make([]byte, ed25519.SignatureSize)}},
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}, ks, "")
	if !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("want ErrTooFewProjectSignatures for a key set with one usable key, got %v", err)
	}
}

func TestG9AppStore_ProjectSignatureOverChangedPriceRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	signed := testPayload(t, "publisher-a")
	swapped := signed
	swapped.Price = Prices[1]
	err := VerifyApp(swapped,
		Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, signed)},
		proj.sign(t, signed, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)},
		proj.ks, "")
	if !errors.Is(err, ErrBadPublisherSignature) {
		t.Fatalf("want ErrBadPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_ProjectSignatureOverChangedPlatformRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	signed := testPayload(t, "publisher-a")
	swapped := signed
	swapped.OS = "windows"
	err := VerifyApp(swapped,
		Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, signed)},
		proj.sign(t, signed, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)},
		proj.ks, "")
	if !errors.Is(err, ErrBadPublisherSignature) {
		t.Fatalf("want ErrBadPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_ProjectSignatureOverChangedHashRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	signed := testPayload(t, "publisher-a")
	swapped := signed
	swapped.PackageSHA256 = strings.Repeat("cd", 32)
	err := VerifyApp(swapped,
		Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, signed)},
		proj.sign(t, signed, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)},
		proj.ks, "")
	if !errors.Is(err, ErrBadPublisherSignature) {
		t.Fatalf("want ErrBadPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_ProjectAppCountersignOverChangedPriceRefused(t *testing.T) {
	proj := newTestKeySet(t, 3)
	signed := testPayload(t, PublisherProject)
	swapped := signed
	swapped.Price = Prices[1]
	err := VerifyApp(swapped, Signature{}, proj.sign(t, signed, 0, 1), nil, proj.ks, "")
	if !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("want ErrTooFewProjectSignatures, got %v", err)
	}
}

func TestG9AppStore_BadPublisherKeyLengthRefused(t *testing.T) {
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: make([]byte, ed25519.SignatureSize)},
		proj.sign(t, p, 0, 1),
		map[string]ed25519.PublicKey{"publisher-a": make([]byte, 16)}, proj.ks, "")
	if !errors.Is(err, ErrBadKeyLength) {
		t.Fatalf("want ErrBadKeyLength, got %v", err)
	}
}

func TestG9AppStore_BadProjectKeyLengthRefused(t *testing.T) {
	pub := newTestKey(t)
	ks := update.KeySet{}
	ks.Keys[0] = testPub(t)
	ks.Keys[1] = make([]byte, 16)
	ks.Keys[2] = testPub(t)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)},
		[]Signature{{KeyID: "0", Sig: signPayload(t, newTestKey(t), p)}, {KeyID: "1", Sig: make([]byte, ed25519.SignatureSize)}},
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}, ks, "")
	if !errors.Is(err, ErrBadKeyLength) {
		t.Fatalf("want ErrBadKeyLength, got %v", err)
	}
}

func TestG9AppStore_UnknownProjectKeyRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)},
		append(proj.sign(t, p, 0), Signature{KeyID: "7", Sig: make([]byte, ed25519.SignatureSize)}),
		map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}, proj.ks, "")
	if !errors.Is(err, ErrUnknownProjectKey) {
		t.Fatalf("want ErrUnknownProjectKey, got %v", err)
	}
}

func TestG9AppStore_ProjectAppWithPublisherSignatureRefused(t *testing.T) {
	other := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, PublisherProject)
	err := VerifyApp(p, Signature{KeyID: "publisher-a", Sig: signPayload(t, other, p)}, proj.sign(t, p, 0, 1), nil, proj.ks, "")
	if !errors.Is(err, ErrProjectPublisherSignature) {
		t.Fatalf("want ErrProjectPublisherSignature, got %v", err)
	}
}

func TestG9AppStore_DuplicateProjectSignatureCountedOnce(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	pubSig := Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)}
	keys := map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}
	one := proj.sign(t, p, 1)
	dup := append(append([]Signature(nil), one...), one[0])
	err := VerifyApp(p, pubSig, dup, keys, proj.ks, "")
	if !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("want ErrTooFewProjectSignatures for a duplicate, got %v", err)
	}
	err = VerifyApp(p, pubSig, proj.sign(t, p, 1, 2), keys, proj.ks, "")
	if err != nil {
		t.Fatalf("two distinct project signatures refused: %v", err)
	}
}

func TestG9AppStore_DowngradeRefused(t *testing.T) {
	pub := newTestKey(t)
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	sig := Signature{KeyID: "publisher-a", Sig: signPayload(t, pub, p)}
	keys := map[string]ed25519.PublicKey{"publisher-a": pub.Public().(ed25519.PublicKey)}
	sigs := proj.sign(t, p, 0, 1)
	if err := VerifyApp(p, sig, sigs, keys, proj.ks, "1.0.0"); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("want ErrDowngrade for the same version, got %v", err)
	}
	if err := VerifyApp(p, sig, sigs, keys, proj.ks, "2.0.0"); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("want ErrDowngrade for an older version, got %v", err)
	}
	if err := VerifyApp(p, sig, sigs, keys, proj.ks, "0.9.0"); err != nil {
		t.Fatalf("a newer version was refused: %v", err)
	}
}

func TestG9AppStore_BadPayloadRefused(t *testing.T) {
	proj := newTestKeySet(t, 3)
	p := testPayload(t, "publisher-a")
	empty := p
	empty.AppID = ""
	if err := VerifyApp(empty, Signature{}, proj.sign(t, p, 0, 1), nil, proj.ks, ""); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("want ErrBadPayload, got %v", err)
	}
	badHash := p
	badHash.PackageSHA256 = "nope"
	if err := VerifyApp(badHash, Signature{}, proj.sign(t, p, 0, 1), nil, proj.ks, ""); !errors.Is(err, ErrBadSHA256) {
		t.Fatalf("want ErrBadSHA256, got %v", err)
	}
	badPrice := p
	badPrice.Price = "pay-whenever"
	if err := VerifyApp(badPrice, Signature{}, proj.sign(t, p, 0, 1), nil, proj.ks, ""); !errors.Is(err, ErrBadPrice) {
		t.Fatalf("want ErrBadPrice, got %v", err)
	}
}

func TestG9AppStore_VersionOrder(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.1", "1.0.0", 1},
		{"1.0.0", "1.0.1", -1},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0", "10.0.0", -1},
		{"1.0", "1.0.0", -1},
		{"v1.0.0", "1.0.0", 0},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
