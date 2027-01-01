package contentcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// G3-40 (plan 4.9): the content primitives. XChaCha20-Poly1305 per entry with a separate key commitment checked before
// decryption, HPKE (RFC 9180) wraps of an epoch key to a recipient's content key with dummy wraps of the same length,
// bodies padded to 1 KiB steps and wrap slots to buckets of 4, 8, 16 or 32.

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func key32(t *testing.T, s string) [KeySize]byte {
	t.Helper()
	var k [KeySize]byte
	if copy(k[:], mustHex(t, s)) != KeySize {
		t.Fatal("bad key length")
	}
	return k
}

func nonce24(t *testing.T, s string) [NonceSize]byte {
	t.Helper()
	var n [NonceSize]byte
	if copy(n[:], mustHex(t, s)) != NonceSize {
		t.Fatal("bad nonce length")
	}
	return n
}

func randKey(t *testing.T) [KeySize]byte {
	t.Helper()
	var k [KeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// recipient returns a fresh X25519 content key pair (private, public).
func recipient(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

func TestG3ContentCrypto_SealOpenRoundTrip(t *testing.T) {
	key := randKey(t)
	var nonce [NonceSize]byte
	nonce[0] = 7
	aad := []byte("conv-1|epoch-1|entry")
	for _, pt := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("message body "), 200)} {
		ct, err := Seal(key, nonce, pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != len(pt)+Overhead {
			t.Fatalf("ciphertext %d bytes for %d", len(ct), len(pt))
		}
		got, err := Open(key, Commitment(key), nonce, ct, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("round trip: %v", err)
		}
		// other aad, other nonce or a flipped bit is refused
		if _, err := Open(key, Commitment(key), nonce, ct, []byte("other")); !errors.Is(err, ErrOpen) {
			t.Fatalf("other aad: %v", err)
		}
		n2 := nonce
		n2[23] ^= 1
		if _, err := Open(key, Commitment(key), n2, ct, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("other nonce: %v", err)
		}
		bad := append([]byte(nil), ct...)
		bad[0] ^= 1
		if _, err := Open(key, Commitment(key), nonce, bad, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("flipped bit: %v", err)
		}
	}
}

// A wrong key is caught by the commitment, before any decryption is tried: even a ciphertext that would open under
// the wrong key (here, sealed with it) is refused when the published commitment names another key.
func TestG3ContentCrypto_WrongKeyFailsCommitment(t *testing.T) {
	published := randKey(t)
	attacker := randKey(t)
	var nonce [NonceSize]byte
	ct, err := Seal(attacker, nonce, []byte("swapped"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(attacker, Commitment(published), nonce, ct, nil); !errors.Is(err, ErrCommitment) {
		t.Fatalf("a key that does not match the commitment: %v", err)
	}
	if _, err := Open(published, Commitment(published), nonce, ct, nil); !errors.Is(err, ErrOpen) || errors.Is(err, ErrCommitment) {
		t.Fatalf("right key, wrong ciphertext: %v", err)
	}
	if Commitment(published) == Commitment(attacker) {
		t.Fatal("two keys, one commitment")
	}
}

func TestG3ContentCrypto_HPKERoundTrip(t *testing.T) {
	priv, pub := recipient(t)
	key := randKey(t)
	info := []byte("conv-1/epoch-1")
	w, err := Wrap(pub, key, info)
	if err != nil {
		t.Fatal(err)
	}
	if len(w) != WrapSize || w[0] != WrapVersion {
		t.Fatalf("wrap %d bytes, version %d", len(w), w[0])
	}
	got, err := Unwrap(priv, w, info)
	if err != nil || got != key {
		t.Fatalf("unwrap: %v", err)
	}
	// refusals: other info, other recipient, unknown version, truncated, flipped bit, bad keys
	if _, err := Unwrap(priv, w, []byte("conv-1/epoch-2")); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("other info: %v", err)
	}
	other, _ := recipient(t)
	if _, err := Unwrap(other, w, info); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("other recipient: %v", err)
	}
	v := append([]byte(nil), w...)
	v[0] = WrapVersion + 1
	if _, err := Unwrap(priv, v, info); !errors.Is(err, ErrWrapVersion) {
		t.Fatalf("unknown version: %v", err)
	}
	if _, err := Unwrap(priv, w[:len(w)-1], info); !errors.Is(err, ErrWrapFormat) {
		t.Fatalf("truncated: %v", err)
	}
	f := append([]byte(nil), w...)
	f[len(f)-1] ^= 1
	if _, err := Unwrap(priv, f, info); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("flipped bit: %v", err)
	}
	if _, err := Wrap(pub[:31], key, info); !errors.Is(err, ErrBadPublicKey) {
		t.Fatalf("short public key: %v", err)
	}
	if _, err := Unwrap(priv[:31], w, info); !errors.Is(err, ErrBadPrivateKey) {
		t.Fatalf("short private key: %v", err)
	}
	// two wraps of one key differ (fresh ephemeral key each time)
	w2, _ := Wrap(pub, key, info)
	if bytes.Equal(w, w2) {
		t.Fatal("wraps are deterministic")
	}
}

func TestG3ContentCrypto_DummyWrapSameLength(t *testing.T) {
	_, pub := recipient(t)
	real, err := Wrap(pub, randKey(t), []byte("conv-1/epoch-1"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		d, err := DummyWrap()
		if err != nil {
			t.Fatal(err)
		}
		if len(d) != len(real) || d[0] != real[0] {
			t.Fatalf("dummy %d bytes version %d, real %d bytes version %d", len(d), d[0], len(real), real[0])
		}
		if seen[string(d)] {
			t.Fatal("a dummy repeated")
		}
		seen[string(d)] = true
		// a dummy opens for nobody
		priv, _ := recipient(t)
		if _, err := Unwrap(priv, d, []byte("conv-1/epoch-1")); !errors.Is(err, ErrUnwrap) {
			t.Fatalf("a dummy unwrapped: %v", err)
		}
	}
}

func TestG3ContentCrypto_PadSteps(t *testing.T) {
	for _, c := range []struct{ in, out int }{{0, 1024}, {1, 1024}, {1023, 1024}, {1024, 2048}, {1025, 2048}, {5000, 5120}} {
		b := bytes.Repeat([]byte{0}, c.in) // zeros in the body itself must survive
		p := PadBody(b)
		if len(p) != c.out || len(p)%BodyStep != 0 {
			t.Errorf("%d bytes padded to %d, want %d", c.in, len(p), c.out)
		}
		u, err := UnpadBody(p)
		if err != nil || !bytes.Equal(u, b) {
			t.Errorf("%d bytes: unpad %v", c.in, err)
		}
	}
	if _, err := UnpadBody(make([]byte, 1000)); !errors.Is(err, ErrPadding) {
		t.Errorf("not a whole step: %v", err)
	}
	if _, err := UnpadBody(make([]byte, 1024)); !errors.Is(err, ErrPadding) {
		t.Errorf("no marker: %v", err)
	}
	if _, err := UnpadBody(nil); !errors.Is(err, ErrPadding) {
		t.Errorf("empty: %v", err)
	}
	bad := PadBody([]byte("hi"))
	bad[len(bad)-1] = 1 // a non-zero byte after the marker
	if _, err := UnpadBody(bad); !errors.Is(err, ErrPadding) {
		t.Errorf("junk after the marker: %v", err)
	}
}

func TestG3ContentCrypto_SlotBuckets(t *testing.T) {
	for _, c := range []struct{ n, want int }{{1, 4}, {4, 4}, {5, 8}, {8, 8}, {9, 16}, {16, 16}, {17, 32}, {32, 32}} {
		got, err := PadSlots(c.n)
		if err != nil || got != c.want {
			t.Errorf("PadSlots(%d) = %d, %v; want %d", c.n, got, err, c.want)
		}
	}
	for _, n := range []int{33, 100} {
		if _, err := PadSlots(n); !errors.Is(err, ErrTooManySlots) {
			t.Errorf("PadSlots(%d): %v", n, err)
		}
	}
	for _, n := range []int{0, -1} {
		if _, err := PadSlots(n); !errors.Is(err, ErrNoSlots) {
			t.Errorf("PadSlots(%d): %v", n, err)
		}
	}
}

// Fixed vectors. The AEAD vector is draft-irtf-cfrg-xchacha-03 appendix A.3.1; the commitment is HMAC-SHA256 keyed
// with the content key over "skein-key-commit-v1"; the wrap vector opens under a fixed test recipient key.
func TestG3ContentCrypto_Vectors(t *testing.T) {
	key := key32(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := nonce24(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := mustHex(t, "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e"+
		"c0875924c1c7987947deafd8780acf49")
	ct, err := Seal(key, nonce, pt, aad)
	if err != nil || !bytes.Equal(ct, want) {
		t.Fatalf("seal vector: %v\n got %x", err, ct)
	}
	c := Commitment(key)
	if hex.EncodeToString(c[:]) != "ab827c64763eb249d310ff523a8ae1de8d44b1c44ba16a138fd7247a5eb13315" {
		t.Fatalf("commitment vector: %x", c)
	}
	got, err := Open(key, c, nonce, want, aad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open vector: %v", err)
	}
	priv := mustHex(t, "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b")
	wrapped := mustHex(t, "01"+"2ea51018190c4967bbe3752cdb0d6e8985ad1acf6b640526b1d5affe60edfd70c51f2a40abfaf93e9b4230ad1eccf1f8"+
		"dedc946b4a712bcfffc0453cc934b062c7f825006d23cea8d8e8fe564a1ad6ad")
	k, err := Unwrap(priv, wrapped, []byte("conv-1/epoch-1"))
	if err != nil || k != key {
		t.Fatalf("wrap vector: %v", err)
	}
	if p := PadBody([]byte("hi")); len(p) != 1024 || p[0] != 'h' || p[1] != 'i' || p[2] != 0x80 || p[3] != 0 || p[1023] != 0 {
		t.Fatalf("pad vector: %x", p[:4])
	}
}

// No error says anything about a key, a nonce or a plaintext: every refusal is a fixed sentence.
func TestG3ContentCrypto_NoKeyInErrors(t *testing.T) {
	key := key32(t, "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0")
	priv, pub := recipient(t)
	var nonce [NonceSize]byte
	secret := []byte("plaintext-marker-q7")
	ct, _ := Seal(key, nonce, secret, nil)
	w, _ := Wrap(pub, key, []byte("i"))
	other := randKey(t)
	var errs []error
	_, e := Open(other, Commitment(key), nonce, ct, nil)
	errs = append(errs, e)
	_, e = Open(key, Commitment(key), nonce, ct[:5], nil)
	errs = append(errs, e)
	_, e = Unwrap(priv, w, []byte("other"))
	errs = append(errs, e)
	_, e = Unwrap(priv[:3], w, nil)
	errs = append(errs, e)
	_, e = Wrap(pub[:3], key, nil)
	errs = append(errs, e)
	_, e = Unwrap(priv, w[:9], nil)
	errs = append(errs, e)
	_, e = UnpadBody(append(PadBody(secret)[:1023], 9))
	errs = append(errs, e)
	_, e = PadSlots(99)
	errs = append(errs, e)
	needles := [][]byte{key[:], other[:], priv, pub, secret, w[1:9], ct[:8]}
	for i, err := range errs {
		if err == nil {
			t.Fatalf("case %d: no error", i)
		}
		msg := strings.ToLower(err.Error())
		for _, n := range needles {
			for _, enc := range []string{string(n), hex.EncodeToString(n), base64.StdEncoding.EncodeToString(n), base64.RawURLEncoding.EncodeToString(n)} {
				if len(enc) >= 4 && strings.Contains(msg, strings.ToLower(enc)) {
					t.Errorf("case %d: error %q carries secret material", i, err)
				}
			}
			if len(n) >= 4 && strings.Contains(msg, strings.ToLower(hex.EncodeToString(n[:4]))) {
				t.Errorf("case %d: error %q carries a key prefix", i, err)
			}
		}
	}
}

// R5 and the logging rule: the package has no clock, no timers, no goroutines and no logging.
func TestG3ContentCrypto_NoClockTimersOrLogging(t *testing.T) {
	bad := regexp.MustCompile(`\btime\.|"time"|"log"|\blog\.|\bfmt\.Print|\bgo func|\bgo [a-zA-Z_]+\(`)
	for _, f := range []string{"aead.go", "wrap.go", "pad.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := bad.Find(b); m != nil {
			t.Errorf("%s uses %q", f, m)
		}
	}
}
