package backup

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// fixed keys: identity 0x44 * 32; the pinned rnd is file key 0x11 * 16,
// ephemeral 0x22 * 32, payload nonce 0x33 * 16.
func g602Identity() []byte { return bytes.Repeat([]byte{0x44}, 32) }

func g602Recipient(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(g602Identity())
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func g602Rnd() io.Reader {
	var b []byte
	b = append(b, bytes.Repeat([]byte{0x11}, 16)...)
	b = append(b, bytes.Repeat([]byte{0x22}, 32)...)
	b = append(b, bytes.Repeat([]byte{0x33}, 16)...)
	return bytes.NewReader(b)
}

func g602Enc(t *testing.T, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Encrypt(&out, bytes.NewReader(plain), g602Recipient(t)); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return out.Bytes()
}

func g602Dec(file []byte) ([]byte, error) {
	var out bytes.Buffer
	err := Decrypt(&out, bytes.NewReader(file), g602Identity())
	return out.Bytes(), err
}

func g602Plain(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

// headerLen is the header plus the payload nonce.
func g602HeaderLen(t *testing.T, file []byte) int {
	t.Helper()
	i := bytes.Index(file, []byte("\n--- "))
	if i < 0 {
		t.Fatal("no MAC line")
	}
	j := bytes.IndexByte(file[i+1:], '\n')
	return i + 1 + j + 1 + nonceSize
}

func TestG602_RoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, ChunkSize, ChunkSize + 1, 1 << 20} {
		plain := g602Plain(n)
		file := g602Enc(t, plain)
		got, err := g602Dec(file)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("n=%d: round trip failed: %v", n, err)
		}
		info, err := CheckHeader(bytes.NewReader(file))
		if err != nil || info.PayloadBytes != uint64(n) {
			t.Fatalf("n=%d: CheckHeader = %+v, %v", n, info, err)
		}
		want := uint64((n + ChunkSize - 1) / ChunkSize)
		if n == 0 {
			want = 1
		}
		if info.Chunks != want {
			t.Fatalf("n=%d: chunks %d, want %d", n, info.Chunks, want)
		}
	}
}

// The vector was computed independently (Python cryptography: X25519,
// HKDF-SHA-256, ChaCha20-Poly1305, HMAC-SHA-256) from the age v1 spec.
const g602Vector = "6167652d656e6372797074696f6e2e6f72672f76310a2d3e20583235353139204436706f54744b495a376c2f536d6f74376c33347a70644f647263426a6a38696f6354504a6e68584479410a6369712f357536676675364d76324b503457365275366b6a616e66785075773572586e4f645862753365490a2d2d2d20726f6d4e55666a6c426650446d574e336f396c626d676a50375566346f456b36516531553532622f7a736b0a33333333333333333333333333333333e5b96782a96d563dc7ba36a691bfd0b51f792f096cf1"

func TestG602_PinnedVector(t *testing.T) {
	r := g602Recipient(t)
	if hex.EncodeToString(r) != "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b" {
		t.Fatal("fixed recipient changed")
	}
	var out bytes.Buffer
	if err := encryptWith(&out, strings.NewReader("pinned"), r, g602Rnd()); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(out.Bytes()) != g602Vector {
		t.Fatalf("file bytes differ from the independent vector:\n%q", out.Bytes())
	}
	want, _ := hex.DecodeString(g602Vector)
	got, err := g602Dec(want)
	if err != nil || string(got) != "pinned" {
		t.Fatalf("vector does not decrypt: %v", err)
	}
}

func TestG602_RefusesShortRecipient(t *testing.T) {
	err := Encrypt(io.Discard, strings.NewReader("x"), make([]byte, 31))
	if !errors.Is(err, ErrBadRecipient) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_RefusesLowOrderRecipient(t *testing.T) {
	one := make([]byte, 32)
	one[0] = 1
	for _, r := range [][]byte{make([]byte, 32), one} {
		var out bytes.Buffer
		err := Encrypt(&out, strings.NewReader("x"), r)
		if !errors.Is(err, ErrLowOrder) {
			t.Fatalf("err = %v", err)
		}
		if out.Len() != 0 {
			t.Fatal("bytes written for a refused recipient")
		}
	}
}

func TestG602_RefusesShortIdentity(t *testing.T) {
	file := g602Enc(t, []byte("x"))
	err := Decrypt(io.Discard, bytes.NewReader(file), make([]byte, 16))
	if !errors.Is(err, ErrBadIdentity) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_RefusesOtherIdentity(t *testing.T) {
	file := g602Enc(t, []byte("x"))
	err := Decrypt(io.Discard, bytes.NewReader(file), bytes.Repeat([]byte{0x45}, 32))
	if !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_RefusesModifiedHeader(t *testing.T) {
	file := g602Enc(t, []byte("backup body"))
	i := bytes.Index(file, []byte("\n--- ")) + 5
	bad := append([]byte{}, file...)
	if bad[i] == 'A' {
		bad[i] = 'B'
	} else {
		bad[i] = 'A'
	}
	if _, err := g602Dec(bad); !errors.Is(err, ErrHeaderMAC) {
		t.Fatalf("modified MAC: err = %v", err)
	}
	bad = append([]byte{}, file...)
	bad[0] = 'b'
	if _, err := g602Dec(bad); !errors.Is(err, ErrHeader) {
		t.Fatalf("modified intro: err = %v", err)
	}
	if _, err := CheckHeader(bytes.NewReader(bad)); !errors.Is(err, ErrHeader) {
		t.Fatalf("CheckHeader on modified intro: err = %v", err)
	}
}

func TestG602_RefusesTruncatedFile(t *testing.T) {
	file := g602Enc(t, g602Plain(ChunkSize+1))
	h := g602HeaderLen(t, file)
	for _, cut := range []int{10, h - 3, h + 5} {
		if _, err := g602Dec(file[:cut]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("cut %d: err = %v", cut, err)
		}
	}
	if _, err := g602Dec(file[:len(file)-1]); !errors.Is(err, ErrChunkAuth) {
		t.Fatalf("cut tag: err = %v", err)
	}
}

func TestG602_RefusesReorderedChunk(t *testing.T) {
	file := g602Enc(t, g602Plain(2*ChunkSize+1))
	h := g602HeaderLen(t, file)
	c0 := append([]byte{}, file[h:h+sealedChunk]...)
	c1 := append([]byte{}, file[h+sealedChunk:h+2*sealedChunk]...)
	bad := append(append(append(append([]byte{}, file[:h]...), c1...), c0...), file[h+2*sealedChunk:]...)
	if _, err := g602Dec(bad); !errors.Is(err, ErrChunkAuth) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_RefusesDroppedChunk(t *testing.T) {
	file := g602Enc(t, g602Plain(2*ChunkSize+1))
	h := g602HeaderLen(t, file)
	middle := append(append([]byte{}, file[:h+sealedChunk]...), file[h+2*sealedChunk:]...)
	if _, err := g602Dec(middle); !errors.Is(err, ErrChunkAuth) {
		t.Fatalf("dropped middle: err = %v", err)
	}
	last := file[:h+2*sealedChunk]
	if _, err := g602Dec(last); !errors.Is(err, ErrLastChunk) {
		t.Fatalf("dropped last: err = %v", err)
	}
}

func TestG602_RefusesMissingLastFlag(t *testing.T) {
	var out bytes.Buffer
	if err := encryptWith(&out, strings.NewReader("pinned"), g602Recipient(t), g602Rnd()); err != nil {
		t.Fatal(err)
	}
	file := out.Bytes()
	h := g602HeaderLen(t, file)
	key, err := derive(bytes.Repeat([]byte{0x11}, 16), file[h-nonceSize:h], "payload")
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	bad := append(append([]byte{}, file[:h]...), aead.Seal(nil, chunkNonce(0, false), []byte("pinned"), nil)...)
	if _, err := g602Dec(bad); !errors.Is(err, ErrLastChunk) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_RefusesDataAfterLastChunk(t *testing.T) {
	file := g602Enc(t, []byte("x"))
	if _, err := g602Dec(append(file, 0)); !errors.Is(err, ErrChunkAuth) {
		t.Fatalf("err = %v", err)
	}
}

func TestG602_CheckHeaderGoodAndCut(t *testing.T) {
	file := g602Enc(t, g602Plain(ChunkSize+1))
	if _, err := CheckHeader(bytes.NewReader(file)); err != nil {
		t.Fatalf("good file: %v", err)
	}
	h := g602HeaderLen(t, file)
	for _, cut := range []int{20, h - 1, h + 3, h + sealedChunk + 10} {
		if _, err := CheckHeader(bytes.NewReader(file[:cut])); !errors.Is(err, ErrTruncated) {
			t.Fatalf("cut %d: err = %v", cut, err)
		}
	}
}

func TestG602_ErrorsCarryNoKeyMaterial(t *testing.T) {
	file := g602Enc(t, []byte("secret-plaintext-marker"))
	bad := append([]byte{}, file...)
	bad[len(bad)-1] ^= 1
	_, err := g602Dec(bad)
	if err == nil {
		t.Fatal("tampered chunk accepted")
	}
	msg := err.Error()
	for _, s := range []string{"secret-plaintext-marker", hex.EncodeToString(g602Identity()), hex.EncodeToString(g602Identity())[:16]} {
		if strings.Contains(msg, s) {
			t.Fatalf("error carries key or plaintext: %q", msg)
		}
	}
}
