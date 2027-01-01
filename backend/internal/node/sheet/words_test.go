package sheet

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"testing"
)

// testSeed builds a deterministic synthetic seed from a tag.
func testSeed(t *testing.T, tag int64) *Seed {
	t.Helper()
	b := make([]byte, seedLen)
	rand.New(rand.NewSource(tag)).Read(b)
	s, err := NewSeed(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func seedBytes(s *Seed) []byte {
	var out []byte
	s.Use(func(b []byte) { out = append([]byte(nil), b...) })
	return out
}

func fixedSheet(t *testing.T) (*Seed, uint32, [8]byte, []string) {
	t.Helper()
	s := testSeed(t, 424242)
	fp := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	return s, 7, fp, Encode(s, 7, fp)
}

func TestG2SheetWords_WordlistShape(t *testing.T) {
	if len(wordList) != 2048 {
		t.Fatalf("want 2048 words, got %d", len(wordList))
	}
	seen := map[string]bool{}
	prefixes := map[string]string{}
	for i, w := range wordList {
		if w == "" || w != strings.ToLower(strings.TrimSpace(w)) {
			t.Fatalf("word %d %q is not lowercase and trimmed", i, w)
		}
		for _, r := range w {
			if r < 'a' || r > 'z' {
				t.Fatalf("word %d %q has a non-letter", i, w)
			}
		}
		if seen[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seen[w] = true
		p := w
		if len(p) > 4 {
			p = p[:4]
		}
		if other, ok := prefixes[p]; ok {
			t.Fatalf("words %q and %q share the prefix %q", other, w, p)
		}
		prefixes[p] = w
	}
}

func TestG2SheetWords_EncodeHas34Words(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	if len(words) != 34 {
		t.Fatalf("want 34 words, got %d", len(words))
	}
	for _, w := range words {
		if !inList(w) {
			t.Fatalf("%q is not in the word list", w)
		}
	}
}

func inList(w string) bool {
	for _, x := range wordList {
		if x == w {
			return true
		}
	}
	return false
}

// TestG2SheetWords_LayoutMatchesSpec rebuilds the words from the layout in the
// plan with big integers, independently of the production bit packing.
func TestG2SheetWords_LayoutMatchesSpec(t *testing.T) {
	s := testSeed(t, 99)
	fp := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	const gen = 0x01020304
	payload := append(seedBytes(s), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(payload[32:], gen)
	payload = append(payload, fp[:]...)
	if len(payload) != 44 {
		t.Fatalf("payload is %d bytes", len(payload))
	}
	sum := sha256.Sum256(append([]byte("skein-sheet-words-v1"), payload...))
	all := append(append([]byte(nil), payload...), sum[:2]...)
	n := new(big.Int).SetBytes(all)
	n.Lsh(n, 6) // six zero pad bits
	mask := big.NewInt(2047)
	want := make([]string, 34)
	for i := 33; i >= 0; i-- {
		idx := new(big.Int).And(n, mask).Int64()
		want[i] = wordList[idx]
		n.Rsh(n, 11)
	}
	got := Encode(s, gen, fp)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("layout differs from the plan:\n got %v\nwant %v", got, want)
	}
}

func TestG2SheetWords_RoundTrip200Seeds(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		s := testSeed(t, int64(1000+i))
		gen := rng.Uint32()
		var fp [8]byte
		rng.Read(fp[:])
		words := Encode(s, gen, fp)
		p, err := Decode(words)
		if err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		if !bytes.Equal(seedBytes(p.Seed), seedBytes(s)) || p.Generation != gen || p.Fingerprint != fp {
			t.Fatalf("seed %d: round trip mismatch", i)
		}
	}
}

func TestG2SheetWords_RoundTripEdgeValues(t *testing.T) {
	for _, gen := range []uint32{0, 1, 0xffffffff} {
		for _, fp := range [][8]byte{{}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}} {
			s := testSeed(t, int64(gen)+5)
			p, err := Decode(Encode(s, gen, fp))
			if err != nil || p.Generation != gen || p.Fingerprint != fp {
				t.Fatalf("gen %d fp %x: %+v %v", gen, fp, p, err)
			}
		}
	}
}

func TestG2SheetWords_EncodeNilSeed(t *testing.T) {
	if got := Encode(nil, 1, [8]byte{}); got != nil {
		t.Fatalf("want nil words for a nil seed, got %v", got)
	}
}

func TestG2SheetWords_ReplacingAnyWordFails(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	for pos := 0; pos < len(words); pos++ {
		replaced := 0
		for step := 1; replaced < 2; step++ {
			idx := (indexOf(words[pos]) + step*97) % 2048
			if wordList[idx] == words[pos] {
				continue
			}
			bad := append([]string(nil), words...)
			bad[pos] = wordList[idx]
			p, err := Decode(bad)
			if !errors.Is(err, ErrChecksum) && !errors.Is(err, ErrPadding) {
				t.Fatalf("position %d replacement %d: want ErrChecksum or ErrPadding, got %v", pos, replaced, err)
			}
			if p.Seed != nil {
				t.Fatalf("position %d: a failed decode returned a seed", pos)
			}
			replaced++
		}
	}
}

func indexOf(w string) int {
	for i, x := range wordList {
		if x == w {
			return i
		}
	}
	return -1
}

func TestG2SheetWords_SwappingAdjacentWordsFails(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	swapped := 0
	for i := 0; i+1 < len(words); i++ {
		if words[i] == words[i+1] {
			continue
		}
		bad := append([]string(nil), words...)
		bad[i], bad[i+1] = bad[i+1], bad[i]
		p, err := Decode(bad)
		if err == nil || p.Seed != nil {
			t.Fatalf("swap at %d was accepted", i)
		}
		swapped++
	}
	if swapped < 30 {
		t.Fatalf("only %d swaps were tried", swapped)
	}
}

func TestG2SheetWords_NonZeroPaddingRefused(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	// The last word carries 5 checksum bits and 6 pad bits. Keep the checksum
	// bits and change only the pad bits.
	last := indexOf(words[33])
	bad := append([]string(nil), words...)
	bad[33] = wordList[last^1]
	if _, err := Decode(bad); !errors.Is(err, ErrPadding) {
		t.Fatalf("want ErrPadding, got %v", err)
	}
	// Changing a checksum bit of the last word is a checksum failure.
	bad[33] = wordList[last^(1<<6)]
	if _, err := Decode(bad); !errors.Is(err, ErrChecksum) {
		t.Fatalf("want ErrChecksum, got %v", err)
	}
}

func TestG2SheetWords_WrongLength(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	for _, in := range [][]string{nil, {}, words[:33], append(append([]string(nil), words...), words[0])} {
		p, err := Decode(in)
		if !errors.Is(err, ErrLength) {
			t.Fatalf("length %d: want ErrLength, got %v", len(in), err)
		}
		if p.Seed != nil {
			t.Fatal("a failed decode returned a seed")
		}
	}
}

func TestG2SheetWords_UnknownWordCarriesIndex(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	for _, pos := range []int{0, 17, 33} {
		bad := append([]string(nil), words...)
		bad[pos] = "zzzznotaword"
		_, err := Decode(bad)
		if !errors.Is(err, ErrUnknownWord) {
			t.Fatalf("want ErrUnknownWord, got %v", err)
		}
		var u *UnknownWordError
		if !errors.As(err, &u) || u.Index != pos {
			t.Fatalf("want index %d, got %+v", pos, u)
		}
		if strings.Contains(err.Error(), "zzzznotaword") {
			t.Fatal("the error repeats the rejected word")
		}
	}
}

func TestG2SheetWords_UppercaseAndSpacesAccepted(t *testing.T) {
	s, gen, fp, words := fixedSheet(t)
	messy := make([]string, len(words))
	for i, w := range words {
		switch i % 3 {
		case 0:
			messy[i] = strings.ToUpper(w)
		case 1:
			messy[i] = "  " + w + "\t\n"
		default:
			messy[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	p, err := Decode(messy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seedBytes(p.Seed), seedBytes(s)) || p.Generation != gen || p.Fingerprint != fp {
		t.Fatal("messy input decoded to a different sheet")
	}
}

func TestG2SheetWords_DecodeDoesNotModifyInput(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	in := append([]string(nil), words...)
	in[0] = strings.ToUpper(in[0])
	cp := append([]string(nil), in...)
	if _, err := Decode(in); err != nil {
		t.Fatal(err)
	}
	if strings.Join(in, ",") != strings.Join(cp, ",") {
		t.Fatal("Decode changed its input")
	}
}

func TestG2SheetWords_QRPayloadRoundTrip(t *testing.T) {
	s, gen, fp, words := fixedSheet(t)
	q := QRPayload(words)
	if !strings.HasPrefix(q, "skein-sheet:1:") {
		t.Fatalf("bad prefix: %q", q)
	}
	if q != "skein-sheet:1:"+strings.Join(words, "-") {
		t.Fatalf("payload is not the words joined by dashes: %q", q)
	}
	p, err := ParseQRPayload(q)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seedBytes(p.Seed), seedBytes(s)) || p.Generation != gen || p.Fingerprint != fp {
		t.Fatal("QR round trip mismatch")
	}
}

func TestG2SheetWords_QRPayloadRefusals(t *testing.T) {
	_, _, _, words := fixedSheet(t)
	good := QRPayload(words)
	cases := map[string]string{
		"empty":        "",
		"no prefix":    strings.Join(words, "-"),
		"wrong prefix": strings.Replace(good, "skein-sheet:1:", "skein-sheet:2:", 1),
		"other scheme": strings.Replace(good, "skein-sheet:1:", "other:1:", 1),
		"short":        QRPayload(words[:33]),
	}
	for name, in := range cases {
		p, err := ParseQRPayload(in)
		if err == nil || p.Seed != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := append([]string(nil), words...)
	bad[3], bad[4] = bad[4], bad[3]
	if _, err := ParseQRPayload(QRPayload(bad)); err == nil {
		t.Error("checksum failure inside a QR payload was accepted")
	}
	if _, err := ParseQRPayload("skein-sheet:1:"); !errors.Is(err, ErrLength) {
		t.Errorf("empty word list: want ErrLength, got %v", err)
	}
}

func TestG2SheetWords_SeedNeverInErrors(t *testing.T) {
	s, _, _, words := fixedSheet(t)
	sb := seedBytes(s)
	forbidden := []string{hex.EncodeToString(sb), fmt.Sprint(sb), fmt.Sprintf("%x", sb[:8]), string(sb)}
	var errs []error
	for pos := 0; pos < len(words); pos++ {
		bad := append([]string(nil), words...)
		bad[pos] = wordList[(indexOf(bad[pos])+5)%2048]
		_, err := Decode(bad)
		errs = append(errs, err)
	}
	_, e1 := Decode(words[:3])
	errs = append(errs, e1)
	unk := append([]string(nil), words...)
	unk[2] = "qqqq"
	_, e2 := Decode(unk)
	errs = append(errs, e2)
	_, e3 := ParseQRPayload("skein-sheet:1:" + strings.Join(words[:30], "-"))
	errs = append(errs, e3)
	for _, err := range errs {
		if err == nil {
			t.Fatal("expected an error")
		}
		for _, f := range forbidden {
			if strings.Contains(err.Error(), f) {
				t.Fatalf("error %q contains seed material", err)
			}
		}
		for _, w := range words {
			if strings.Contains(err.Error(), w) && len(w) > 3 {
				t.Fatalf("error %q repeats a sheet word", err)
			}
		}
	}
}

func TestG2SheetWords_ErrorStringsDoNotLeak(t *testing.T) {
	for _, err := range []error{ErrLength, ErrUnknownWord, ErrChecksum, ErrPadding, ErrQRFormat, &UnknownWordError{Index: 3}} {
		if strings.TrimSpace(err.Error()) == "" {
			t.Fatal("empty error text")
		}
	}
}
