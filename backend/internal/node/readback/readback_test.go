package readback

import (
	"bytes"
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

const testBase32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// lcgReader is a deterministic io.Reader that never returns io.EOF. It exists
// so that PickPositions can be exercised against a fixed byte stream.
type lcgReader struct {
	state uint64
}

func newLCG(seed uint64) *lcgReader {
	return &lcgReader{state: seed*6364136223846793005 + 1442695040888963407}
}

func (l *lcgReader) Read(p []byte) (int, error) {
	for i := range p {
		l.state = l.state*6364136223846793005 + 1442695040888963407
		p[i] = byte(l.state >> 33)
	}
	return len(p), nil
}

func fixedStream(seed uint64, size int) []byte {
	buf := make([]byte, size)
	newLCG(seed).Read(buf)
	return buf
}

func requireAlphabet(t *testing.T, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(testBase32Alphabet, rune(s[i])) {
			t.Fatalf("code %q contains a character outside the base32 alphabet at index %d", s, i)
		}
	}
}

func requireValidPositions(t *testing.T, got []int, n, total int) {
	t.Helper()
	if len(got) != n {
		t.Fatalf("PickPositions returned %d positions, want %d", len(got), n)
	}
	seen := make(map[int]bool, n)
	for i, v := range got {
		if v < 0 || v >= total {
			t.Fatalf("position %d is outside [0,%d)", v, total)
		}
		if seen[v] {
			t.Fatalf("position %d is repeated", v)
		}
		seen[v] = true
		if i > 0 && got[i-1] >= v {
			t.Fatalf("positions are not strictly ascending at index %d", i)
		}
	}
}

func positionKey(ps []int) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

func TestG2Readback_Code8Stable(t *testing.T) {
	pub := []byte("device-1")
	first := Code8(pub)
	second := Code8(pub)
	if first != second {
		t.Fatal("Code8 is not stable for the same key")
	}
	if len(first) != 8 {
		t.Fatalf("Code8 has length %d, want 8", len(first))
	}
	requireAlphabet(t, first)
}

func TestG2Readback_Code8DiffersOnFlippedBit(t *testing.T) {
	pub := []byte("device-1")
	flipped := append([]byte(nil), pub...)
	flipped[0] ^= 0x01
	if Code8(pub) == Code8(flipped) {
		t.Fatal("Code8 did not change when a single key bit flipped")
	}
}

func TestG2Readback_Code8DiffersAcrossKeys(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		seen[Code8([]byte("device-"+string(rune('a'+i))))] = true
	}
	if len(seen) < 2 {
		t.Fatal("Code8 produced the same code for every synthetic key")
	}
}

func TestG2Readback_MatchTolerance(t *testing.T) {
	code := Code8([]byte("device-1"))

	if !Match(code, code) {
		t.Fatal("Match rejected a code against itself")
	}
	if !Match(strings.ToLower(code), code) {
		t.Fatal("Match did not ignore case")
	}
	if !Match(strings.ToUpper(code), strings.ToLower(code)) {
		t.Fatal("Match did not fold case on both sides")
	}
	if !Match(code[:4]+" "+code[4:], code) {
		t.Fatal("Match did not ignore a space")
	}
	if !Match(code[:4]+"-"+code[4:], code) {
		t.Fatal("Match did not ignore a hyphen")
	}
	if !Match(" "+code[:4]+" - "+code[4:]+"\t", strings.ToLower(code)) {
		t.Fatal("Match did not ignore a mix of separators and case")
	}
	if Match(code, Code8([]byte("device-2"))) {
		t.Fatal("Match accepted two different codes")
	}
	if Match(code, code[:7]) {
		t.Fatal("Match accepted a truncated code")
	}
	if Match(code, code[:4]+"X"+code[5:]) {
		t.Fatal("Match accepted a single substituted character")
	}
}

func TestG2Readback_Confirm6Stable(t *testing.T) {
	entry := []byte("owner-1")
	first := Confirm6(entry)
	second := Confirm6(entry)
	if first != second {
		t.Fatal("Confirm6 is not stable for the same entry")
	}
	if len(first) != 6 {
		t.Fatalf("Confirm6 has length %d, want 6", len(first))
	}
	requireAlphabet(t, first)
}

func TestG2Readback_Confirm6VariesAcrossEntries(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		seen[Confirm6([]byte("entry-"+string(rune('a'+i))))] = true
	}
	if len(seen) < 2 {
		t.Fatal("Confirm6 produced the same code for every synthetic entry")
	}
}

func TestG2Readback_Confirm6DiffersFromCode8(t *testing.T) {
	same := []byte("device-1")
	if Confirm6(same) == Code8(same) {
		t.Fatal("Confirm6 and Code8 produced the same string for the same bytes")
	}
}

func TestG2Readback_PickPositionsDistinctAscending(t *testing.T) {
	cases := []struct {
		n     int
		total int
	}{
		{0, 10},
		{1, 1},
		{1, 10},
		{5, 10},
		{10, 10},
		{7, 1000},
		{3, 256},
	}
	for _, tc := range cases {
		got, err := PickPositions(newLCG(uint64(tc.n)+7), tc.n, tc.total)
		if err != nil {
			t.Fatalf("PickPositions(n=%d,total=%d) returned an error: %v", tc.n, tc.total, err)
		}
		requireValidPositions(t, got, tc.n, tc.total)
	}
}

func TestG2Readback_PickPositionsZeroTotal(t *testing.T) {
	got, err := PickPositions(newLCG(1), 0, 0)
	if err != nil {
		t.Fatalf("PickPositions(0,0) returned an error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("PickPositions(0,0) returned %d positions, want 0", len(got))
	}
}

func TestG2Readback_PickPositionsVariesBetweenReaders(t *testing.T) {
	const trials = 20
	setA := make(map[string]bool, trials)
	setB := make(map[string]bool, trials)
	var firstA, firstB []int
	for i := 0; i < trials; i++ {
		a, err := PickPositions(rand.New(rand.NewSource(int64(i)+1)), 5, 100)
		if err != nil {
			t.Fatalf("PickPositions with reader A returned an error: %v", err)
		}
		requireValidPositions(t, a, 5, 100)
		setA[positionKey(a)] = true
		if i == 0 {
			firstA = a
		}

		b, err := PickPositions(rand.New(rand.NewSource(int64(i)+1000)), 5, 100)
		if err != nil {
			t.Fatalf("PickPositions with reader B returned an error: %v", err)
		}
		requireValidPositions(t, b, 5, 100)
		setB[positionKey(b)] = true
		if i == 0 {
			firstB = b
		}
	}
	if len(setA) < 2 {
		t.Fatal("reader A produced the same position set on every trial")
	}
	if len(setB) < 2 {
		t.Fatal("reader B produced the same position set on every trial")
	}
	if positionKey(firstA) == positionKey(firstB) {
		t.Fatal("the two random readers produced identical position sets")
	}
}

func TestG2Readback_PickPositionsFixedStream(t *testing.T) {
	stream := fixedStream(99, 4096)
	first, err := PickPositions(bytes.NewReader(stream), 8, 1000)
	if err != nil {
		t.Fatalf("PickPositions on a fixed stream returned an error: %v", err)
	}
	second, err := PickPositions(bytes.NewReader(stream), 8, 1000)
	if err != nil {
		t.Fatalf("PickPositions on a fixed stream returned an error: %v", err)
	}
	requireValidPositions(t, first, 8, 1000)
	if positionKey(first) != positionKey(second) {
		t.Fatal("a fixed byte stream did not produce fixed positions")
	}
}

func TestG2Readback_PickPositionsShortStream(t *testing.T) {
	_, err := PickPositions(bytes.NewReader([]byte{1, 2}), 5, 1000)
	if err == nil {
		t.Fatal("PickPositions accepted a stream that ran out of bytes")
	}
}

func TestG2Readback_PickPositionsTooMany(t *testing.T) {
	_, err := PickPositions(newLCG(7), 11, 10)
	if err == nil {
		t.Fatal("PickPositions accepted n greater than total")
	}
	if !strings.Contains(err.Error(), "total") {
		t.Fatal("PickPositions error for n greater than total does not mention total")
	}
}

func TestG2Readback_PickPositionsNegativeN(t *testing.T) {
	_, err := PickPositions(newLCG(7), -1, 10)
	if err == nil {
		t.Fatal("PickPositions accepted a negative n")
	}
}

func TestG2Readback_PickPositionsNegativeTotal(t *testing.T) {
	_, err := PickPositions(newLCG(7), 1, -10)
	if err == nil {
		t.Fatal("PickPositions accepted a negative total")
	}
}

func TestG2Readback_CheckWordsRight(t *testing.T) {
	words := []string{"word-a", "word-b", "word-c", "word-d"}
	positions := []int{0, 2, 3}
	answers := []string{" word-a ", "WORD-C", "word-d"}
	if err := CheckWords(words, positions, answers); err != nil {
		t.Fatalf("CheckWords rejected a correct answer set: %v", err)
	}
}

func TestG2Readback_CheckWordsEmpty(t *testing.T) {
	if err := CheckWords(nil, nil, nil); err != nil {
		t.Fatalf("CheckWords rejected an empty check: %v", err)
	}
}

func TestG2Readback_CheckWordsWrong(t *testing.T) {
	words := []string{"word-a", "word-b", "word-c"}
	err := CheckWords(words, []int{0, 1, 2}, []string{"word-a", "word-zz", "word-c"})
	if err == nil {
		t.Fatal("CheckWords accepted a wrong answer")
	}
	if !strings.Contains(err.Error(), "1") {
		t.Fatal("CheckWords error does not name the failing position")
	}
}

func TestG2Readback_CheckWordsShortList(t *testing.T) {
	words := []string{"word-a", "word-b"}
	if err := CheckWords(words, []int{0, 1}, []string{"word-a"}); err == nil {
		t.Fatal("CheckWords accepted fewer answers than positions")
	}
	if err := CheckWords(words, []int{0}, []string{"word-a", "word-b"}); err == nil {
		t.Fatal("CheckWords accepted more answers than positions")
	}
}

func TestG2Readback_CheckWordsPositionOutOfRange(t *testing.T) {
	words := []string{"word-a", "word-b"}
	if err := CheckWords(words, []int{0, 5}, []string{"word-a", "word-b"}); err == nil {
		t.Fatal("CheckWords accepted a position outside the word list")
	}
	if err := CheckWords(words, []int{-1}, []string{"word-a"}); err == nil {
		t.Fatal("CheckWords accepted a negative position")
	}
}

func TestG2Readback_CheckWordsErrorHidesWord(t *testing.T) {
	words := []string{"word-a", "word-b", "word-c"}
	err := CheckWords(words, []int{0, 1, 2}, []string{"word-a", "nope", "word-c"})
	if err == nil {
		t.Fatal("CheckWords accepted a wrong answer")
	}
	msg := err.Error()
	for _, w := range words {
		if strings.Contains(msg, w) {
			t.Fatal("CheckWords error text contains an expected word")
		}
	}
	if !strings.Contains(msg, "1") {
		t.Fatal("CheckWords error does not name the failing position")
	}
}
