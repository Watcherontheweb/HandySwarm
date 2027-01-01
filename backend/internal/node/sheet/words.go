package sheet

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Layout of the paper sheet text (plan 3.9):
//
//	payload  = seed(32) | generation(4, big-endian) | fingerprint(8)   44 bytes
//	checksum = first 2 bytes of SHA-256("skein-sheet-words-v1" || payload)
//	bits     = payload | checksum, then 6 zero pad bits  = 374 bits
//
// The 374 bits are read as 34 words of 11 bits each, most significant bit
// first, each word an index into the embedded 2048 word list.
const (
	payloadLen   = seedLen + 4 + 8
	checksumLen  = 2
	wordBits     = 11
	wordCount    = 34
	padBits      = wordCount*wordBits - (payloadLen+checksumLen)*8
	streamLen    = (wordCount*wordBits + 7) / 8 // bytes needed to hold every word bit
	checksumTag  = "skein-sheet-words-v1"
	qrPrefix     = "skein-sheet:1:"
	wordListSize = 1 << wordBits
)

//go:embed wordlist.txt
var wordListText string

var (
	wordList  = loadWordList(wordListText)
	wordIndex = buildWordIndex(wordList)
)

// Errors reported by Decode and ParseQRPayload. Compare with errors.Is. None of
// them ever includes seed bytes or the words that were typed.
var (
	// ErrLength reports a word list that does not have exactly 34 words.
	ErrLength = errors.New("sheet: a recovery sheet has exactly 34 words")
	// ErrUnknownWord reports a word that is not in the word list. The error is
	// an *UnknownWordError carrying the position of the word.
	ErrUnknownWord = errors.New("sheet: word is not in the word list")
	// ErrChecksum reports words whose checksum does not match.
	ErrChecksum = errors.New("sheet: checksum mismatch")
	// ErrPadding reports non-zero padding bits.
	ErrPadding = errors.New("sheet: padding bits are not zero")
	// ErrQRFormat reports a QR payload that does not start with "skein-sheet:1:".
	ErrQRFormat = errors.New("sheet: not a version 1 sheet QR payload")
)

// UnknownWordError is the concrete error behind ErrUnknownWord. Index is the
// zero-based position of the word in the input. The word itself is left out so
// that a mistyped sheet word is never copied into a log line.
type UnknownWordError struct {
	Index int
}

func (e *UnknownWordError) Error() string {
	return fmt.Sprintf("%v (position %d)", ErrUnknownWord, e.Index+1)
}

// Is makes errors.Is(err, ErrUnknownWord) true.
func (e *UnknownWordError) Is(target error) bool { return target == ErrUnknownWord }

// Parsed is a decoded sheet. The caller owns Seed and should Zero it when done.
type Parsed struct {
	Seed        *Seed
	Generation  uint32
	Fingerprint [8]byte
}

func loadWordList(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if w := strings.TrimSpace(line); w != "" {
			out = append(out, w)
		}
	}
	if len(out) != wordListSize {
		panic("sheet: embedded word list does not have 2048 words")
	}
	return out
}

func buildWordIndex(list []string) map[string]uint16 {
	m := make(map[string]uint16, len(list))
	for i, w := range list {
		if _, dup := m[w]; dup {
			panic("sheet: embedded word list has a duplicate word")
		}
		m[w] = uint16(i)
	}
	return m
}

func checksum(payload []byte) [checksumLen]byte {
	h := sha256.New()
	h.Write([]byte(checksumTag))
	h.Write(payload)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	var out [checksumLen]byte
	copy(out[:], sum[:checksumLen])
	return out
}

// Encode renders the seed, generation and genesis fingerprint as 34 words. It
// reads the seed through Use and returns nil for a nil seed.
func Encode(seed *Seed, generation uint32, fp [8]byte) []string {
	if seed == nil {
		return nil
	}
	var stream [streamLen]byte
	ok := false
	seed.Use(func(b []byte) {
		if len(b) != seedLen {
			return
		}
		copy(stream[:seedLen], b)
		ok = true
	})
	if !ok {
		return nil
	}
	binary.BigEndian.PutUint32(stream[seedLen:], generation)
	copy(stream[seedLen+4:], fp[:])
	sum := checksum(stream[:payloadLen])
	copy(stream[payloadLen:], sum[:])
	// stream[payloadLen+checksumLen:] is still zero: the pad bits.
	words := make([]string, wordCount)
	for i := range words {
		words[i] = wordList[readBits(stream[:], i*wordBits)]
	}
	clear(stream[:])
	return words
}

// readBits reads wordBits bits starting at bit offset off, most significant
// bit first.
func readBits(stream []byte, off int) int {
	v := 0
	for i := 0; i < wordBits; i++ {
		bit := off + i
		v = v<<1 | int(stream[bit/8]>>(7-uint(bit%8))&1)
	}
	return v
}

// writeBits stores the low wordBits bits of v at bit offset off.
func writeBits(stream []byte, off, v int) {
	for i := 0; i < wordBits; i++ {
		bit := off + i
		if v>>(wordBits-1-i)&1 == 1 {
			stream[bit/8] |= 1 << (7 - uint(bit%8))
		}
	}
}

// Decode parses 34 sheet words. Each word is trimmed and lower-cased first. On
// any error it returns a zero Parsed and clears everything it built, so a
// failed decode never hands back a seed.
func Decode(words []string) (Parsed, error) {
	if len(words) != wordCount {
		return Parsed{}, ErrLength
	}
	var stream [streamLen]byte
	defer clear(stream[:])
	for i, w := range words {
		idx, ok := wordIndex[strings.ToLower(strings.TrimSpace(w))]
		if !ok {
			return Parsed{}, &UnknownWordError{Index: i}
		}
		writeBits(stream[:], i*wordBits, int(idx))
	}
	want := checksum(stream[:payloadLen])
	if subtle.ConstantTimeCompare(want[:], stream[payloadLen:payloadLen+checksumLen]) != 1 {
		return Parsed{}, ErrChecksum
	}
	// The pad bits are the last padBits bits of the 374 word bits; any bits of
	// the final byte after them are not part of a word and stay zero.
	if stream[streamLen-1] != 0 {
		return Parsed{}, ErrPadding
	}
	seed, err := NewSeed(bytes.NewReader(stream[:seedLen]))
	if err != nil {
		return Parsed{}, err
	}
	p := Parsed{Seed: seed, Generation: binary.BigEndian.Uint32(stream[seedLen:])}
	copy(p.Fingerprint[:], stream[seedLen+4:payloadLen])
	return p, nil
}

// QRPayload returns the text a QR code carries for the sheet: the prefix
// "skein-sheet:1:" and the words joined by "-". No image is drawn here.
func QRPayload(words []string) string {
	return qrPrefix + strings.Join(words, "-")
}

// ParseQRPayload reverses QRPayload and runs Decode on the words.
func ParseQRPayload(s string) (Parsed, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(strings.ToLower(s), qrPrefix) {
		return Parsed{}, ErrQRFormat
	}
	return Decode(strings.Split(s[len(qrPrefix):], "-"))
}
