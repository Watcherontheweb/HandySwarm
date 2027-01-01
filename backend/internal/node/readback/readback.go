// Package readback implements the small human-check codes used by the node
// read-back and confirmation flows, together with the helpers that pick the
// positions a human is asked to read back and verify the answers.
//
// Every function in this package is pure: the same input always produces the
// same output, and nothing here touches the clock, the network or the disk.
package readback

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"unicode"
)

const (
	// readbackPrefix and confirmPrefix domain-separate the two code families so
	// that identical bytes never yield the same code in both flows.
	readbackPrefix = "skein-readback-v1"
	confirmPrefix  = "skein-confirm-v1"

	// code8DigestBytes is the number of digest bytes behind an eight character
	// base32 code (5 bytes = 40 bits = exactly 8 base32 characters).
	code8DigestBytes = 5
	// confirm6DigestBytes is the number of digest bytes behind a confirmation
	// code (4 bytes = 32 bits = 7 base32 characters, of which the first 6 are
	// used).
	confirm6DigestBytes = 4
	// confirm6Len is the length of a confirmation code.
	confirm6Len = 6
)

// noPad is the RFC 4648 base32 alphabet (A-Z2-7) without padding.
var noPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// Code8 returns the eight character human-check code for a public key. It is
// the first five bytes of SHA-256("skein-readback-v1" || pub) rendered as
// unpadded base32, so the result is always exactly 8 characters from A-Z2-7.
func Code8(pub []byte) string {
	h := sha256.New()
	h.Write([]byte(readbackPrefix))
	h.Write(pub)
	sum := h.Sum(nil)
	return noPad.EncodeToString(sum[:code8DigestBytes])
}

// Confirm6 returns the six character confirmation code for an entry. It is the
// first six characters of the unpadded base32 of the first four bytes of
// SHA-256("skein-confirm-v1" || entryBytes).
func Confirm6(entryBytes []byte) string {
	h := sha256.New()
	h.Write([]byte(confirmPrefix))
	h.Write(entryBytes)
	sum := h.Sum(nil)
	return noPad.EncodeToString(sum[:confirm6DigestBytes])[:confirm6Len]
}

// normalize folds a code for comparison: case is ignored and spaces, hyphens
// and other whitespace separators are dropped, so that a code read aloud in
// groups still matches the canonical form.
func normalize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

// Match reports whether two codes are the same code. Case, spaces and hyphens
// are ignored; the final comparison is constant time so that a caller comparing
// a code against a user supplied answer does not leak how much of it was right.
func Match(a, b string) bool {
	na := normalize(a)
	nb := normalize(b)
	if len(na) != len(nb) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(na), []byte(nb)) == 1
}

// PickPositions returns n distinct positions in [0,total) in ascending order.
// Positions are drawn with rejection sampling over bytes read from r, so the
// distribution is uniform and the caller controls the entropy source. It is an
// error if n is negative, total is negative, or n is greater than total, and
// also if r runs out of bytes before enough positions have been drawn.
func PickPositions(r io.Reader, n, total int) ([]int, error) {
	if n < 0 {
		return nil, errors.New("readback: n must not be negative")
	}
	if total < 0 {
		return nil, errors.New("readback: total must not be negative")
	}
	if n > total {
		return nil, fmt.Errorf("readback: cannot pick %d distinct positions from a total of %d", n, total)
	}
	out := make([]int, 0, n)
	if n == 0 {
		return out, nil
	}

	bound := big.NewInt(int64(total))
	bits := bound.BitLen()
	byteLen := (bits + 7) / 8
	// Bits discarded from the top of the first byte so that the raw draw covers
	// as little of the space above total as possible.
	shift := uint(byteLen*8 - bits)

	buf := make([]byte, byteLen)
	masked := make([]byte, byteLen)
	seen := make(map[int]bool, n)
	val := new(big.Int)

	for len(out) < n {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("readback: entropy source ended early: %v", err)
		}
		for i, b := range buf {
			if i == 0 && shift > 0 {
				b &= byte(0xFF >> shift)
			}
			masked[i] = b
		}
		val.SetBytes(masked)
		if val.Cmp(bound) >= 0 {
			// Rejected draw: try again with a fresh set of bytes.
			continue
		}
		p := int(val.Int64())
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}

	sort.Ints(out)
	return out, nil
}

// CheckWords verifies a read-back: every answer must equal the word at its
// position, ignoring surrounding whitespace and case. The returned error names
// the position that failed but never repeats the expected word, so that a
// failure cannot be logged or shown in a way that reveals the word list.
func CheckWords(words []string, positions []int, answers []string) error {
	if len(positions) != len(answers) {
		return fmt.Errorf("readback: got %d answers for %d positions", len(answers), len(positions))
	}
	for i, p := range positions {
		if p < 0 || p >= len(words) {
			return fmt.Errorf("readback: position %d at index %d is outside the word list", p, i)
		}
		want := strings.TrimSpace(words[p])
		got := strings.TrimSpace(answers[i])
		if !strings.EqualFold(want, got) {
			return fmt.Errorf("readback: answer at position %d does not match", p)
		}
	}
	return nil
}
