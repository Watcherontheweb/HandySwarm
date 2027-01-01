// Package sheet holds the recovery-sheet seed and derives the node keys from
// it. The seed lives only in memory: it is never written to disk, logged or
// printed.
package sheet

import (
	"errors"
	"fmt"
	"io"
)

// seedLen is the size of the recovery-sheet seed in bytes.
const seedLen = 32

// Seed is an opaque recovery-sheet seed. The bytes live in a heap array so
// that Zero can overwrite them in place. No method of Seed prints the bytes.
type Seed struct {
	b      []byte
	locked bool
}

// NewSeed reads seedLen bytes from r. Production passes crypto/rand.Reader.
func NewSeed(r io.Reader) (*Seed, error) {
	if r == nil {
		return nil, errors.New("sheet: nil reader")
	}
	b := make([]byte, seedLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	s := &Seed{b: b}
	s.lockMemory()
	return s, nil
}

// Use runs f on the live seed bytes. f must not retain the slice.
func (s *Seed) Use(f func(b []byte)) {
	if s == nil || f == nil {
		return
	}
	f(s.b)
}

// Zero overwrites the seed bytes with zeros.
func (s *Seed) Zero() {
	if s == nil {
		return
	}
	for i := range s.b {
		s.b[i] = 0
	}
}

// Locked reports whether the seed memory was locked. Locking is best effort
// and never fatal; on platforms without a lock implementation Locked is false.
func (s *Seed) Locked() bool {
	return s != nil && s.locked
}

// String never prints the seed bytes.
func (s Seed) String() string { return "[sheet seed]" }

// GoString never prints the seed bytes.
func (s Seed) GoString() string { return "[sheet seed]" }

// Format never prints the seed bytes for any verb.
func (s Seed) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, "[sheet seed]")
}

// MarshalJSON always fails: the seed must never be serialised.
func (s Seed) MarshalJSON() ([]byte, error) {
	return nil, errors.New("sheet: seed must not be serialised")
}
