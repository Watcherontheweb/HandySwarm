package entry

import (
	"errors"
	"fmt"
	"sort"
)

// Errors reported by Chains.Check. Compare with errors.Is.
var (
	// ErrSeqGap reports a signer sequence number that is not the next one.
	ErrSeqGap = errors.New("entry: signer sequence gap")
	// ErrBadPrev reports a previous-signer hash that does not match the chain.
	ErrBadPrev = errors.New("entry: previous signer hash mismatch")
	// ErrDuplicate reports a second, different entry for a signer and sequence
	// number already used. The error is a *DuplicateError carrying both hashes.
	ErrDuplicate = errors.New("entry: duplicate signer sequence")
	// ErrReplay reports an entry that was already accepted (same signer, same
	// sequence number, same hash). It is not a duplicate pair.
	ErrReplay = errors.New("entry: entry already accepted")
)

// DuplicateError is the concrete error behind ErrDuplicate.
type DuplicateError struct {
	Signer    Signer
	SignerSeq uint64
	Existing  string // hash of the entry already accepted
	Got       string // hash of the refused entry
}

func (d *DuplicateError) Error() string {
	return fmt.Sprintf("%v: %s/%s seq %d: have %s, got %s",
		ErrDuplicate, d.Signer.Kind, d.Signer.ID, d.SignerSeq, d.Existing, d.Got)
}

// Is makes errors.Is(err, ErrDuplicate) true.
func (d *DuplicateError) Is(target error) bool { return target == ErrDuplicate }

// chainState is what Chains remembers about one signer. hashes[i] is the hash
// of the entry with signer_seq i+1, so len(hashes) is the last sequence number.
type chainState struct {
	hashes []string
}

// Chains tracks the per-signer chains: each signer's entries run 1, 2, 3, and
// each entry names the hash of the one before it. The zero value is ready to
// use. A Chains is not safe for concurrent use.
type Chains struct {
	signers map[Signer]*chainState
}

// NewChains returns an empty Chains.
func NewChains() *Chains { return &Chains{} }

// Check reports whether e may be the next entry of its signer's chain. It
// never changes the state.
//
// The first entry of a signer has sequence 1 and an empty PrevSignerHash. Every
// later entry has sequence last+1 and the previous entry's hash.
func (c *Chains) Check(e Entry) error {
	h, err := Hash(e)
	if err != nil {
		return err
	}
	var hashes []string
	if st := c.signers[e.Signer]; st != nil {
		hashes = st.hashes
	}
	last := uint64(len(hashes))
	switch {
	case e.SignerSeq == 0:
		return fmt.Errorf("%w: sequence numbers start at 1", ErrSeqGap)
	case e.SignerSeq <= last:
		have := hashes[e.SignerSeq-1]
		if have == h {
			return ErrReplay
		}
		return &DuplicateError{Signer: e.Signer, SignerSeq: e.SignerSeq, Existing: have, Got: h}
	case e.SignerSeq != last+1:
		return fmt.Errorf("%w: have %d, got %d", ErrSeqGap, last, e.SignerSeq)
	}
	want := ""
	if last > 0 {
		want = hashes[last-1]
	}
	if e.PrevSignerHash != want {
		return ErrBadPrev
	}
	return nil
}

// Accept runs Check and, only when it passes, records e as the signer's latest
// entry.
func (c *Chains) Accept(e Entry) error {
	if err := c.Check(e); err != nil {
		return err
	}
	h, err := Hash(e)
	if err != nil {
		return err
	}
	if c.signers == nil {
		c.signers = make(map[Signer]*chainState)
	}
	st := c.signers[e.Signer]
	if st == nil {
		st = &chainState{}
		c.signers[e.Signer] = st
	}
	st.hashes = append(st.hashes, h)
	return nil
}

// Pair is two different entries by one signer with one sequence number. First
// and Second are entry hashes with First < Second.
type Pair struct {
	Signer    Signer
	SignerSeq uint64
	First     string
	Second    string
}

// FindDuplicates returns every pair of different entries that share a signer
// kind, signer id and signer_seq. Copies of the same entry (same hash) are one
// entry. Each pair is ordered by hash and the result is sorted by signer kind,
// signer id, sequence number, first hash, second hash, so the answer does not
// depend on the input order. An entry that cannot be hashed is skipped.
func FindDuplicates(entries []Entry) []Pair {
	type key struct {
		signer Signer
		seq    uint64
	}
	groups := make(map[key]map[string]struct{})
	for _, e := range entries {
		h, err := Hash(e)
		if err != nil {
			continue
		}
		k := key{e.Signer, e.SignerSeq}
		if groups[k] == nil {
			groups[k] = make(map[string]struct{})
		}
		groups[k][h] = struct{}{}
	}
	var out []Pair
	for k, set := range groups {
		if len(set) < 2 {
			continue
		}
		hashes := make([]string, 0, len(set))
		for h := range set {
			hashes = append(hashes, h)
		}
		sort.Strings(hashes)
		for i := 0; i < len(hashes); i++ {
			for j := i + 1; j < len(hashes); j++ {
				out = append(out, Pair{Signer: k.signer, SignerSeq: k.seq, First: hashes[i], Second: hashes[j]})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Signer.Kind != b.Signer.Kind {
			return a.Signer.Kind < b.Signer.Kind
		}
		if a.Signer.ID != b.Signer.ID {
			return a.Signer.ID < b.Signer.ID
		}
		if a.SignerSeq != b.SignerSeq {
			return a.SignerSeq < b.SignerSeq
		}
		if a.First != b.First {
			return a.First < b.First
		}
		return a.Second < b.Second
	})
	return out
}
