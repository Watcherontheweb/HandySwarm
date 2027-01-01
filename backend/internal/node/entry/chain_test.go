package entry

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

func link(t *testing.T, signer Signer, seq uint64, prev string, body string) Entry {
	t.Helper()
	return Entry{
		V:              1,
		Kind:           "test.entry",
		Household:      "household-1",
		Signer:         signer,
		SignerSeq:      seq,
		PrevSignerHash: prev,
		Body:           json.RawMessage(body),
	}
}

var (
	signerA = Signer{Kind: "credential", ID: "credential-1"}
	signerB = Signer{Kind: "node", ID: "node-1"}
)

func TestG2Entry_ChainAcceptsOneTwoThree(t *testing.T) {
	c := NewChains()
	prev := ""
	for seq := uint64(1); seq <= 3; seq++ {
		e := link(t, signerA, seq, prev, `{"n":`+fmt.Sprint(seq)+`}`)
		if err := c.Accept(e); err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		prev = mustHash(t, e)
	}
}

func TestG2Entry_ChainRefusesGap(t *testing.T) {
	c := NewChains()
	e1 := link(t, signerA, 1, "", `{}`)
	if err := c.Accept(e1); err != nil {
		t.Fatal(err)
	}
	e3 := link(t, signerA, 3, mustHash(t, e1), `{}`)
	if err := c.Check(e3); !errors.Is(err, ErrSeqGap) {
		t.Fatalf("want ErrSeqGap, got %v", err)
	}
}

func TestG2Entry_ChainFirstEntryMustBeSeqOne(t *testing.T) {
	c := NewChains()
	if err := c.Check(link(t, signerA, 2, "", `{}`)); !errors.Is(err, ErrSeqGap) {
		t.Fatalf("seq 2 first: want ErrSeqGap, got %v", err)
	}
	if err := c.Check(link(t, signerA, 0, "", `{}`)); !errors.Is(err, ErrSeqGap) {
		t.Fatalf("seq 0 first: want ErrSeqGap, got %v", err)
	}
}

func TestG2Entry_ChainFirstEntryMustHaveEmptyPrev(t *testing.T) {
	c := NewChains()
	if err := c.Check(link(t, signerA, 1, "abcd", `{}`)); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("want ErrBadPrev, got %v", err)
	}
}

func TestG2Entry_ChainRefusesWrongPrev(t *testing.T) {
	c := NewChains()
	e1 := link(t, signerA, 1, "", `{}`)
	if err := c.Accept(e1); err != nil {
		t.Fatal(err)
	}
	bad := link(t, signerA, 2, "00", `{}`)
	if err := c.Check(bad); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("want ErrBadPrev, got %v", err)
	}
	empty := link(t, signerA, 2, "", `{}`)
	if err := c.Check(empty); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("empty prev: want ErrBadPrev, got %v", err)
	}
}

func TestG2Entry_ChainDuplicateCarriesBothHashes(t *testing.T) {
	c := NewChains()
	e1 := link(t, signerA, 1, "", `{"v":1}`)
	if err := c.Accept(e1); err != nil {
		t.Fatal(err)
	}
	rival := link(t, signerA, 1, "", `{"v":2}`)
	err := c.Check(rival)
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("want ErrDuplicate, got %v", err)
	}
	var d *DuplicateError
	if !errors.As(err, &d) {
		t.Fatalf("error does not carry a *DuplicateError: %v", err)
	}
	if d.Existing != mustHash(t, e1) || d.Got != mustHash(t, rival) {
		t.Fatalf("hashes not carried: %+v", d)
	}
	if d.Signer != signerA || d.SignerSeq != 1 {
		t.Fatalf("signer and seq not carried: %+v", d)
	}
}

func TestG2Entry_ChainDuplicateAtOlderSequence(t *testing.T) {
	c := NewChains()
	prev := ""
	var first Entry
	for seq := uint64(1); seq <= 3; seq++ {
		e := link(t, signerA, seq, prev, `{}`)
		if seq == 1 {
			first = e
		}
		if err := c.Accept(e); err != nil {
			t.Fatal(err)
		}
		prev = mustHash(t, e)
	}
	rival := link(t, signerA, 1, "", `{"other":true}`)
	if err := c.Check(rival); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("want ErrDuplicate, got %v", err)
	}
	if err := c.Check(first); !errors.Is(err, ErrReplay) {
		t.Fatalf("identical replay: want ErrReplay, got %v", err)
	}
	if errors.Is(c.Check(first), ErrDuplicate) {
		t.Fatal("an identical replay must not be reported as a duplicate pair")
	}
}

func TestG2Entry_ChainCheckDoesNotUpdateState(t *testing.T) {
	c := NewChains()
	e1 := link(t, signerA, 1, "", `{}`)
	if err := c.Check(e1); err != nil {
		t.Fatal(err)
	}
	if err := c.Check(e1); err != nil {
		t.Fatalf("Check must not record the entry: %v", err)
	}
}

func TestG2Entry_ChainFailedAcceptLeavesStateUnchanged(t *testing.T) {
	c := NewChains()
	e1 := link(t, signerA, 1, "", `{}`)
	if err := c.Accept(e1); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(link(t, signerA, 5, "zz", `{}`)); err == nil {
		t.Fatal("expected a refusal")
	}
	e2 := link(t, signerA, 2, mustHash(t, e1), `{}`)
	if err := c.Accept(e2); err != nil {
		t.Fatalf("chain was damaged by a refused entry: %v", err)
	}
}

func TestG2Entry_ChainRefusesUnhashableEntry(t *testing.T) {
	c := NewChains()
	bad := link(t, signerA, 1, "", `{"n":1.5}`)
	if err := c.Check(bad); err == nil {
		t.Fatal("expected an error for an unhashable entry")
	}
}

func TestG2Entry_TwoSignersMayShareASequenceNumber(t *testing.T) {
	c := NewChains()
	a1 := link(t, signerA, 1, "", `{"who":"a"}`)
	b1 := link(t, signerB, 1, "", `{"who":"b"}`)
	if err := c.Accept(a1); err != nil {
		t.Fatal(err)
	}
	if err := c.Accept(b1); err != nil {
		t.Fatalf("a second signer with seq 1 was refused: %v", err)
	}
	// Same id under a different kind is a different signer too.
	same := Signer{Kind: "session", ID: signerA.ID}
	if err := c.Accept(link(t, same, 1, "", `{}`)); err != nil {
		t.Fatalf("same id, other kind: %v", err)
	}
}

func shuffled(src []Entry, rng *rand.Rand) []Entry {
	out := append([]Entry(nil), src...)
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func duplicateFixture(t *testing.T) []Entry {
	t.Helper()
	other := Signer{Kind: "credential", ID: "credential-2"}
	return []Entry{
		link(t, signerA, 1, "", `{"v":"a"}`),
		link(t, signerA, 1, "", `{"v":"b"}`),
		link(t, signerA, 1, "", `{"v":"c"}`), // three-way fork: three pairs
		link(t, signerA, 2, "x", `{"v":"d"}`),
		link(t, signerA, 2, "x", `{"v":"e"}`),
		link(t, signerA, 3, "x", `{"v":"lonely"}`),
		link(t, signerB, 1, "", `{"v":"f"}`),
		link(t, signerB, 1, "", `{"v":"g"}`),
		link(t, other, 1, "", `{"v":"h"}`),
		link(t, other, 1, "", `{"v":"h"}`), // identical copy: not a duplicate pair
		link(t, Signer{Kind: "session", ID: signerA.ID}, 1, "", `{"v":"i"}`),
	}
}

func TestG2Entry_FindDuplicatesContent(t *testing.T) {
	pairs := FindDuplicates(duplicateFixture(t))
	if len(pairs) != 5 {
		t.Fatalf("want 5 pairs (3 + 1 + 1), got %d: %+v", len(pairs), pairs)
	}
	for i, p := range pairs {
		if p.First >= p.Second {
			t.Errorf("pair %d not ordered by hash: %+v", i, p)
		}
		if i > 0 {
			q := pairs[i-1]
			less := q.Signer.Kind < p.Signer.Kind ||
				(q.Signer.Kind == p.Signer.Kind && (q.Signer.ID < p.Signer.ID ||
					(q.Signer.ID == p.Signer.ID && (q.SignerSeq < p.SignerSeq ||
						(q.SignerSeq == p.SignerSeq && (q.First < p.First ||
							(q.First == p.First && q.Second < p.Second)))))))
			if !less {
				t.Errorf("pairs %d and %d out of order", i-1, i)
			}
		}
	}
}

func TestG2Entry_FindDuplicatesDeterministicOver50Shuffles(t *testing.T) {
	in := duplicateFixture(t)
	want := FindDuplicates(in)
	if len(want) == 0 {
		t.Fatal("fixture produced no pairs")
	}
	rng := rand.New(rand.NewSource(20261214))
	for i := 0; i < 50; i++ {
		got := FindDuplicates(shuffled(in, rng))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("shuffle %d changed the result:\n got %+v\nwant %+v", i, got, want)
		}
	}
}

func TestG2Entry_FindDuplicatesNoneForHonestInput(t *testing.T) {
	var in []Entry
	prev := ""
	for seq := uint64(1); seq <= 4; seq++ {
		e := link(t, signerA, seq, prev, `{}`)
		prev = mustHash(t, e)
		in = append(in, e)
	}
	in = append(in, link(t, signerB, 1, "", `{}`))
	if got := FindDuplicates(in); len(got) != 0 {
		t.Fatalf("want no pairs, got %+v", got)
	}
	if got := FindDuplicates(nil); len(got) != 0 {
		t.Fatalf("nil input: got %+v", got)
	}
}

func TestG2Entry_FindDuplicatesIgnoresSignatureDifferences(t *testing.T) {
	a := link(t, signerA, 1, "", `{"same":true}`)
	b := a
	b.Signatures = []Signature{{Signer: signerA, Alg: "es256", Sig: []byte{9}}}
	if got := FindDuplicates([]Entry{a, b}); len(got) != 0 {
		t.Fatalf("two copies with different signatures are one entry, got %+v", got)
	}
}
