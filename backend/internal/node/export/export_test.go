package export

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	seed[31] = 9
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func otherKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 11
	seed[31] = 13
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey)
}

func chainEntries(t *testing.T, priv ed25519.PrivateKey, n int) ([]entry.Entry, []string) {
	t.Helper()
	var es []entry.Entry
	var hashes []string
	for i := 0; i < n; i++ {
		parents := []string{}
		if len(hashes) > 0 {
			parents = []string{hashes[len(hashes)-1]}
		}
		e := entry.Entry{
			V:         1,
			Kind:      "test.things",
			Household: "household-1",
			Signer:    entry.Signer{Kind: entry.SignerNode, ID: "node-a"},
			SignerSeq: uint64(i),
			Parents:   parents,
			Body:      json.RawMessage(`{"seq":` + strconv.Itoa(i) + `}`),
		}
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, priv); err != nil {
			t.Fatalf("sign: %v", err)
		}
		h, err := entry.Hash(e)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		es = append(es, e)
		hashes = append(hashes, h)
	}
	return es, hashes
}

func writeExport(t *testing.T, entries []entry.Entry, base string, priv ed25519.PrivateKey) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, entries, base, priv); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return buf.Bytes()
}

func TestG3Export_FullRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 3)
	data := writeExport(t, es, "", priv)
	base, got, err := Read(bytes.NewReader(data), pub)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if base != "" {
		t.Fatalf("base = %q, want empty for a full export", base)
	}
	if len(got) != len(es) {
		t.Fatalf("got %d entries, want %d", len(got), len(es))
	}
	for i := range got {
		h, err := entry.Hash(got[i])
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		if h != hashes[i] {
			t.Fatalf("entry %d hash = %s, want %s", i, h, hashes[i])
		}
	}
}

func TestG3Export_IncrementalRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 3)
	_ = writeExport(t, es[:2], "", priv)
	data := writeExport(t, es[2:], hashes[1], priv)
	base, got, err := Read(bytes.NewReader(data), pub)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if base != hashes[1] {
		t.Fatalf("base = %s, want %s", base, hashes[1])
	}
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1", len(got))
	}
	h, err := entry.Hash(got[0])
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if h != hashes[2] {
		t.Fatalf("entry hash = %s, want %s", h, hashes[2])
	}
}

func TestG3Export_RefusesVersion(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, es, "", priv)
	tampered := strings.Replace(string(data), `"v":1`, `"v":2`, 1)
	_, _, err := Read(strings.NewReader(tampered), pub)
	if !errors.Is(err, ErrVersion) {
		t.Fatalf("err = %v, want ErrVersion", err)
	}
}

func TestG3Export_RefusesCountMismatch(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, es, "", priv)
	tampered := strings.Replace(string(data), `"count":2`, `"count":3`, 1)
	_, _, err := Read(strings.NewReader(tampered), pub)
	if !errors.Is(err, ErrCount) {
		t.Fatalf("err = %v, want ErrCount", err)
	}
}

func TestG3Export_RefusesFlippedByte(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, es, "", priv)
	tampered := strings.Replace(string(data), `"household-1"`, `"household-2"`, 1)
	_, _, err := Read(strings.NewReader(tampered), pub)
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

func TestG3Export_RefusesReorderedEntry(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, []entry.Entry{es[1], es[0]}, "", priv)
	_, _, err := Read(strings.NewReader(string(data)), pub)
	if !errors.Is(err, ErrChain) {
		t.Fatalf("err = %v, want ErrChain", err)
	}
}

func TestG3Export_RefusesBrokenChain(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	broken := entry.Entry{
		V:         1,
		Kind:      "test.things",
		Household: "household-1",
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: "node-a"},
		SignerSeq: 1,
		Parents:   []string{"not-the-previous-hash"},
		Body:      es[1].Body,
	}
	if err := entry.SignEd25519(&broken, entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	data := writeExport(t, []entry.Entry{es[0], broken}, "", priv)
	_, _, err := Read(strings.NewReader(string(data)), pub)
	if !errors.Is(err, ErrChain) {
		t.Fatalf("err = %v, want ErrChain", err)
	}
}

func TestG3Export_RefusesOtherKey(t *testing.T) {
	_, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, es, "", priv)
	_, _, err := Read(strings.NewReader(string(data)), otherKey(t))
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

func TestG3Export_RefusesWrongTrailerHead(t *testing.T) {
	pub, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 2)
	var buf bytes.Buffer
	hdr := header{V: Version, Node: hex.EncodeToString(pub), Base: "", Count: len(es)}
	if err := writeLine(&buf, hdr); err != nil {
		t.Fatalf("writeLine: %v", err)
	}
	for _, e := range es {
		if err := writeLine(&buf, e); err != nil {
			t.Fatalf("writeLine: %v", err)
		}
	}
	wrong := strings.Repeat("ab", 32)
	pre, err := canon.Marshal(signedPayload{Header: hdr, Hashes: hashes, Head: wrong})
	if err != nil {
		t.Fatalf("canon: %v", err)
	}
	tr := trailer{Head: wrong, Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, pre))}
	if err := writeLine(&buf, tr); err != nil {
		t.Fatalf("writeLine: %v", err)
	}
	_, _, err = Read(bytes.NewReader(buf.Bytes()), pub)
	if !errors.Is(err, ErrHead) {
		t.Fatalf("err = %v, want ErrHead", err)
	}
}

func TestG3Export_AfterKnownHead(t *testing.T) {
	_, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 3)
	got, err := After(es, hashes[1])
	if err != nil {
		t.Fatalf("After: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1", len(got))
	}
	h, err := entry.Hash(got[0])
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if h != hashes[2] {
		t.Fatalf("entry hash = %s, want %s", h, hashes[2])
	}
}

func TestG3Export_AfterUnknownHead(t *testing.T) {
	_, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	if _, err := After(es, "not-a-hash"); !errors.Is(err, ErrUnknownHead) {
		t.Fatalf("err = %v, want ErrUnknownHead", err)
	}
	if _, err := After(es, ""); !errors.Is(err, ErrUnknownHead) {
		t.Fatalf("err = %v, want ErrUnknownHead for an empty head", err)
	}
}

func TestG3Export_RestoreSource(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	data := writeExport(t, es, "", priv)
	src := Source{Data: data, NodeKey: pub}
	got, err := src.LatestExport()
	if err != nil {
		t.Fatalf("LatestExport: %v", err)
	}
	if len(got) != len(es) {
		t.Fatalf("got %d entries, want %d", len(got), len(es))
	}
}

func TestG3Export_NoClockUse(t *testing.T) {
	src, err := os.ReadFile("export.go")
	if err != nil {
		t.Fatalf("read export.go: %v", err)
	}
	if strings.Contains(string(src), `"time"`) {
		t.Fatal("export.go imports time; exports must not read a clock")
	}
}
