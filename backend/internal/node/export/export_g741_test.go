package export

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func g741Lines(data []byte) []string {
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func g741Join(lines []string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

type g741ErrWriter struct{ after int }

func (w *g741ErrWriter) Write(p []byte) (int, error) {
	if w.after <= 0 {
		return 0, errors.New("synthetic write failure")
	}
	w.after--
	return len(p), nil
}

type g741ErrReader struct{}

func (g741ErrReader) Read([]byte) (int, error) { return 0, errors.New("synthetic read failure") }

func TestG741_WriteRefusesABadPrivateKey(t *testing.T) {
	_, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	var buf bytes.Buffer
	if err := Write(&buf, es, "", priv[:10]); err == nil || !strings.Contains(err.Error(), "bad ed25519 private key") {
		t.Fatalf("short key: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatal("a refused write produced output")
	}
}

func TestG741_WriteReportsWriterFailures(t *testing.T) {
	_, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	for after := 0; after < 4; after++ {
		if err := Write(&g741ErrWriter{after: after}, es, "", priv); err == nil {
			t.Errorf("writer failing after %d lines: want an error", after)
		}
	}
}

func TestG741_WriteEmptyFullExport(t *testing.T) {
	pub, priv := testKey(t)
	data := writeExport(t, nil, "", priv)
	base, es, err := Read(bytes.NewReader(data), pub)
	if err != nil || base != "" || len(es) != 0 {
		t.Fatalf("empty export: base %q, %d entries, %v", base, len(es), err)
	}
}

func TestG741_ReadRefusesABadPublicKeyAndAReadFailure(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 1)
	data := writeExport(t, es, "", priv)
	if _, _, err := Read(bytes.NewReader(data), pub[:8]); !errors.Is(err, ErrSyntax) {
		t.Errorf("short public key: want ErrSyntax, got %v", err)
	}
	if _, _, err := Read(g741ErrReader{}, pub); err == nil || !strings.Contains(err.Error(), "synthetic read failure") {
		t.Errorf("read failure: %v", err)
	}
}

func TestG741_ReadRefusesMalformedExports(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 3)
	good := g741Lines(writeExport(t, es, "", priv))
	swap := func(i int, line string) []string {
		out := append([]string(nil), good...)
		out[i] = line
		return out
	}
	cases := map[string]struct {
		data []byte
		want error
	}{
		"empty":            {nil, ErrSyntax},
		"header only":      {g741Join(good[:1]), ErrSyntax},
		"header not json":  {g741Join(swap(0, "{")), ErrSyntax},
		"entry not json":   {g741Join(swap(1, "{")), ErrSyntax},
		"trailer not json": {g741Join(swap(len(good)-1, "{")), ErrSyntax},
	}
	for name, c := range cases {
		if _, _, err := Read(bytes.NewReader(c.data), pub); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
	badSig := map[string]interface{}{}
	if err := json.Unmarshal([]byte(good[len(good)-1]), &badSig); err != nil {
		t.Fatal(err)
	}
	badSig["sig"] = "!!!"
	raw, _ := json.Marshal(badSig)
	if _, _, err := Read(bytes.NewReader(g741Join(swap(len(good)-1, string(raw)))), pub); !errors.Is(err, ErrSignature) {
		t.Errorf("signature not base64url: want ErrSignature, got %v", err)
	}
}

func TestG741_IncrementalExportChecksItsBase(t *testing.T) {
	pub, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 4)
	data := writeExport(t, es[2:], hashes[1], priv)
	base, got, err := Read(bytes.NewReader(data), pub)
	if err != nil || base != hashes[1] || len(got) != 2 {
		t.Fatalf("incremental: base %q, %d entries, %v", base, len(got), err)
	}
	wrong := writeExport(t, es[2:], hashes[0], priv)
	if _, _, err := Read(bytes.NewReader(wrong), pub); !errors.Is(err, ErrChain) {
		t.Fatalf("wrong base: want ErrChain, got %v", err)
	}
}

func TestG741_AfterEdges(t *testing.T) {
	_, priv := testKey(t)
	es, hashes := chainEntries(t, priv, 3)
	if _, err := After(es, ""); !errors.Is(err, ErrUnknownHead) {
		t.Errorf("empty head: want ErrUnknownHead, got %v", err)
	}
	rest, err := After(es, hashes[2])
	if err != nil || len(rest) != 0 {
		t.Errorf("last head: %d entries, %v", len(rest), err)
	}
	rest, err = After(es, hashes[0])
	if err != nil || len(rest) != 2 {
		t.Errorf("first head: %d entries, %v", len(rest), err)
	}
	if _, err := After(nil, hashes[0]); !errors.Is(err, ErrUnknownHead) {
		t.Errorf("empty log: want ErrUnknownHead, got %v", err)
	}
}

func TestG741_SourceRefusesABadExport(t *testing.T) {
	pub, priv := testKey(t)
	es, _ := chainEntries(t, priv, 2)
	got, err := (Source{Data: writeExport(t, es, "", priv), NodeKey: pub}).LatestExport()
	if err != nil || len(got) != 2 {
		t.Fatalf("good source: %d entries, %v", len(got), err)
	}
	if _, err := (Source{Data: []byte("junk\n"), NodeKey: pub}).LatestExport(); !errors.Is(err, ErrSyntax) {
		t.Fatalf("junk source: want ErrSyntax, got %v", err)
	}
	if _, err := (Source{Data: writeExport(t, es, "", priv), NodeKey: otherKey(t)}).LatestExport(); !errors.Is(err, ErrSignature) {
		t.Fatalf("other key: want ErrSignature, got %v", err)
	}
}

var _ ed25519.PublicKey
