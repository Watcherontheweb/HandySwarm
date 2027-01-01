// Package export writes and reads signed JSON-lines exports of the authority
// log (G6-12). An export is a header line, one entry per line in log order,
// and a trailer line whose Ed25519 signature by the node key covers the
// canonical JSON of the header, the ordered entry hashes and the head. An
// incremental export verifies on its own without the earlier log; applying it
// to a log is the caller's job. Nothing here reads a clock.
package export

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/restore"
)

// Version is the only export version this package writes or reads.
const Version = 1

// Errors reported by this package. Compare with errors.Is.
var (
	// ErrVersion refuses an export whose version is not Version.
	ErrVersion = errors.New("export: unsupported export version")
	// ErrCount refuses an export whose entry count does not match the header.
	ErrCount = errors.New("export: the entry count does not match the header")
	// ErrSignature refuses an export whose trailer signature does not verify
	// under the node key, including a signature by another key.
	ErrSignature = errors.New("export: bad export signature")
	// ErrChain refuses an export whose entries do not chain: the first entry
	// cites the base and every later entry cites the previous entry.
	ErrChain = errors.New("export: entries do not chain")
	// ErrHead refuses an export whose trailer head is not the last entry.
	ErrHead = errors.New("export: the trailer head is not the last entry")
	// ErrSyntax refuses a malformed export.
	ErrSyntax = errors.New("export: malformed export")
	// ErrUnknownHead refuses After with a head the log does not hold.
	ErrUnknownHead = errors.New("export: unknown head")
)

// header is the first line of an export.
type header struct {
	V     int    `json:"v"`
	Node  string `json:"node"`
	Base  string `json:"base"`
	Count int    `json:"count"`
}

// trailer is the last line of an export.
type trailer struct {
	Head string `json:"head"`
	Sig  string `json:"sig"`
}

// signedPayload is the canonical JSON the node key signs.
type signedPayload struct {
	Header header   `json:"header"`
	Hashes []string `json:"hashes"`
	Head   string   `json:"head"`
}

// Source adapts a verified export to restore.ExportSource.
type Source struct {
	Data    []byte
	NodeKey ed25519.PublicKey
}

var _ restore.ExportSource = Source{}

// LatestExport reads the export and returns its entries.
func (s Source) LatestExport() ([]entry.Entry, error) {
	_, es, err := Read(bytes.NewReader(s.Data), s.NodeKey)
	if err != nil {
		return nil, err
	}
	return es, nil
}

// Write writes a full or incremental export of entries to w. base is the
// entry hash the export starts after; "" marks a full export. The trailer
// signature is made by priv, the node key.
func Write(w io.Writer, entries []entry.Entry, base string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("export: bad ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("export: bad ed25519 private key")
	}
	hashes := make([]string, 0, len(entries))
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			return err
		}
		hashes = append(hashes, h)
	}
	hdr := header{V: Version, Node: hex.EncodeToString(pub), Base: base, Count: len(entries)}
	if err := writeLine(w, hdr); err != nil {
		return err
	}
	for _, e := range entries {
		if err := writeLine(w, e); err != nil {
			return err
		}
	}
	head := ""
	if len(hashes) > 0 {
		head = hashes[len(hashes)-1]
	}
	pre, err := canon.Marshal(signedPayload{Header: hdr, Hashes: hashes, Head: head})
	if err != nil {
		return err
	}
	tr := trailer{Head: head, Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, pre))}
	return writeLine(w, tr)
}

// Read verifies an export from r under nodeKey and returns the base it starts
// after and its entries. It refuses a version other than Version, a count
// mismatch, a flipped byte, a reordered entry, a broken chain, a signature by
// another key and a trailer head that is not the last entry.
func Read(r io.Reader, nodeKey ed25519.PublicKey) (string, []entry.Entry, error) {
	if len(nodeKey) != ed25519.PublicKeySize {
		return "", nil, fmt.Errorf("%w: bad public key length", ErrSyntax)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return "", nil, err
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 2 {
		return "", nil, fmt.Errorf("%w: an export needs a header and a trailer", ErrSyntax)
	}
	var hdr header
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		return "", nil, fmt.Errorf("%w: bad header: %v", ErrSyntax, err)
	}
	if hdr.V != Version {
		return "", nil, fmt.Errorf("%w: version %d", ErrVersion, hdr.V)
	}
	body := lines[1 : len(lines)-1]
	if len(body) != hdr.Count {
		return "", nil, ErrCount
	}
	entries := make([]entry.Entry, 0, len(body))
	hashes := make([]string, 0, len(body))
	for _, line := range body {
		var e entry.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return "", nil, fmt.Errorf("%w: bad entry: %v", ErrSyntax, err)
		}
		h, err := entry.Hash(e)
		if err != nil {
			return "", nil, err
		}
		entries = append(entries, e)
		hashes = append(hashes, h)
	}
	var tr trailer
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &tr); err != nil {
		return "", nil, fmt.Errorf("%w: bad trailer: %v", ErrSyntax, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(tr.Sig)
	if err != nil {
		return "", nil, fmt.Errorf("%w: bad signature encoding", ErrSignature)
	}
	pre, err := canon.Marshal(signedPayload{Header: hdr, Hashes: hashes, Head: tr.Head})
	if err != nil {
		return "", nil, err
	}
	if !ed25519.Verify(nodeKey, pre, sig) {
		return "", nil, ErrSignature
	}
	head := ""
	if len(hashes) > 0 {
		head = hashes[len(hashes)-1]
	}
	if tr.Head != head {
		return "", nil, ErrHead
	}
	if err := checkChain(entries, hashes, hdr.Base); err != nil {
		return "", nil, err
	}
	return hdr.Base, entries, nil
}

// After returns the entries after head, refusing an unknown head.
func After(all []entry.Entry, head string) ([]entry.Entry, error) {
	if head == "" {
		return nil, ErrUnknownHead
	}
	for i, e := range all {
		h, err := entry.Hash(e)
		if err != nil {
			return nil, err
		}
		if h == head {
			out := make([]entry.Entry, len(all)-i-1)
			copy(out, all[i+1:])
			return out, nil
		}
	}
	return nil, ErrUnknownHead
}

func writeLine(w io.Writer, v any) error {
	raw, err := canon.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

func checkChain(entries []entry.Entry, hashes []string, base string) error {
	for i, e := range entries {
		var want string
		if i == 0 {
			if base == "" {
				continue
			}
			want = base
		} else {
			want = hashes[i-1]
		}
		found := false
		for _, p := range e.Parents {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: entry %d does not cite %s", ErrChain, i, want)
		}
	}
	return nil
}
