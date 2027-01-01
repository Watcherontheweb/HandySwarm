// Package witness holds the solo witness formats (G3-26, plan 4.7 and 4.6):
// the compact authority-log export a node writes after every revocation-class
// entry and every 50 authority entries, encrypted to the active sheet
// generation's recipient and signed by the node key with an export sequence
// number chained to the previous export; and the signed heads snapshot the
// signing page offers for download (snapshot.go), which is a witness for
// heads only and never a restore source.
//
// The destination is a stub: Sink has no production implementation in
// Gate 3, and nothing is written off-host until Gate 6.
package witness

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/authsync"
	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/sheet"
)

// Sink is the off-host backup target. Gate 3 has no implementation.
type Sink interface {
	WriteFile(name string, b []byte) error
}

// DueEvery is the number of authority entries after which an export is due
// even without a revocation-class entry.
const DueEvery = 50

// FormatVersion is the first byte of a written export. Version 1 is the
// sheet.WrapTo stand-in for age; an age writer gets a new version.
const FormatVersion byte = 0x01

const exportDomain = "skein-witness-export-v1"

// Refusals.
var (
	ErrBadSignature     = errors.New("witness: bad signature")
	ErrChainBroken      = errors.New("witness: export does not chain to the previous export")
	ErrHistoryReplaced  = errors.New("witness: export replaces exported history")
	ErrNoRecipient      = errors.New("witness: no sheet recipient")
	ErrNotRestoreSource = errors.New("witness: a heads snapshot is not a restore source")
	ErrFormat           = errors.New("witness: unknown export format")
)

// Export is one compact authority-log export. Entries are the whole log in
// fold order, each in canonical JSON; Upto is how many entries it covers.
type Export struct {
	Household string            `json:"household"`
	Seq       uint64            `json:"export_seq"`
	Prev      string            `json:"prev_export_hash"`
	Upto      uint64            `json:"upto"`
	Entries   []json.RawMessage `json:"entries"`
	Heads     []string          `json:"heads"`
	Node      string            `json:"node"` // hex Ed25519 public key
	Sig       []byte            `json:"sig,omitempty"`
}

// Due reports whether an export is due: never exported and the log is not
// empty, or since the last export a revocation-class entry was appended or
// DueEvery authority entries were. log is the authority log in fold order.
func Due(log []entry.Entry, last *Export) bool {
	if last == nil {
		return len(log) > 0
	}
	if uint64(len(log)) <= last.Upto {
		return false
	}
	fresh := log[last.Upto:]
	if len(fresh) >= DueEvery {
		return true
	}
	for _, e := range fresh {
		if authsync.RevocationClass(e.Kind) {
			return true
		}
	}
	return false
}

// Build makes and signs the next export after prev (nil for the first).
func Build(household string, log []entry.Entry, heads []string, prev *Export, node ed25519.PrivateKey) (*Export, error) {
	x := &Export{Household: household, Seq: 1, Upto: uint64(len(log)), Heads: append([]string{}, heads...)}
	if prev != nil {
		h, err := prev.Hash()
		if err != nil {
			return nil, err
		}
		x.Seq, x.Prev = prev.Seq+1, h
	}
	for _, e := range log {
		raw, err := canon.Marshal(e)
		if err != nil {
			return nil, err
		}
		x.Entries = append(x.Entries, raw)
	}
	if err := x.sign(node); err != nil {
		return nil, err
	}
	return x, nil
}

// digest is SHA-256 over the domain, a zero byte and the canonical export
// without its signature.
func (x *Export) digest() ([]byte, error) {
	c := *x
	c.Sig = nil
	raw, err := canon.Marshal(c)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(exportDomain))
	h.Write([]byte{0})
	h.Write(raw)
	return h.Sum(nil), nil
}

// Hash is the export hash the next export chains to.
func (x *Export) Hash() (string, error) {
	d, err := x.digest()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d), nil
}

func (x *Export) sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("witness: bad node key")
	}
	x.Node = hex.EncodeToString(key.Public().(ed25519.PublicKey))
	d, err := x.digest()
	if err != nil {
		return err
	}
	x.Sig = ed25519.Sign(key, d)
	return nil
}

func (x *Export) checkSig() error {
	pub, err := hex.DecodeString(x.Node)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad node key", ErrBadSignature)
	}
	d, err := x.digest()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), d, x.Sig) {
		return ErrBadSignature
	}
	return nil
}

// Verify checks next against prev (nil: next must be the first export): its
// signature, the sequence and hash chain, the household, and that it keeps
// every entry prev exported, in order, so a later compromised node cannot
// silently replace history.
func Verify(prev, next *Export) error {
	if next == nil {
		return ErrChainBroken
	}
	if err := next.checkSig(); err != nil {
		return err
	}
	if uint64(len(next.Entries)) != next.Upto {
		return fmt.Errorf("%w: covers %d entries, carries %d", ErrChainBroken, next.Upto, len(next.Entries))
	}
	if prev == nil {
		if next.Seq != 1 || next.Prev != "" {
			return fmt.Errorf("%w: first export has sequence %d", ErrChainBroken, next.Seq)
		}
		return nil
	}
	if next.Household != prev.Household {
		return fmt.Errorf("%w: household differs", ErrChainBroken)
	}
	if next.Seq != prev.Seq+1 {
		return fmt.Errorf("%w: sequence %d after %d", ErrChainBroken, next.Seq, prev.Seq)
	}
	h, err := prev.Hash()
	if err != nil {
		return err
	}
	if next.Prev != h {
		return fmt.Errorf("%w: previous hash differs", ErrChainBroken)
	}
	if len(next.Entries) < len(prev.Entries) {
		return fmt.Errorf("%w: %d exported entries dropped", ErrHistoryReplaced, len(prev.Entries)-len(next.Entries))
	}
	for i, raw := range prev.Entries {
		if !bytes.Equal(raw, next.Entries[i]) {
			return fmt.Errorf("%w: entry %d differs", ErrHistoryReplaced, i)
		}
	}
	return nil
}

// Log decodes the exported entries, for restore by a replacement node.
func (x *Export) Log() ([]entry.Entry, error) {
	out := make([]entry.Entry, 0, len(x.Entries))
	for i, raw := range x.Entries {
		var e entry.Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("witness: entry %d: %w", i, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// ActiveRecipient returns the active sheet generation's recipient from st.
func ActiveRecipient(st *fold.State) ([]byte, error) {
	if st == nil || len(st.Sheet.AgeRecipient) == 0 {
		return nil, ErrNoRecipient
	}
	return append([]byte{}, st.Sheet.AgeRecipient...), nil
}

// FileName is the sink name of an export.
func FileName(seq uint64) string { return fmt.Sprintf("authlog-export-%020d.skw", seq) }

// Write encrypts the signed export to recipient (the active sheet
// generation's) and writes FormatVersion followed by the sheet.WrapTo output
// to dst. It returns the file name.
func Write(dst Sink, x *Export, recipient []byte) (string, error) {
	if len(recipient) == 0 {
		return "", ErrNoRecipient
	}
	if dst == nil {
		return "", errors.New("witness: no sink")
	}
	raw, err := canon.Marshal(x)
	if err != nil {
		return "", err
	}
	wrapped, err := sheet.WrapTo(recipient, raw)
	if err != nil {
		return "", err
	}
	name := FileName(x.Seq)
	if err := dst.WriteFile(name, append([]byte{FormatVersion}, wrapped...)); err != nil {
		return "", err
	}
	return name, nil
}

// Open decrypts a written export with the sheet identity and checks its
// signature. A heads snapshot is refused: it is never a restore source.
func Open(priv *ecdh.PrivateKey, b []byte) (*Export, error) {
	if isSnapshot(b) {
		return nil, ErrNotRestoreSource
	}
	if len(b) == 0 || b[0] != FormatVersion {
		return nil, ErrFormat
	}
	raw, err := sheet.Unwrap(priv, b[1:])
	if err != nil {
		return nil, err
	}
	var x Export
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if err := x.checkSig(); err != nil {
		return nil, err
	}
	return &x, nil
}
