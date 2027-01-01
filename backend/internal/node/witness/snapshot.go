package witness

// The signed heads snapshot (plan 4.7, 4.6): heads, household, node and
// checkpoint sequence, signed by the node key, for download from the signing
// page. It carries no entries and is never a restore source: it only lets a
// restored solo node check that what it restored reaches these heads.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"skeinworks/shim/internal/node/canon"
)

// SnapshotKind marks a snapshot document.
const SnapshotKind = "heads_snapshot"

const snapshotDomain = "skein-witness-snapshot-v1"

// Snapshot is a signed heads snapshot.
type Snapshot struct {
	Kind          string   `json:"kind"`
	Household     string   `json:"household"`
	Node          string   `json:"node"` // hex Ed25519 public key
	CheckpointSeq uint64   `json:"checkpoint_seq"`
	Heads         []string `json:"heads"`
	Sig           []byte   `json:"sig,omitempty"`
}

// SignSnapshot signs the heads at checkpoint seq with the node key.
func SignSnapshot(household string, seq uint64, heads []string, key ed25519.PrivateKey) (*Snapshot, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("witness: bad node key")
	}
	s := &Snapshot{Kind: SnapshotKind, Household: household, CheckpointSeq: seq, Heads: append([]string{}, heads...),
		Node: hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	d, err := s.digest()
	if err != nil {
		return nil, err
	}
	s.Sig = ed25519.Sign(key, d)
	return s, nil
}

func (s *Snapshot) digest() ([]byte, error) {
	c := *s
	c.Sig = nil
	raw, err := canon.Marshal(c)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(snapshotDomain))
	h.Write([]byte{0})
	h.Write(raw)
	return h.Sum(nil), nil
}

// VerifySnapshot checks the snapshot's kind, its node and its signature
// against the expected node key.
func VerifySnapshot(s *Snapshot, nodePub ed25519.PublicKey) error {
	if s == nil || s.Kind != SnapshotKind || len(nodePub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	if s.Node != hex.EncodeToString(nodePub) {
		return ErrBadSignature
	}
	d, err := s.digest()
	if err != nil {
		return err
	}
	if !ed25519.Verify(nodePub, d, s.Sig) {
		return ErrBadSignature
	}
	return nil
}

// Marshal returns the downloadable snapshot document (canonical JSON).
func (s *Snapshot) Marshal() ([]byte, error) { return canon.Marshal(s) }

// isSnapshot reports whether b is a snapshot document.
func isSnapshot(b []byte) bool {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return false
	}
	var probe struct {
		Kind string `json:"kind"`
	}
	return json.Unmarshal(b, &probe) == nil && probe.Kind == SnapshotKind
}
