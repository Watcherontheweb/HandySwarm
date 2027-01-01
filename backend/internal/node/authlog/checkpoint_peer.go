package authlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/canon"
)

// peerEvidenceSchema keeps the checkpoints another node produced that this node
// refused to fold into its view of that node's chain: a node-key duplicate
// (gap, repeat or fork). The evidence is kept for the fold's fault.checkpoint
// record; it is never used as an admission point for this node.
const peerEvidenceSchema = `
CREATE TABLE IF NOT EXISTS peer_evidence (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	node_key TEXT NOT NULL,
	seq      INTEGER NOT NULL,
	hash     TEXT NOT NULL,
	bytes    BLOB NOT NULL,
	reason   TEXT NOT NULL
);
`

func (l *Log) ensurePeerEvidence() error {
	if _, err := l.db.Exec(peerEvidenceSchema); err != nil {
		return fmt.Errorf("authlog: peer evidence schema: %w", err)
	}
	return nil
}

// StorePeer verifies a checkpoint of another node against that node's own
// stored chain (per node key, the G2-FX4 table) and stores it. A peer
// checkpoint is evidence of another node's chain; it is never an admission
// point for this node, whose tickets come only from its own chain.
//
// It refuses with ErrBadCheckpointSig when the signature does not verify, with
// ErrClockBackwards when the node time went backwards, with ErrMissingCitation
// unless every cited checkpoint is already stored (cited checkpoints are
// dependencies and are fetched before the citing checkpoint), and with
// ErrCitationRegressed when a citation is older than the one cited by the same
// node's previous checkpoint.
//
// A node-key duplicate (gap, repeat or fork) is stored as evidence and returned
// as a *NodeKeyFault, so the fold can append a fault.checkpoint record for
// another node; the error is then nil.
func (l *Log) StorePeer(c Checkpoint, nodePub ed25519.PublicKey) (*NodeKeyFault, error) {
	if err := l.ensureCheckpoints(); err != nil {
		return nil, err
	}
	prev, err := l.latestFor(nodePub)
	if err != nil {
		return nil, err
	}
	if err := Verify(prev, c, nodePub); err != nil {
		var fault *NodeKeyFault
		if errors.As(err, &fault) {
			if serr := l.savePeerEvidence(nodePub, c, fault.Reason); serr != nil {
				return nil, serr
			}
			return fault, nil
		}
		return nil, err
	}
	if err := l.checkPeerCitations(prev, &c); err != nil {
		return nil, err
	}
	if err := l.saveCheckpointFor(hex.EncodeToString(nodePub), c); err != nil {
		return nil, err
	}
	return nil, nil
}

// checkPeerCitations enforces the citation rules of plan 4.3: every cited
// checkpoint must already be stored, and a citation may not be older than the
// one cited by the same node's previous checkpoint.
func (l *Log) checkPeerCitations(prev, c *Checkpoint) error {
	if c == nil {
		return nil
	}
	for member, hash := range c.Citations {
		if member == "" || hash == "" {
			return fmt.Errorf("%w: empty cited node id or checkpoint hash", ErrMissingCitation)
		}
		if !l.hasCheckpointHash(hash) {
			return fmt.Errorf("%w: node %s cites checkpoint %s", ErrMissingCitation, member, hash)
		}
	}
	if prev == nil {
		return nil
	}
	for member, hash := range c.Citations {
		oldHash, ok := prev.Citations[member]
		if !ok || oldHash == "" || oldHash == hash {
			continue
		}
		oldSeq, ok := l.checkpointSeqOf(oldHash)
		if !ok {
			continue
		}
		newSeq, ok := l.checkpointSeqOf(hash)
		if !ok {
			continue
		}
		if newSeq < oldSeq {
			return fmt.Errorf("%w: node %s cited checkpoint %d after %d", ErrCitationRegressed, member, oldSeq, newSeq)
		}
	}
	return nil
}

// hasCheckpointHash reports whether a checkpoint with the given hash is stored.
func (l *Log) hasCheckpointHash(hash string) bool {
	var n int
	err := l.db.QueryRow("SELECT COUNT(*) FROM checkpoints WHERE hash = ?", hash).Scan(&n)
	return err == nil && n > 0
}

// checkpointSeqOf returns the sequence number of the stored checkpoint with the
// given hash.
func (l *Log) checkpointSeqOf(hash string) (uint64, bool) {
	var seq int64
	err := l.db.QueryRow("SELECT seq FROM checkpoints WHERE hash = ?", hash).Scan(&seq)
	if err != nil {
		return 0, false
	}
	return uint64(seq), true
}

// savePeerEvidence keeps a refused peer checkpoint for the fold's
// fault.checkpoint record. It is stored under a distinct node key so it can
// never be mistaken for a checkpoint of the node's own chain.
func (l *Log) savePeerEvidence(nodePub ed25519.PublicKey, c Checkpoint, reason string) error {
	if err := l.ensurePeerEvidence(); err != nil {
		return err
	}
	hash, err := c.Hash()
	if err != nil {
		return err
	}
	raw, err := canon.Marshal(c.normalised())
	if err != nil {
		return fmt.Errorf("authlog: encode checkpoint: %w", err)
	}
	key := hex.EncodeToString(nodePub) + "#fault#" + reason + "#" + hash
	if _, err := l.db.Exec("INSERT INTO peer_evidence(node_key, seq, hash, bytes, reason) VALUES (?, ?, ?, ?, ?)", key, int64(c.Seq), hash, raw, reason); err != nil {
		return fmt.Errorf("authlog: save peer evidence: %w", err)
	}
	return nil
}

// PeerChain returns every saved checkpoint of the node id, in the order they
// were saved. It includes the node's own checkpoints when this node is that
// node.
func (l *Log) PeerChain(node string) ([]Checkpoint, error) {
	all, err := l.Checkpoints()
	if err != nil {
		return nil, err
	}
	out := []Checkpoint{}
	for _, c := range all {
		if c.Node == node {
			out = append(out, c)
		}
	}
	return out, nil
}

// LatestFrom returns the latest saved checkpoint of the node id (the highest
// sequence number), or nil when this node holds none.
func (l *Log) LatestFrom(node string) (*Checkpoint, error) {
	chain, err := l.PeerChain(node)
	if err != nil {
		return nil, err
	}
	var best *Checkpoint
	for i := range chain {
		if best == nil || chain[i].Seq > best.Seq {
			best = &chain[i]
		}
	}
	return best, nil
}

// PeerEvidence returns the refused peer checkpoints of the node id, in the
// order they were refused.
func (l *Log) PeerEvidence(node string) ([]Checkpoint, error) {
	if err := l.ensurePeerEvidence(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query("SELECT bytes FROM peer_evidence ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Checkpoint{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c Checkpoint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("authlog: decode peer evidence: %w", err)
		}
		if c.Node == node {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}
