package fold

// G3-10: quorum member liveness (plan 4.6). A quorum member is live if it has
// a stored checkpoint that is not in the causal past of the removing entry,
// or if it answered a nonce challenge from the covering node with a stored
// nonce-bound checkpoint (S8). Liveness is evaluated at a covering
// checkpoint: only the member's checkpoints up to the one the covering
// checkpoint cites are considered, so every node that evaluates the same
// covering checkpoint gets the same answer however much of the member's chain
// it has stored. Nothing here reads a clock or waits: an answer that is not
// stored at evaluation does not count.

import (
	"crypto/sha256"
	"encoding/hex"
)

// LivenessDomain separates the liveness challenge nonce from every other hash.
const LivenessDomain = "skein-liveness-v1"

// LivenessCheckpoint is the part of a stored checkpoint liveness reads: the
// signing node, its sequence number and hash, the heads it covers, its nonce
// and the checkpoints it cites (node -> checkpoint hash). authlog maps its
// checkpoints onto it; the fold cannot import authlog (CONTRACTS 13).
type LivenessCheckpoint struct {
	Node  string
	Seq   uint64
	Hash  string
	Heads []string
	Nonce string
	Cites map[string]string
}

// LivenessSource returns the stored checkpoints of one node.
type LivenessSource interface {
	Checkpoints(node string) []LivenessCheckpoint
}

// ChallengeNonce is the deterministic nonce the covering node issues to
// challenge a member about removingEntry: lower case hex SHA-256 over the
// domain, the covering node and the entry hash, each followed by a zero byte.
func ChallengeNonce(coveringNode, removingEntry string) string {
	hs := sha256.New()
	for _, part := range []string{LivenessDomain, coveringNode, removingEntry} {
		hs.Write([]byte(part))
		hs.Write([]byte{0})
	}
	return hex.EncodeToString(hs.Sum(nil))
}

// Live reports whether member is live with respect to removingEntry, evaluated
// at the covering checkpoint. The member's stored checkpoints are bounded by
// the checkpoint the covering checkpoint cites for it (the covering checkpoint
// itself when the member is the covering node); with no citation, or a cited
// checkpoint that is not stored, nothing counts. Within that bound the member
// is live if a checkpoint covers a head the state knows that is not in the
// removing entry's causal past, or if a checkpoint carries
// ChallengeNonce(covering node, removingEntry).
func Live(st *State, src LivenessSource, member, removingEntry string, covering LivenessCheckpoint) bool {
	if st == nil || src == nil || member == "" {
		return false
	}
	if _, ok := st.PosOf(removingEntry); !ok {
		return false
	}
	var chain []LivenessCheckpoint
	if member == covering.Node {
		chain = append(chain, covering)
		for _, c := range src.Checkpoints(member) {
			if c.Node == member && c.Seq < covering.Seq {
				chain = append(chain, c)
			}
		}
	} else {
		cited := covering.Cites[member]
		if cited == "" {
			return false
		}
		stored := src.Checkpoints(member)
		var bound uint64
		found := false
		for _, c := range stored {
			if c.Node == member && c.Hash == cited {
				bound, found = c.Seq, true
				break
			}
		}
		if !found {
			return false
		}
		for _, c := range stored {
			if c.Node == member && c.Seq <= bound {
				chain = append(chain, c)
			}
		}
	}
	nonce := ChallengeNonce(covering.Node, removingEntry)
	for _, c := range chain {
		if c.Nonce == nonce {
			return true
		}
		for _, h := range c.Heads {
			if _, known := st.PosOf(h); !known {
				continue
			}
			if !IsAncestor(st, h, removingEntry) {
				return true
			}
		}
	}
	return false
}
