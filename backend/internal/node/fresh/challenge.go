// Package fresh holds the nonce-bound freshness checks that Gate 5 dispatch
// calls (plan 4.7). Every check is a pure function over interfaces to quorum
// members: no goroutines, no timers, no clock reads. A heads notice is never
// evidence here: a challenge is answered only from a checkpoint fetched for
// that nonce, and a missing head is learned only from a fetch.
package fresh

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

// NonceBytes is the size of a fresh nonce in bytes: 128 bits.
const NonceBytes = 16

// Member is one quorum member's challenge endpoint. A member answers a
// challenge only from a checkpoint fetched for that nonce.
type Member interface {
	Challenge(nonce string) (authlog.Checkpoint, error)
}

// Fetcher fetches an entry by hash. It is the interface to the node's own
// copy: a head it cannot return is a head the node does not hold.
type Fetcher interface {
	Fetch(hash string) (entry.Entry, error)
}

// Nonce is a fresh 128-bit value bound to one action id.
type Nonce struct {
	Action string
	Value  string
}

// Issue returns a fresh nonce bound to actionID. rnd supplies the random
// bytes; callers pass crypto/rand.Reader or a deterministic reader in tests.
func Issue(actionID string, rnd io.Reader) (Nonce, error) {
	if actionID == "" {
		return Nonce{}, errors.New("fresh: nonce needs an action id")
	}
	if rnd == nil {
		return Nonce{}, errors.New("fresh: nonce needs a random source")
	}
	var b [NonceBytes]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return Nonce{}, fmt.Errorf("fresh: nonce: %w", err)
	}
	return Nonce{Action: actionID, Value: hex.EncodeToString(b[:])}, nil
}

// Bound reports whether c was answered for this nonce.
func (n Nonce) Bound(c authlog.Checkpoint) bool {
	return n.Value != "" && c.Nonce == n.Value
}
