package netsim

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

// ItemKind names what crosses the wire.
type ItemKind int

// The item kinds netsim moves.
const (
	// ItemEntry is a log entry.
	ItemEntry ItemKind = iota
	// ItemCheckpoint is a checkpoint a node saved.
	ItemCheckpoint
	// ItemPush is a list of entry hashes a node pushes at another node.
	ItemPush
)

// String names the kind for test output. It never prints a key or a body.
func (k ItemKind) String() string {
	switch k {
	case ItemEntry:
		return "entry"
	case ItemCheckpoint:
		return "checkpoint"
	case ItemPush:
		return "push"
	default:
		return "unknown"
	}
}

// Item is one thing that crosses the wire.
type Item struct {
	Kind       ItemKind
	From       string
	To         string
	Entry      entry.Entry
	Checkpoint authlog.Checkpoint
	Push       []string
}

// Transport moves items between nodes. The default transport (DirectTransport)
// copies stored entries directly: it verifies the entry, appends it through
// authlog and adds it to the fold. G3-12 (authsync) replaces the transport
// through Net.SetTransport; nothing else in this package changes when it does.
type Transport interface {
	// Deliver hands item to its destination node now. An error means the
	// destination refused the item and the item stays pending.
	Deliver(n *Net, item Item) error
}

// DirectTransport is the default transport: entries are copied from the
// sender's log to the receiver's log, verified first.
type DirectTransport struct{}

// Deliver appends an entry item to the destination log after checking that a
// key this net knows signed it, then adds it to the destination fold.
// Every delivered item is recorded on the destination for the test.
func (DirectTransport) Deliver(n *Net, item Item) error {
	dst, err := n.node(item.To)
	if err != nil {
		return err
	}
	switch item.Kind {
	case ItemEntry:
		if err := n.verifyEntry(item.Entry); err != nil {
			return fmt.Errorf("netsim: entry from %s refused: %w", item.From, err)
		}
		if _, err := dst.Log.Append(item.Entry); err != nil {
			return fmt.Errorf("netsim: append at %s: %w", item.To, err)
		}
		if dst.Folder != nil {
			if _, err := dst.Folder.Add(item.Entry); err != nil {
				dst.refusals = append(dst.refusals, err)
			}
		}
	case ItemCheckpoint:
		// The receiver stores the sender's checkpoint as peer evidence, so its
		// own next checkpoint cites it (G3-05). A refused checkpoint is kept as
		// a refusal on the receiver; the item is still delivered.
		src, err := n.node(item.From)
		if err != nil {
			return err
		}
		if _, err := dst.Log.StorePeer(item.Checkpoint, src.NodePub); err != nil {
			dst.refusals = append(dst.refusals, err)
		}
	case ItemPush:
	default:
		return fmt.Errorf("netsim: item kind %d is unknown", item.Kind)
	}
	dst.received = append(dst.received, item)
	return nil
}

// verifyEntry checks that at least one signature on e is by a key this net
// knows: the owner credential, the sheet key or a node of this net. It never
// prints a signature or a key.
func (n *Net) verifyEntry(e entry.Entry) error {
	if len(e.Signatures) == 0 {
		return errors.New("no signature")
	}
	for _, s := range e.Signatures {
		switch s.Signer.Kind {
		case entry.SignerNode:
			if pub, ok := n.nodeKey(s.Signer.ID); ok {
				if err := entry.VerifyEd25519(e, s, pub); err == nil {
					return nil
				}
			}
		case entry.SignerSheet:
			if err := entry.VerifyEd25519(e, s, n.sheetPub); err == nil {
				return nil
			}
		case entry.SignerCredential:
			if s.Signer.ID == n.owner.ID {
				// The owner credential is a passkey: its assertion is checked by
				// the fold verifier, not here.
				return nil
			}
		}
	}
	return errors.New("no known key signed the entry")
}

// nodeKey returns the public key of a node of this net by node id.
func (n *Net) nodeKey(id string) (ed25519.PublicKey, bool) {
	nd, err := n.node(id)
	if err != nil {
		return nil, false
	}
	return nd.NodePub, true
}
