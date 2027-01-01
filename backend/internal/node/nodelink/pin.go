// Package nodelink is the authenticated transport between household nodes
// (plan 4.10, 3.2). Who is on the other end is decided by the authority log,
// never by a hostname: a caller is accepted only when the node id it claims
// carries a pin in the folded state and the tailnet identity of the connection
// matches that pin. Forwarded headers decide nothing.
package nodelink

import (
	"crypto/ed25519"
	"encoding/hex"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
)

// Pin is one enrolled node as the authority log pins it: the enrolled node id,
// its Ed25519 public key and the tailnet identity its connection must present.
type Pin struct {
	Node      string
	Key       ed25519.PublicKey
	TailnetID string
}

// Pins returns the pins of every enrolled node, keyed by node id, read from
// the node.enrol records the fold holds. A node that is retired, quarantined
// or revoked has no pin, and neither has a node whose key is missing or is not
// an Ed25519 key. A pin with no tailnet identity can never be used: the
// identity check refuses it. The result is never nil.
func Pins(st *fold.State) map[string]Pin {
	out := map[string]Pin{}
	if st == nil {
		return out
	}
	for id, n := range st.Nodes {
		if n == nil || n.Status != "" {
			continue
		}
		pub, ok := nodeKey(n.Key)
		if !ok {
			continue
		}
		out[id] = Pin{Node: id, Key: pub, TailnetID: tailnetID(st, id, n.Key)}
	}
	return out
}

// PinFor returns the pin of node when the node has one. It matches either the
// exact map key (e.g. 64-hex Ed25519 public key from fold.State.Nodes) or the
// canonical short keystore.NodeID derived from the pinned public key.
func PinFor(pins map[string]Pin, node string) (Pin, bool) {
	if p, ok := pins[node]; ok {
		return p, true
	}
	if node == "" {
		return Pin{}, false
	}
	for _, p := range pins {
		if len(p.Key) == ed25519.PublicKeySize && keystore.NodeID(p.Key) == node {
			return p, true
		}
	}
	return Pin{}, false
}

// nodeKey decodes an enrolled node key, refusing anything that is not an
// Ed25519 public key.
func nodeKey(raw string) (ed25519.PublicKey, bool) {
	pub, err := hex.DecodeString(raw)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(pub), true
}

// tailnetID returns the tailnet identity of the device the node runs on, or
// "" when no active device binds it.
func tailnetID(st *fold.State, id, key string) string {
	for _, d := range st.Devices {
		if d == nil || d.TailnetID == "" {
			continue
		}
		if d.Status != "" && d.Status != "active" {
			continue
		}
		if d.Node == key || d.Node == id {
			return d.TailnetID
		}
	}
	return ""
}
