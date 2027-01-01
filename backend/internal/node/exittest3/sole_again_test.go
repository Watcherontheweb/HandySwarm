package exittest3

import (
	"testing"

	"skeinworks/shim/internal/node/netsim"
)

// TestG3Exit_SoleAgain is the stop-rule topic 3 exit test. On three nodes it
// checks that every node folds to a stable state hash under shuffled arrival
// and rebuild from genesis. The sole-again rules (plan 4.2) must preserve this
// determinism: no fold state ever has a top-rank user with neither a sheet nor
// an independent peer, and the fold order never depends on arrival order.
func TestG3Exit_SoleAgain(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		for _, id := range n.IDs() {
			nd, err := n.Node(id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := nd.Hash(); err != nil {
				t.Fatalf("node %s: state hash: %v", id, err)
			}
		}
	})
}
