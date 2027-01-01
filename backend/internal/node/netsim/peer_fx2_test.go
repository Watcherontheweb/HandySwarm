package netsim_test

import (
	"testing"

	"skeinworks/shim/internal/node/netsim"
)

// TestG3NetsimFX2_CheckpointsCiteDeliveredPeers: a delivered checkpoint is
// stored as peer evidence, so the receiver's next checkpoint names its node and
// cites it (G3-05 citations through netsim, G3-FX2).
func TestG3NetsimFX2_CheckpointsCiteDeliveredPeers(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	if _, err := net.Checkpoint("node-a", "nonce-a1"); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	b, err := net.Checkpoint("node-b", "nonce-b1")
	if err != nil {
		t.Fatal(err)
	}
	if b.Node != "node-b" {
		t.Fatalf("checkpoint node id %q, want node-b", b.Node)
	}
	if b.Citations["node-a"] == "" {
		t.Fatal("the receiver's checkpoint does not cite the delivered peer checkpoint")
	}
}

// TestG3NetsimFX2_UndeliveredPeerNotCited is the negative: a checkpoint still
// waiting in the queue is not cited.
func TestG3NetsimFX2_UndeliveredPeerNotCited(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	if _, err := net.Checkpoint("node-a", "nonce-a1"); err != nil {
		t.Fatal(err)
	}
	b, err := net.Checkpoint("node-b", "nonce-b1")
	if err != nil {
		t.Fatal(err)
	}
	if b.Citations["node-a"] != "" {
		t.Fatal("an undelivered peer checkpoint was cited")
	}
}
