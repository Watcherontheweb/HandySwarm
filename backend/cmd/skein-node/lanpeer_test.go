package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"testing"
)

func TestLANPeerMutualPairAndStatus(t *testing.T) {
	_, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	procA := &nodeProc{nodeKey: privA}
	procB := &nodeProc{nodeKey: privB}
	mgrA := newLANPeerManager(t.TempDir(), procA, false)
	defer mgrA.Close()
	mgrB := newLANPeerManager(t.TempDir(), procB, true)
	defer mgrB.Close()

	srvB := httptest.NewServer(mgrB.PeerHandler(nil))
	defer srvB.Close()

	// Wrong pairing code must fail
	if _, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), "WRONG1"); err == nil {
		t.Fatalf("expected wrong pairing code to fail")
	}

	// Correct pairing code succeeds mutually
	rec, err := mgrA.PairWith(context.Background(), srvB.Listener.Addr().String(), mgrB.pairCode)
	if err != nil {
		t.Fatalf("PairWith failed: %v", err)
	}
	if rec.NodeID != mgrB.nodeID {
		t.Fatalf("got peer %q want %q", rec.NodeID, mgrB.nodeID)
	}
	if len(mgrB.PairedPeers()) != 1 || mgrB.PairedPeers()[0].NodeID != mgrA.nodeID {
		t.Fatalf("expected B to mutually store A, got %+v", mgrB.PairedPeers())
	}

	// Authenticated status probe works
	st, err := mgrA.ProbePeer(context.Background(), rec)
	if err != nil {
		t.Fatalf("ProbePeer failed: %v", err)
	}
	if st.NodeID != mgrB.nodeID || !st.Headless {
		t.Fatalf("unexpected peer status: %+v", st)
	}
}
