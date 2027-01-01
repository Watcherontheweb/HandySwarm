// This file is part of package authsync. It holds the failing-first tests for
// the sync-side duplicate copy cap (G3-21). Every refusal rule has its own
// negative test. Synthetic data only; no clock, no sleeps, no secrets.
package authsync

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

// capTestEntry builds a distinct, signed entry for the given signer and
// sequence number. The body differs per copy so the hashes differ.
func capTestEntry(t *testing.T, priv ed25519.PrivateKey, signer entry.Signer, seq uint64, tag string) entry.Entry {
	t.Helper()
	e := entry.Entry{
		V:         1,
		Kind:      "test.copy",
		Household: "household-1",
		Signer:    signer,
		SignerSeq: seq,
		Body:      []byte(`{"tag":"` + tag + `"}`),
	}
	if err := entry.SignEd25519(&e, signer, priv); err != nil {
		t.Fatalf("sign entry: %v", err)
	}
	return e
}

// capTestHash returns the entry hash of e or fails the test.
func capTestHash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash entry: %v", err)
	}
	return h
}

func capTestSigner() entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"}
}

// capTestKey returns a synthetic test key pair.
func capTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return priv
}

// TestG3CopyCap_ThirdUnsolicitedDropped is the negative test for the cap rule:
// once a slot holds the anchored copy and one rival, a third unsolicited copy is
// dropped with ErrCopyCap.
func TestG3CopyCap_ThirdUnsolicitedDropped(t *testing.T) {
	priv := capTestKey(t)
	signer := capTestSigner()
	c := NewCopyCap(0)

	first := capTestEntry(t, priv, signer, 1, "first")
	second := capTestEntry(t, priv, signer, 1, "second")
	third := capTestEntry(t, priv, signer, 1, "third")

	h1 := capTestHash(t, first)
	h2 := capTestHash(t, second)
	h3 := capTestHash(t, third)
	if h1 == h2 || h1 == h3 || h2 == h3 {
		t.Fatalf("distinct copies must have distinct hashes")
	}

	// The first two copies fill the slot: anchored copy plus one rival.
	if err := c.Allow(first); err != nil {
		t.Fatalf("first copy refused: %v", err)
	}
	c.Anchor(first, h1)
	if err := c.Allow(second); err != nil {
		t.Fatalf("rival copy refused: %v", err)
	}

	// The third unsolicited copy must be dropped.
	err := c.Allow(third)
	if !errors.Is(err, ErrCopyCap) {
		t.Fatalf("third unsolicited copy: got err %v, want ErrCopyCap", err)
	}
}

// TestG3CopyCap_SenderRateLimited is the negative test for per-peer drop
// counting: once a peer has spent its drop budget it is rate-limited.
func TestG3CopyCap_SenderRateLimited(t *testing.T) {
	priv := capTestKey(t)
	signer := capTestSigner()
	c := NewCopyCap(0)

	first := capTestEntry(t, priv, signer, 1, "first")
	second := capTestEntry(t, priv, signer, 1, "second")
	third := capTestEntry(t, priv, signer, 1, "third")

	h1 := capTestHash(t, first)
	if err := c.Allow(first); err != nil {
		t.Fatalf("first copy refused: %v", err)
	}
	c.Anchor(first, h1)
	if err := c.Allow(second); err != nil {
		t.Fatalf("rival copy refused: %v", err)
	}

	peerID := "node-a"
	// Each refused copy is counted against the peer.
	for i := 0; i < CopyCapDropLimit; i++ {
		if err := c.Allow(third); !errors.Is(err, ErrCopyCap) {
			t.Fatalf("drop %d: got err %v, want ErrCopyCap", i, err)
		}
		c.NoteDrop(peerID)
	}
	if !c.Limited(peerID) {
		t.Fatalf("peer %s not rate-limited after %d drops", peerID, CopyCapDropLimit)
	}
	if got := c.Drops(peerID); got != CopyCapDropLimit {
		t.Fatalf("drop count = %d, want %d", got, CopyCapDropLimit)
	}
	// A peer that has not dropped anything is never rate-limited.
	if c.Limited("node-b") {
		t.Fatalf("peer node-b rate-limited without any drop")
	}
}

// TestG3CopyCap_CheckpointReferencedAlwaysKept is the negative test for the
// dependency rule: a copy referenced by a stored checkpoint is kept even when
// the slot is full.
func TestG3CopyCap_CheckpointReferencedAlwaysKept(t *testing.T) {
	priv := capTestKey(t)
	signer := capTestSigner()
	c := NewCopyCap(0)

	first := capTestEntry(t, priv, signer, 1, "first")
	second := capTestEntry(t, priv, signer, 1, "second")
	dep := capTestEntry(t, priv, signer, 1, "dependency")

	h1 := capTestHash(t, first)
	hDep := capTestHash(t, dep)

	if err := c.Allow(first); err != nil {
		t.Fatalf("first copy refused: %v", err)
	}
	c.Anchor(first, h1)
	if err := c.Allow(second); err != nil {
		t.Fatalf("rival copy refused: %v", err)
	}

	// A checkpoint references the dependency copy: it must be kept.
	c.Checkpoint(authlog.Checkpoint{Household: "household-1", Seq: 1, Heads: []string{hDep}})
	if !c.Referenced(hDep) {
		t.Fatalf("checkpoint-referenced copy not marked as a dependency")
	}
	if err := c.Allow(dep); err != nil {
		t.Fatalf("checkpoint-referenced copy refused: %v", err)
	}
}

// TestG3CopyCap_AnchoredCopyNeverDropped is the negative test for the anchoring
// rule: the copy that becomes anchored is never dropped, even when it arrives
// third into a full slot.
func TestG3CopyCap_AnchoredCopyNeverDropped(t *testing.T) {
	priv := capTestKey(t)
	signer := capTestSigner()
	c := NewCopyCap(0)

	first := capTestEntry(t, priv, signer, 1, "first")
	second := capTestEntry(t, priv, signer, 1, "second")
	anchored := capTestEntry(t, priv, signer, 1, "anchored")

	h1 := capTestHash(t, first)
	hAnchored := capTestHash(t, anchored)
	if h1 == hAnchored {
		t.Fatalf("distinct copies must have distinct hashes")
	}

	// Two copies fill the slot before the anchored one arrives.
	if err := c.Allow(first); err != nil {
		t.Fatalf("first copy refused: %v", err)
	}
	if err := c.Allow(second); err != nil {
		t.Fatalf("second copy refused: %v", err)
	}

	// The fold anchors the copy that arrives third; it must never be dropped.
	c.Anchor(anchored, hAnchored)
	if err := c.Allow(anchored); err != nil {
		t.Fatalf("anchored copy refused: %v", err)
	}
}
