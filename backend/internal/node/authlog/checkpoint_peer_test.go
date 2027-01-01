package authlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

// g3PeerNode is one enrolled node of a test quorum: its key, its enrolled id
// and a clock the test moves by hand (no wall clock, no sleeps).
type g3PeerNode struct {
	id   string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	now  int64
}

func newG3PeerNode(t *testing.T, id string) *g3PeerNode {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	return &g3PeerNode{id: id, priv: priv, pub: pub, now: 1000}
}

// sign builds and signs a checkpoint of n extending prev (nil for the first).
func (n *g3PeerNode) sign(t *testing.T, prev *Checkpoint, seq uint64, prevHash string, cits map[string]string) Checkpoint {
	t.Helper()
	c := Checkpoint{
		Household:  "household-test",
		Node:       n.id,
		Seq:        seq,
		PrevHash:   prevHash,
		Heads:      []string{},
		NodeTimeMs: n.now,
		Nonce:      hex.EncodeToString([]byte(n.id)),
		Citations:  cits,
	}
	if c.Citations == nil {
		c.Citations = map[string]string{}
	}
	hb, err := c.hashBytes()
	if err != nil {
		t.Fatalf("checkpoint hash: %v", err)
	}
	c.Sig = ed25519.Sign(n.priv, hb)
	return c
}

// next signs the next checkpoint of n on top of prev.
func (n *g3PeerNode) next(t *testing.T, prev *Checkpoint, cits map[string]string) Checkpoint {
	t.Helper()
	n.now += 10
	var seq uint64 = 1
	var prevHash string
	if prev != nil {
		seq = prev.Seq + 1
		h, err := prev.Hash()
		if err != nil {
			t.Fatalf("prev hash: %v", err)
		}
		prevHash = h
	}
	return n.sign(t, prev, seq, prevHash, cits)
}

func openG3PeerLog(t *testing.T) *Log {
	t.Helper()
	dir := stateDir(t)
	l, err := OpenWithClock(dir, func() int64 { return 1 })
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// g3PeerWriter builds a Writer for n with an injected clock and a quorum set.
func g3PeerWriter(t *testing.T, l *Log, n *g3PeerNode, quorum []string) *Writer {
	t.Helper()
	return &Writer{
		Log:        l,
		Household:  "household-test",
		Node:       n.id,
		NodeKey:    n.priv,
		Quorum:     quorum,
		Clock:      func() int64 { return n.now },
		TimeSynced: func() bool { return true },
	}
}

// TestG3Checkpoint3_Gate2HashesUnchanged proves that a Gate 2 checkpoint, with
// no node and no citations, hashes exactly as the Gate 2 hash view did: the
// node field is omitted while empty, so the signed bytes are unchanged.
func TestG3Checkpoint3_Gate2HashesUnchanged(t *testing.T) {
	l := openG3PeerLog(t)
	g2 := Checkpoint{
		Household:  "household-test",
		Seq:        1,
		PrevHash:   "",
		Heads:      []string{},
		NodeTimeMs: 1000,
		Nonce:      "nonce-gate2",
		Citations:  map[string]string{},
	}
	// The Gate 2 view of a checkpoint had no node field at all.
	view := struct {
		Household  string            `json:"household"`
		Seq        uint64            `json:"seq"`
		PrevHash   string            `json:"prev_hash"`
		Heads      []string          `json:"heads"`
		NodeTimeMs int64             `json:"node_time_ms"`
		Nonce      string            `json:"nonce"`
		Citations  map[string]string `json:"citations"`
	}{g2.Household, g2.Seq, g2.PrevHash, g2.Heads, g2.NodeTimeMs, g2.Nonce, g2.Citations}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal gate 2 view: %v", err)
	}
	sum, err := canon.EntryHash(checkpointDomain, raw)
	if err != nil {
		t.Fatalf("gate 2 hash: %v", err)
	}
	want := hex.EncodeToString(sum[:])
	got, err := g2.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if got != want {
		t.Fatalf("Gate 2 checkpoint hash changed: got %s, want %s", got, want)
	}
	// A Gate 2 checkpoint still verifies and stores under its key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	signed := g2
	hb, err := signed.hashBytes()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	signed.Sig = ed25519.Sign(priv, hb)
	if err := Verify(nil, signed, pub); err != nil {
		t.Fatalf("Gate 2 checkpoint no longer verifies: %v", err)
	}
	if err := l.saveCheckpointFor(hex.EncodeToString(pub), signed); err != nil {
		t.Fatalf("save Gate 2 checkpoint: %v", err)
	}
}

// TestG3Checkpoint3_CitationsFilled proves that with a quorum of three,
// node-a's checkpoint cites the latest held checkpoint of node-b and node-c.
func TestG3Checkpoint3_CitationsFilled(t *testing.T) {
	l := openG3PeerLog(t)
	a := newG3PeerNode(t, "node-a")
	b := newG3PeerNode(t, "node-b")
	c := newG3PeerNode(t, "node-c")
	quorum := []string{"node-a", "node-b", "node-c"}

	// node-b and node-c each hold a first checkpoint.
	bc1 := b.next(t, nil, nil)
	if _, err := l.StorePeer(bc1, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint: %v", err)
	}
	cc1 := c.next(t, nil, nil)
	if _, err := l.StorePeer(cc1, c.pub); err != nil {
		t.Fatalf("store node-c checkpoint: %v", err)
	}

	w := g3PeerWriter(t, l, a, quorum)
	ac1, err := w.Next("nonce-a1")
	if err != nil {
		t.Fatalf("node-a checkpoint: %v", err)
	}
	if ac1.Node != "node-a" {
		t.Fatalf("checkpoint node = %q, want node-a", ac1.Node)
	}
	bh, err := bc1.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	ch, err := cc1.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if ac1.Citations["node-b"] != bh {
		t.Fatalf("citation of node-b = %q, want %q", ac1.Citations["node-b"], bh)
	}
	if ac1.Citations["node-c"] != ch {
		t.Fatalf("citation of node-c = %q, want %q", ac1.Citations["node-c"], ch)
	}
	if _, ok := ac1.Citations["node-a"]; ok {
		t.Fatalf("checkpoint cites its own node")
	}

	// node-b moves on; node-a's next checkpoint cites the newer head.
	bc2 := b.next(t, &bc1, nil)
	if _, err := l.StorePeer(bc2, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint 2: %v", err)
	}
	ac2, err := w.Next("nonce-a2")
	if err != nil {
		t.Fatalf("node-a checkpoint 2: %v", err)
	}
	bh2, err := bc2.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if ac2.Citations["node-b"] != bh2 {
		t.Fatalf("citation of node-b = %q, want the newer %q", ac2.Citations["node-b"], bh2)
	}
}

// TestG3Checkpoint3_MissingCitationRefused proves that a peer checkpoint whose
// citation is not stored is refused with ErrMissingCitation.
func TestG3Checkpoint3_MissingCitationRefused(t *testing.T) {
	l := openG3PeerLog(t)
	c := newG3PeerNode(t, "node-c")
	// node-c's first checkpoint cites a node-b checkpoint this node never held.
	missing := "0000000000000000000000000000000000000000000000000000000000000000"
	cc1 := c.next(t, nil, map[string]string{"node-b": missing})
	fault, err := l.StorePeer(cc1, c.pub)
	if !errors.Is(err, ErrMissingCitation) {
		t.Fatalf("StorePeer error = %v, want ErrMissingCitation", err)
	}
	if fault != nil {
		t.Fatalf("StorePeer returned a fault for a missing citation")
	}
	chain, err := l.PeerChain("node-c")
	if err != nil {
		t.Fatalf("PeerChain: %v", err)
	}
	if len(chain) != 0 {
		t.Fatalf("refused checkpoint was stored")
	}
}

// TestG3Checkpoint3_CitationRegressedRefused proves that a peer checkpoint
// whose citation of a member is older than the one cited by the same node's
// previous checkpoint is refused with ErrCitationRegressed.
func TestG3Checkpoint3_CitationRegressedRefused(t *testing.T) {
	l := openG3PeerLog(t)
	b := newG3PeerNode(t, "node-b")
	c := newG3PeerNode(t, "node-c")
	bc1 := b.next(t, nil, nil)
	if _, err := l.StorePeer(bc1, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint 1: %v", err)
	}
	bc2 := b.next(t, &bc1, nil)
	if _, err := l.StorePeer(bc2, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint 2: %v", err)
	}
	bh1, err := bc1.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	bh2, err := bc2.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	// node-c's first checkpoint cites node-b's newer checkpoint.
	cc1 := c.next(t, nil, map[string]string{"node-b": bh2})
	if _, err := l.StorePeer(cc1, c.pub); err != nil {
		t.Fatalf("store node-c checkpoint 1: %v", err)
	}
	// node-c's second checkpoint regresses: it cites node-b's older checkpoint.
	cc2 := c.next(t, &cc1, map[string]string{"node-b": bh1})
	fault, err := l.StorePeer(cc2, c.pub)
	if !errors.Is(err, ErrCitationRegressed) {
		t.Fatalf("StorePeer error = %v, want ErrCitationRegressed", err)
	}
	if fault != nil {
		t.Fatalf("StorePeer returned a fault for a regressed citation")
	}
	chain, err := l.PeerChain("node-c")
	if err != nil {
		t.Fatalf("PeerChain: %v", err)
	}
	if len(chain) != 1 {
		t.Fatalf("node-c chain has %d checkpoints, want 1", len(chain))
	}
	// A citation that stays or moves forward is fine.
	cc3 := c.next(t, &cc1, map[string]string{"node-b": bh2})
	if _, err := l.StorePeer(cc3, c.pub); err != nil {
		t.Fatalf("store node-c checkpoint 3: %v", err)
	}
}

// TestG3Checkpoint3_PeerChainFaults proves that a gap, a repeat and a fork in
// node-b's chain each give a NodeKeyFault with the right reason and that the
// evidence is kept. A node-key duplicate is not an error: it is stored as
// evidence and returned as the fault, so the fold can record it.
func TestG3Checkpoint3_PeerChainFaults(t *testing.T) {
	l := openG3PeerLog(t)
	b := newG3PeerNode(t, "node-b")
	bc1 := b.next(t, nil, nil)
	if _, err := l.StorePeer(bc1, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint: %v", err)
	}
	bh1, err := bc1.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}

	// A gap: sequence 3 after sequence 1.
	gap := b.sign(t, &bc1, 3, bh1, nil)
	fault, err := l.StorePeer(gap, b.pub)
	if err != nil {
		t.Fatalf("StorePeer error = %v, want a fault and no error", err)
	}
	if fault == nil || fault.Reason != "gap" || !errors.Is(fault, ErrNodeKeyDuplicate) {
		t.Fatalf("gap fault = %v, want a gap NodeKeyFault", fault)
	}

	// A repeat: sequence 1 again.
	rep := b.sign(t, &bc1, 1, "", nil)
	fault, err = l.StorePeer(rep, b.pub)
	if err != nil {
		t.Fatalf("StorePeer error = %v, want a fault and no error", err)
	}
	if fault == nil || fault.Reason != "repeat" || !errors.Is(fault, ErrNodeKeyDuplicate) {
		t.Fatalf("repeat fault = %v, want a repeat NodeKeyFault", fault)
	}

	// A fork: the right sequence but the wrong previous hash.
	fork := b.sign(t, &bc1, 2, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", nil)
	fault, err = l.StorePeer(fork, b.pub)
	if err != nil {
		t.Fatalf("StorePeer error = %v, want a fault and no error", err)
	}
	if fault == nil || fault.Reason != "fork" || !errors.Is(fault, ErrNodeKeyDuplicate) {
		t.Fatalf("fork fault = %v, want a fork NodeKeyFault", fault)
	}

	// The evidence is kept.
	ev, err := l.PeerEvidence("node-b")
	if err != nil {
		t.Fatalf("PeerEvidence: %v", err)
	}
	if len(ev) != 3 {
		t.Fatalf("kept %d evidence checkpoints, want 3", len(ev))
	}
	// The faulted checkpoints never entered the node's chain.
	chain, err := l.PeerChain("node-b")
	if err != nil {
		t.Fatalf("PeerChain: %v", err)
	}
	if len(chain) != 1 || chain[0].Seq != 1 {
		t.Fatalf("node-b chain has %d checkpoints, want only sequence 1", len(chain))
	}
}

// TestG3Checkpoint3_PeerTimeBackwardsRefused proves that a peer checkpoint
// whose node time went backwards is refused with ErrClockBackwards.
func TestG3Checkpoint3_PeerTimeBackwardsRefused(t *testing.T) {
	l := openG3PeerLog(t)
	b := newG3PeerNode(t, "node-b")
	bc1 := b.next(t, nil, nil)
	if _, err := l.StorePeer(bc1, b.pub); err != nil {
		t.Fatalf("store node-b checkpoint: %v", err)
	}
	bh1, err := bc1.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	b.now = bc1.NodeTimeMs - 1
	bad := b.sign(t, &bc1, 2, bh1, nil)
	fault, err := l.StorePeer(bad, b.pub)
	if !errors.Is(err, ErrClockBackwards) {
		t.Fatalf("StorePeer error = %v, want ErrClockBackwards", err)
	}
	if fault != nil {
		t.Fatalf("StorePeer returned a fault for a backwards clock")
	}
	chain, err := l.PeerChain("node-b")
	if err != nil {
		t.Fatalf("PeerChain: %v", err)
	}
	if len(chain) != 1 {
		t.Fatalf("node-b chain has %d checkpoints, want 1", len(chain))
	}
}

// TestG3Checkpoint3_SavedBeforeUse proves that when the save fails, as a
// failing fsync would, Writer.Next returns an error and the checkpoint is
// neither stored nor returned: no publish without save.
func TestG3Checkpoint3_SavedBeforeUse(t *testing.T) {
	l := openG3PeerLog(t)
	a := newG3PeerNode(t, "node-a")
	published := false
	w := g3PeerWriter(t, l, a, []string{"node-a"})
	w.beforeSave = func() error { return errors.New("fsync failed") }
	w.Publish = func(Checkpoint) { published = true }
	c, err := w.Next("nonce-a1")
	if err == nil {
		t.Fatalf("Next returned no error for a failing save")
	}
	if published {
		t.Fatalf("Next published a checkpoint whose save failed")
	}
	if c.Seq != 0 || c.Nonce != "" {
		t.Fatalf("Next returned a checkpoint for a failing save")
	}
	all, err := l.Checkpoints()
	if err != nil {
		t.Fatalf("Checkpoints: %v", err)
	}
	for _, got := range all {
		if got.Node == "node-a" {
			t.Fatalf("a checkpoint was stored although its save failed")
		}
	}
}
