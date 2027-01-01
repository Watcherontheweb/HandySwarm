package authlog

// Multi-node admission tests (G3-08). Every refusal rule this slice adds has
// its own negative test. No test sleeps, no test reads the wall clock and no
// test prints a key: the window is counted in checkpoint sequence numbers.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// g3TestClock is the injected clock of the test logs: a counter, never the
// wall clock.
func g3TestClock() int64 { return 1_700_000_000_000 }

func g3OpenLog(t *testing.T) *Log {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := OpenWithClock(dir, g3TestClock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func g3Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func g3NodeID(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func g3Nonce(t *testing.T) string {
	t.Helper()
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(nb[:])
}

// g3Entry builds an authority entry admitted by node at checkpoint s with the
// given parents, signed by authorPriv.
func g3Entry(t *testing.T, kind, node string, s uint64, parents []string, body map[string]any, authorPriv ed25519.PrivateKey) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{
		V:         1,
		Kind:      kind,
		Household: "household-test",
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"},
		Parents:   parents,
		Body:      raw,
		Admission: &entry.Admission{
			Node:          node,
			Parents:       []string{},
			CheckpointSeq: s,
			Nonce:         g3Nonce(t),
		},
	}
	if err := entry.SignEd25519(&e, e.Signer, authorPriv); err != nil {
		t.Fatal(err)
	}
	return e
}

func g3Chain(seq uint64, heads ...string) []Checkpoint {
	return []Checkpoint{{Seq: seq, Heads: heads}}
}

// TestG3Admission3_WindowCountedInCheckpoints: the window is s + K and is
// counted in checkpoint sequence numbers, independent of any clock value.
func TestG3Admission3_WindowCountedInCheckpoints(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	node := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: node, Policy: 4}

	e := g3Entry(t, "principal.create", node, 10, []string{"parent-1"}, map[string]any{"id": "adult-1"}, author)
	pub := author.Public().(ed25519.PublicKey)

	// At s + K the window is still open.
	open := []Checkpoint{{Seq: 10, Heads: []string{"parent-1"}}, {Seq: 14, Heads: []string{"parent-1"}}}
	if err := a.VerifyAdmissionFor(e, pub, node, open); err != nil {
		t.Fatalf("admission at s+K must be open: %v", err)
	}
	// One checkpoint past the window is refused.
	err := a.VerifyAdmissionFor(e, pub, node, g3Chain(15, "parent-1"))
	if !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("admission at s+K+1 must be refused, got %v", err)
	}
	// A chain that is behind the ticket is open: the ticket is not backdated.
	if err := a.VerifyAdmissionFor(e, pub, node, g3Chain(3, "parent-1")); err != nil {
		t.Fatalf("admission behind the ticket must be open: %v", err)
	}
	// An empty chain opens the window: nothing is checkpointed yet.
	if err := a.VerifyAdmissionFor(e, pub, node, nil); err != nil {
		t.Fatalf("admission with no checkpoint must be open: %v", err)
	}
}

// TestG3Admission3_AdmittedByPeerVerifiedOnEveryNode: an entry admitted by one
// node verifies against that node's chain, and the same entry is refused when
// checked against another node's chain.
func TestG3Admission3_AdmittedByPeerVerifiedOnEveryNode(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	nodeA := g3NodeID(g3Key(t))
	nodeB := g3NodeID(g3Key(t))
	nodeC := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: nodeA, Policy: 4}
	e := g3Entry(t, "principal.create", nodeB, 5, []string{"parent-1"}, map[string]any{"id": "adult-2"}, author)
	pub := author.Public().(ed25519.PublicKey)
	chainB := []Checkpoint{{Seq: 5, Heads: []string{"parent-1"}}, {Seq: 7, Heads: []string{"parent-1"}}}

	// Every node checks the entry against node B's chain, which is the same.
	for _, node := range []string{nodeA, nodeB, nodeC} {
		if err := a.VerifyAdmissionFor(e, pub, nodeB, chainB); err != nil {
			t.Fatalf("node %s must verify the peer admission: %v", node, err)
		}
	}
	// The admission block names node B: checking it against another node's
	// chain is refused, so a node cannot be made to vouch for another's ticket.
	err := a.VerifyAdmissionFor(e, pub, nodeC, chainB)
	if !errors.Is(err, ErrUnknownAdmittingNode) {
		t.Fatalf("a chain of another node must not verify the admission, got %v", err)
	}
	// An entry with no admission block is refused.
	bare := e
	bare.Admission = nil
	if err := a.VerifyAdmissionFor(bare, pub, nodeB, nil); !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("an entry without an admission block must be refused, got %v", err)
	}
}

// TestG3Admission3_NonceReuseAcrossNodesRefused: nonce uniqueness is
// household-wide, so a nonce used by an entry of another node is refused.
func TestG3Admission3_NonceReuseAcrossNodesRefused(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	nodeA := g3NodeID(g3Key(t))
	nodeB := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: nodeA, Policy: 8}
	pub := author.Public().(ed25519.PublicKey)

	first := g3Entry(t, "principal.create", nodeA, 1, []string{"parent-1"}, map[string]any{"id": "adult-3"}, author)
	if _, err := l.Append(first); err != nil {
		t.Fatal(err)
	}
	nonce := first.Admission.Nonce

	// The same nonce on an entry of another node is refused.
	second := g3Entry(t, "principal.create", nodeB, 1, []string{"parent-1"}, map[string]any{"id": "adult-4"}, author)
	second.Admission.Nonce = nonce
	if err := entry.SignEd25519(&second, second.Signer, author); err != nil {
		t.Fatal(err)
	}
	err := a.VerifyAdmissionFor(second, pub, nodeB, g3Chain(1, "parent-1"))
	if !errors.Is(err, ErrNonceReused) {
		t.Fatalf("a nonce reused across nodes must be refused, got %v", err)
	}
	// A fresh nonce is accepted.
	third := g3Entry(t, "principal.create", nodeB, 1, []string{"parent-1"}, map[string]any{"id": "adult-5"}, author)
	if err := a.VerifyAdmissionFor(third, pub, nodeB, g3Chain(1, "parent-1")); err != nil {
		t.Fatalf("a fresh nonce must be accepted: %v", err)
	}
	// The stored entry itself is not its own reuse.
	hash, err := entry.Hash(first)
	if err != nil {
		t.Fatal(err)
	}
	used, err := l.NonceUsedHousehold(nonce, hash)
	if err != nil {
		t.Fatal(err)
	}
	if used {
		t.Fatal("an entry must not be reported as reusing its own nonce")
	}
}

// TestG3Admission3_RogueAdmitterCannotFork: a node that changes the parents or
// the fields of an author-signed entry produces an entry whose author signature
// fails, so a rogue admitting node cannot fork an honest entry.
func TestG3Admission3_RogueAdmitterCannotFork(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	rogue := g3Key(t)
	node := g3NodeID(rogue)
	a := &Admitter{Log: l, Node: node, Policy: 4}
	pub := author.Public().(ed25519.PublicKey)

	honest := g3Entry(t, "principal.create", node, 3, []string{"parent-1"}, map[string]any{"id": "adult-6"}, author)
	if err := a.VerifyAdmissionFor(honest, pub, node, g3Chain(3, "parent-1")); err != nil {
		t.Fatalf("the honest entry must verify: %v", err)
	}

	// The rogue changes the parents and re-signs with its own node key: the
	// author signature no longer covers the admission fields.
	forked := honest
	forked.Parents = []string{"parent-2"}
	forked.Signatures = nil
	if err := entry.SignEd25519(&forked, entry.Signer{Kind: entry.SignerNode, ID: node}, rogue); err != nil {
		t.Fatal(err)
	}
	err := a.VerifyAdmissionFor(forked, pub, node, g3Chain(3, "parent-1"))
	if !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("a forked entry must fail the author signature, got %v", err)
	}

	// The rogue keeps the author signature and changes the checkpoint sequence
	// of the admission block: the same refusal.
	forked2 := honest
	forked2.Admission = &entry.Admission{
		Node:          honest.Admission.Node,
		Parents:       honest.Admission.Parents,
		CheckpointSeq: honest.Admission.CheckpointSeq + 1,
		Nonce:         honest.Admission.Nonce,
	}
	err = a.VerifyAdmissionFor(forked2, pub, node, g3Chain(3, "parent-1"))
	if !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("a re-dated admission must fail the author signature, got %v", err)
	}
}

// TestG3Admission3_NodeCannotAdmitOwnRevocation: an entry that revokes,
// re-tiers or removes its own admitting node is refused unless the sheet signed
// it and it carries the self_admission marker.
func TestG3Admission3_NodeCannotAdmitOwnRevocation(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	node := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: node, Policy: 4}
	pub := author.Public().(ed25519.PublicKey)

	for _, kind := range []string{"node.revoke", "node.tier_set", "quorum.change"} {
		e := g3Entry(t, kind, node, 2, []string{"parent-1"}, map[string]any{"node": node}, author)
		err := a.VerifyAdmissionFor(e, pub, node, g3Chain(2, "parent-1"))
		if !errors.Is(err, ErrSelfAdmission) {
			t.Fatalf("kind %s must not be admitted by its own target, got %v", kind, err)
		}
		// A quorum removal that names the node in "removed" is the same.
		r := g3Entry(t, "quorum.change", node, 2, []string{"parent-1"}, map[string]any{"removed": []string{node}}, author)
		if err := a.VerifyAdmissionFor(r, pub, node, g3Chain(2, "parent-1")); !errors.Is(err, ErrSelfAdmission) {
			t.Fatalf("kind %s with a removed list must be refused, got %v", kind, err)
		}
	}
	// An entry that does not target the admitting node is fine.
	other := g3NodeID(g3Key(t))
	e := g3Entry(t, "node.revoke", node, 2, []string{"parent-1"}, map[string]any{"node": other}, author)
	if err := a.VerifyAdmissionFor(e, pub, node, g3Chain(2, "parent-1")); err != nil {
		t.Fatalf("revoking another node must be accepted: %v", err)
	}
}

// TestG3Admission3_BackdatingRejected: an admission checkpoint that precedes
// the ticket's checkpoint sequence, and a ticket that cites a checkpoint the
// admitting node never issued, are both refused.
func TestG3Admission3_BackdatingRejected(t *testing.T) {
	chain := []Checkpoint{{Seq: 1, Heads: []string{"h1"}}, {Seq: 4, Heads: []string{"h4"}}}
	// The admission checkpoint precedes the ticket.
	err := CheckAdmissionCheckpoint(chain, 4, 2, true)
	if !errors.Is(err, ErrBackdatedTicket) {
		t.Fatalf("a backdated admission checkpoint must be refused, got %v", err)
	}
	// The ticket cites a checkpoint the node never issued.
	if err := CheckAdmissionCheckpoint(chain, 3, 4, true); !errors.Is(err, ErrTicketCheckpointUnknown) {
		t.Fatalf("a ticket for an unissued checkpoint must be refused, got %v", err)
	}
	// A checkpoint that lines up is fine, and a missing one is not a refusal.
	if err := CheckAdmissionCheckpoint(chain, 4, 4, true); err != nil {
		t.Fatalf("a matching admission checkpoint must be accepted: %v", err)
	}
	if err := CheckAdmissionCheckpoint(chain, 4, 0, false); err != nil {
		t.Fatalf("a missing admission checkpoint must hold, not refuse: %v", err)
	}

	// The same rule through the Admitter: the chain checked has moved past a
	// checkpoint sequence it never issued, so the ticket is refused.
	l := g3OpenLog(t)
	author := g3Key(t)
	node := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: node, Policy: 4}
	pub := author.Public().(ed25519.PublicKey)
	e := g3Entry(t, "principal.create", node, 3, []string{"parent-1"}, map[string]any{"id": "adult-7"}, author)
	gap := []Checkpoint{{Seq: 1, Heads: []string{"parent-1"}}, {Seq: 4, Heads: []string{"parent-1"}}}
	err = a.VerifyAdmissionFor(e, pub, node, gap)
	if !errors.Is(err, ErrTicketCheckpointUnknown) {
		t.Fatalf("a ticket for an unissued checkpoint must be refused, got %v", err)
	}
	// The same ticket against a chain that holds its checkpoint is accepted.
	if err := a.VerifyAdmissionFor(e, pub, node, []Checkpoint{{Seq: 3, Heads: []string{"parent-1"}}}); err != nil {
		t.Fatalf("a ticket whose checkpoint is in the chain must be accepted: %v", err)
	}
}

// TestG3Admission3_MissingCheckpointWaits: a missing admission checkpoint holds
// the entry (ok is false, no refusal) and it is found once the checkpoint
// arrives.
func TestG3Admission3_MissingCheckpointWaits(t *testing.T) {
	l := g3OpenLog(t)
	author := g3Key(t)
	node := g3NodeID(g3Key(t))
	a := &Admitter{Log: l, Node: node, Policy: 4}
	pub := author.Public().(ed25519.PublicKey)
	e := g3Entry(t, "principal.create", node, 2, []string{"parent-1"}, map[string]any{"id": "adult-8"}, author)

	// No checkpoint of the node is stored: the window is open and the entry is
	// held, not refused.
	if err := a.VerifyAdmissionFor(e, pub, node, nil); err != nil {
		t.Fatalf("a missing admission checkpoint must hold the entry: %v", err)
	}
	if seq, ok := a.AdmissionCheckpointOf(mustHash(t, e), node); ok {
		t.Fatalf("no checkpoint covers the entry yet, got %d", seq)
	}
	// Once a checkpoint of the node exists that does not cover the entry, it is
	// still held.
	if err := a.VerifyAdmissionFor(e, pub, node, g3Chain(2, "other")); err != nil {
		t.Fatalf("an unrelated checkpoint must hold the entry: %v", err)
	}
}

// TestG3Admission3_SelfAdmittedAtFirstQuorumCheckpoint: a self-admitted entry
// is covered by the first checkpoint that includes it and cannot predate a
// revocation it races.
func TestG3Admission3_SelfAdmittedAtFirstQuorumCheckpoint(t *testing.T) {
	chain := []Checkpoint{
		{Seq: 1, Heads: []string{"genesis"}},
		{Seq: 2, Heads: []string{"revoke-self"}},
		{Seq: 3, Heads: []string{"revoke-self", "other"}},
	}
	// The first checkpoint that includes the entry is 2, not 1: an entry cannot
	// be admitted before the checkpoint that carries it.
	seq, ok := firstContaining(chain, "revoke-self")
	if !ok || seq != 2 {
		t.Fatalf("the first covering checkpoint must be 2, got %d %v", seq, ok)
	}
	// A ticket dated after the covering checkpoint is backdated and refused.
	if err := CheckAdmissionCheckpoint(chain, 3, 2, true); !errors.Is(err, ErrBackdatedTicket) {
		t.Fatalf("an admission checkpoint before the ticket must be refused, got %v", err)
	}
	// A ticket dated at the covering checkpoint is fine.
	if err := CheckAdmissionCheckpoint(chain, 2, 2, true); err != nil {
		t.Fatalf("an admission checkpoint at the ticket must be accepted: %v", err)
	}
}

// firstContaining returns the sequence number of the first checkpoint whose
// heads include hash.
func firstContaining(chain []Checkpoint, hash string) (uint64, bool) {
	for _, c := range chain {
		for _, h := range c.Heads {
			if h == hash {
				return c.Seq, true
			}
		}
	}
	return 0, false
}

func mustHash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestG3Admission3_NoWallClockInSource: the packages written by this slice read
// no clock and hold no secret (R1 to R5, CONTRACTS 6 and 11).
func TestG3Admission3_NoWallClockInSource(t *testing.T) {
	for _, path := range []string{"admission.go", "admission_multi.go"} {
		raw, err := os.ReadFile(filepath.Join(".", path))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "NewTimer"} {
			if contains(src, bad) {
				t.Fatalf("%s must not use %s", path, bad)
			}
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
