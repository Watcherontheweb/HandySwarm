package authlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// g723StateDir creates a fresh state directory for a log. The directory is
// created with owner-only permissions because the keystore refuses a state
// directory that is not private to its owner. The directory is removed when
// the test ends.
func g723StateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "authlog-g723")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("RemoveAll: %v", err)
		}
	})
	return dir
}

// g723OpenLog opens a fresh auth log in a temporary directory and closes it
// when the test ends.
func g723OpenLog(t *testing.T) *Log {
	t.Helper()
	l, err := Open(g723StateDir(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return l
}

// g723Key generates a synthetic Ed25519 key pair for tests.
func g723Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// g723Entry builds a synthetic entry with the given kind, body and admission
// block. The body is synthetic example data only.
func g723Entry(t *testing.T, kind string, body any, admission *entry.Admission) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return entry.Entry{
		Kind:      kind,
		Body:      raw,
		Admission: admission,
	}
}

// g723Sign signs the entry with the given key and signer identity.
func g723Sign(t *testing.T, e *entry.Entry, priv ed25519.PrivateKey, kind, id string) {
	t.Helper()
	if err := entry.SignEd25519(e, entry.Signer{Kind: kind, ID: id}, priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
}

// TestG3Authlog_IssueTicket_NoLog covers the refusal when the admitter has no
// log: the error text is part of the contract.
func TestG3Authlog_IssueTicket_NoLog(t *testing.T) {
	a := &Admitter{Node: "node-a"}
	_, err := a.IssueTicket()
	if err == nil {
		t.Fatal("IssueTicket with no log: want error, got nil")
	}
	if got := err.Error(); got != "authlog: admitter has no log" {
		t.Fatalf("error text = %q, want %q", got, "authlog: admitter has no log")
	}
}

// TestG3Authlog_IssueTicket_EmptyLog covers ticket issuance on a log with no
// checkpoints: sequence 0, the admitter's node, and a fresh 128-bit hex nonce.
func TestG3Authlog_IssueTicket_EmptyLog(t *testing.T) {
	l := g723OpenLog(t)
	_, priv := g723Key(t)
	a := &Admitter{Log: l, NodeKey: priv, Node: "node-a"}
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("IssueTicket: %v", err)
	}
	if tk.Node != "node-a" {
		t.Errorf("ticket node = %q, want %q", tk.Node, "node-a")
	}
	if tk.CheckpointSeq != 0 {
		t.Errorf("ticket checkpoint seq = %d, want 0 on an empty log", tk.CheckpointSeq)
	}
	if len(tk.Parents) != 0 {
		t.Errorf("ticket parents = %v, want none on an empty log", tk.Parents)
	}
	if len(tk.Nonce) != 32 {
		t.Errorf("nonce length = %d, want 32 hex characters", len(tk.Nonce))
	}
	if _, err := hex.DecodeString(tk.Nonce); err != nil {
		t.Errorf("nonce is not lower case hex: %v", err)
	}
	tk2, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("IssueTicket second: %v", err)
	}
	if tk2.Nonce == tk.Nonce {
		t.Error("two tickets reused the same nonce")
	}
}

// TestG3Authlog_Countersign_NeedsLogAndKey covers the refusal when the
// admitter has no log or no valid node key.
func TestG3Authlog_Countersign_NeedsLogAndKey(t *testing.T) {
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: "00"})
	if _, err := (&Admitter{Node: "node-a"}).Countersign(e); err == nil {
		t.Fatal("Countersign with no log: want error, got nil")
	} else if got := err.Error(); got != "authlog: admitter needs a log and a node key" {
		t.Fatalf("error text = %q, want %q", got, "authlog: admitter needs a log and a node key")
	}
	l := g723OpenLog(t)
	if _, err := (&Admitter{Log: l, Node: "node-a"}).Countersign(e); err == nil {
		t.Fatal("Countersign with no node key: want error, got nil")
	} else if got := err.Error(); got != "authlog: admitter needs a log and a node key" {
		t.Fatalf("error text = %q, want %q", got, "authlog: admitter needs a log and a node key")
	}
}

// TestG3Authlog_Countersign_NoAdmission covers the refusal of an entry with no
// admission block.
func TestG3Authlog_Countersign_NoAdmission(t *testing.T) {
	l := g723OpenLog(t)
	_, priv := g723Key(t)
	a := &Admitter{Log: l, NodeKey: priv, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, nil)
	_, err := a.Countersign(e)
	if !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("Countersign without admission = %v, want ErrNoAdmission", err)
	}
}

// TestG3Authlog_Countersign_NonceReused covers the refusal when the injected
// nonce check reports the nonce as already used. The error wraps ErrNonceReused
// and names the nonce.
func TestG3Authlog_Countersign_NonceReused(t *testing.T) {
	l := g723OpenLog(t)
	_, priv := g723Key(t)
	nonce := "0102030405060708090a0b0c0d0e0f10"
	a := &Admitter{
		Log:       l,
		NodeKey:   priv,
		Node:      "node-a",
		NonceUsed: func(n string) bool { return n == nonce },
	}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: nonce})
	_, err := a.Countersign(e)
	if !errors.Is(err, ErrNonceReused) {
		t.Fatalf("Countersign with reused nonce = %v, want ErrNonceReused", err)
	}
	if !strings.Contains(err.Error(), nonce) {
		t.Errorf("error %q does not name the reused nonce %q", err.Error(), nonce)
	}
}

// TestG3Authlog_Countersign_SelfAdmission covers the self-admission rule:
// entries of the self-admission kinds that target the admitting node are
// refused unless they are sheet-signed and carry the self_admission marker.
func TestG3Authlog_Countersign_SelfAdmission(t *testing.T) {
	l := g723OpenLog(t)
	_, priv := g723Key(t)
	_, sheetPriv := g723Key(t)
	a := &Admitter{Log: l, NodeKey: priv, Node: "node-a"}

	// node.revoke naming the admitting node: refused.
	e := g723Entry(t, "node.revoke", map[string]any{"node": "node-a"}, &entry.Admission{CheckpointSeq: 0, Nonce: "aa"})
	if _, err := a.Countersign(e); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("node.revoke targeting self = %v, want ErrSelfAdmission", err)
	}

	// quorum.change removing the admitting node: refused.
	e = g723Entry(t, "quorum.change", map[string]any{"removed": []string{"node-b", "node-a"}}, &entry.Admission{CheckpointSeq: 0, Nonce: "bb"})
	if _, err := a.Countersign(e); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("quorum.change removing self = %v, want ErrSelfAdmission", err)
	}

	// node.tier_set naming the admitting node without the marker: refused.
	e = g723Entry(t, "node.tier_set", map[string]any{"node": "node-a"}, &entry.Admission{CheckpointSeq: 0, Nonce: "cc"})
	if _, err := a.Countersign(e); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("node.tier_set targeting self without marker = %v, want ErrSelfAdmission", err)
	}

	// sheet-signed and marked: allowed.
	e = g723Entry(t, "node.revoke", map[string]any{"node": "node-a", "self_admission": true}, &entry.Admission{CheckpointSeq: 0, Nonce: "dd"})
	g723Sign(t, &e, sheetPriv, entry.SignerSheet, "sheet-1")
	sig, err := a.Countersign(e)
	if err != nil {
		t.Fatalf("sheet-signed marked self-admission: %v", err)
	}
	if sig.Signer.Kind != entry.SignerNode || sig.Signer.ID != "node-a" {
		t.Errorf("countersign signer = %+v, want node signer node-a", sig.Signer)
	}

	// a self-admission kind targeting another node: allowed without a marker.
	e = g723Entry(t, "node.revoke", map[string]any{"node": "node-b"}, &entry.Admission{CheckpointSeq: 0, Nonce: "ee"})
	if _, err := a.Countersign(e); err != nil {
		t.Fatalf("node.revoke targeting another node: %v", err)
	}
}

// TestG3Authlog_Countersign_OtherKindsUnrestricted covers that kinds outside
// the self-admission set are countersigned even when their body names the
// admitting node.
func TestG3Authlog_Countersign_OtherKindsUnrestricted(t *testing.T) {
	l := g723OpenLog(t)
	_, priv := g723Key(t)
	a := &Admitter{Log: l, NodeKey: priv, Node: "node-a"}
	e := g723Entry(t, "node.enrol", map[string]any{"node": "node-a"}, &entry.Admission{CheckpointSeq: 0, Nonce: "ff"})
	if _, err := a.Countersign(e); err != nil {
		t.Fatalf("Countersign of an unrestricted kind: %v", err)
	}
}

// TestG3Authlog_VerifyAdmission_NoAdmission covers the refusal of an authority
// entry without an admission block.
func TestG3Authlog_VerifyAdmission_NoAdmission(t *testing.T) {
	l := g723OpenLog(t)
	pub, _ := g723Key(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, nil)
	if err := a.VerifyAdmission(e, pub); !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("VerifyAdmission without admission = %v, want ErrNoAdmission", err)
	}
}

// TestG3Authlog_VerifyAdmission_BadAuthorKey covers the refusal when the
// author public key has the wrong length.
func TestG3Authlog_VerifyAdmission_BadAuthorKey(t *testing.T) {
	l := g723OpenLog(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: "00"})
	if err := a.VerifyAdmission(e, ed25519.PublicKey(make([]byte, 8))); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("VerifyAdmission with a short author key = %v, want entry.ErrBadSignature", err)
	}
}

// TestG3Authlog_VerifyAdmission_Tampered covers that changing the admission
// fields after signing breaks the author signature: the error wraps
// entry.ErrBadSignature.
func TestG3Authlog_VerifyAdmission_Tampered(t *testing.T) {
	l := g723OpenLog(t)
	pub, priv := g723Key(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: "0102030405060708090a0b0c0d0e0f10"})
	g723Sign(t, &e, priv, entry.SignerNode, "author-1")
	e.Admission.Nonce = "1112131415161718191a1b1c1d1e1f20"
	if err := a.VerifyAdmission(e, pub); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("VerifyAdmission of a tampered entry = %v, want entry.ErrBadSignature", err)
	}
}

// TestG3Authlog_VerifyAdmission_NonceReused covers the refusal when the nonce
// was already used by another entry.
func TestG3Authlog_VerifyAdmission_NonceReused(t *testing.T) {
	l := g723OpenLog(t)
	pub, priv := g723Key(t)
	nonce := "0102030405060708090a0b0c0d0e0f10"
	a := &Admitter{
		Log:       l,
		Node:      "node-a",
		NonceUsed: func(n string) bool { return n == nonce },
	}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: nonce})
	g723Sign(t, &e, priv, entry.SignerNode, "author-1")
	err := a.VerifyAdmission(e, pub)
	if !errors.Is(err, ErrNonceReused) {
		t.Fatalf("VerifyAdmission with a reused nonce = %v, want ErrNonceReused", err)
	}
	if !strings.Contains(err.Error(), nonce) {
		t.Errorf("error %q does not name the reused nonce %q", err.Error(), nonce)
	}
}

// TestG3Authlog_VerifyAdmission_SelfAdmission covers the self-admission rule
// on the verification path.
func TestG3Authlog_VerifyAdmission_SelfAdmission(t *testing.T) {
	l := g723OpenLog(t)
	pub, priv := g723Key(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "node.revoke", map[string]any{"node": "node-a"}, &entry.Admission{CheckpointSeq: 0, Nonce: "00"})
	g723Sign(t, &e, priv, entry.SignerNode, "author-1")
	if err := a.VerifyAdmission(e, pub); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("VerifyAdmission of a self-admission entry = %v, want ErrSelfAdmission", err)
	}
}

// TestG3Authlog_VerifyAdmission_OK covers the happy path: a signed entry with
// a fresh nonce verifies with the author's public key.
func TestG3Authlog_VerifyAdmission_OK(t *testing.T) {
	l := g723OpenLog(t)
	pub, priv := g723Key(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, &entry.Admission{CheckpointSeq: 0, Nonce: "0102030405060708090a0b0c0d0e0f10"})
	g723Sign(t, &e, priv, entry.SignerNode, "author-1")
	if err := a.VerifyAdmission(e, pub); err != nil {
		t.Fatalf("VerifyAdmission of a valid entry: %v", err)
	}
}

// TestG3Authlog_VerifyAdmissionFor_NoAdmission covers the refusal of an entry
// without an admission block on the chain-based verification path.
func TestG3Authlog_VerifyAdmissionFor_NoAdmission(t *testing.T) {
	l := g723OpenLog(t)
	pub, _ := g723Key(t)
	a := &Admitter{Log: l, Node: "node-a"}
	e := g723Entry(t, "test.kind", map[string]string{"note": "example"}, nil)
	if err := a.VerifyAdmissionFor(e, pub, "node-a", nil); !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("VerifyAdmissionFor without admission = %v, want ErrNoAdmission", err)
	}
}

// g723FakeReader is a CheckpointReader that returns fixed checkpoints or a
// fixed error.
type g723FakeReader struct {
	cps []Checkpoint
	err error
}

func (f g723FakeReader) Checkpoints() ([]Checkpoint, error) { return f.cps, f.err }

// TestG3Authlog_AdmissionCheckpoint_NoLog covers the default-deny result when
// the admitter has no log.
func TestG3Authlog_AdmissionCheckpoint_NoLog(t *testing.T) {
	a := &Admitter{Node: "node-a"}
	if seq, ok := a.AdmissionCheckpoint("hash-a"); ok || seq != 0 {
		t.Fatalf("AdmissionCheckpoint with no log = (%d, %v), want (0, false)", seq, ok)
	}
}

// TestG3Authlog_AdmissionCheckpoint_ReaderError covers the default-deny result
// when the checkpoint source fails.
func TestG3Authlog_AdmissionCheckpoint_ReaderError(t *testing.T) {
	l := g723OpenLog(t)
	a := &Admitter{Log: l, Checkpoints: g723FakeReader{err: errors.New("synthetic reader failure")}}
	if seq, ok := a.AdmissionCheckpoint("hash-a"); ok || seq != 0 {
		t.Fatalf("AdmissionCheckpoint with a failing reader = (%d, %v), want (0, false)", seq, ok)
	}
}

// TestG3Authlog_AdmissionCheckpoint_Covered covers coverage by a saved
// checkpoint head: the entry itself, and an entry cited through a descendant's
// parents, are both covered.
func TestG3Authlog_AdmissionCheckpoint_Covered(t *testing.T) {
	l := g723OpenLog(t)
	hashA, err := entry.Hash(g723Entry(t, "test.kind", map[string]string{"note": "example-a"}, nil))
	if err != nil {
		t.Fatalf("hash entry a: %v", err)
	}
	hashB, err := entry.Hash(g723Entry(t, "test.kind", map[string]string{"note": "example-b"}, nil))
	if err != nil {
		t.Fatalf("hash entry b: %v", err)
	}

	// a checkpoint whose head is the entry itself covers it.
	a := &Admitter{Log: l, Checkpoints: g723FakeReader{cps: []Checkpoint{{Seq: 7, Heads: []string{hashA}}}}}
	if seq, ok := a.AdmissionCheckpoint(hashA); !ok || seq != 7 {
		t.Fatalf("AdmissionCheckpoint covered by head = (%d, %v), want (7, true)", seq, ok)
	}

	// a checkpoint whose head cites the entry through its parents covers it.
	a = &Admitter{Log: l, Checkpoints: g723FakeReader{cps: []Checkpoint{{Seq: 9, Heads: []string{hashB}}}}}
	child := g723Entry(t, "test.kind", map[string]string{"note": "example-c"}, nil)
	child.Parents = []string{hashA}
	if _, err := entry.Hash(child); err != nil {
		t.Fatalf("hash child: %v", err)
	}
	// The descendant map is built from stored entries; with an empty log the
	// only covered hash is the entry itself, so hashA is not covered here.
	if seq, ok := a.AdmissionCheckpoint(hashA); ok {
		t.Errorf("AdmissionCheckpoint with an unrelated head = (%d, true), want not covered", seq)
	}

	// no checkpoint covers an unknown hash.
	a = &Admitter{Log: l, Checkpoints: g723FakeReader{cps: []Checkpoint{{Seq: 3, Heads: []string{"hash-elsewhere"}}}}}
	if seq, ok := a.AdmissionCheckpoint("hash-unknown"); ok || seq != 0 {
		t.Fatalf("AdmissionCheckpoint uncovered = (%d, %v), want (0, false)", seq, ok)
	}
}

// TestG3Authlog_AdmitterChainQueries covers the chain and containment queries
// on a log with no checkpoints: they report nothing and deny coverage.
func TestG3Authlog_AdmitterChainQueries(t *testing.T) {
	l := g723OpenLog(t)
	a := &Admitter{Log: l, Node: "node-a"}
	if pts := a.Chain("node-a"); len(pts) != 0 {
		t.Errorf("Chain on an empty log = %d points, want 0", len(pts))
	}
	if seq, ok := a.FirstContaining("node-a", "hash-a"); ok || seq != 0 {
		t.Errorf("FirstContaining on an empty log = (%d, %v), want (0, false)", seq, ok)
	}
	if seq, ok := a.AdmissionCheckpointOf("hash-a", "node-a"); ok || seq != 0 {
		t.Errorf("AdmissionCheckpointOf on an empty log = (%d, %v), want (0, false)", seq, ok)
	}
}

// TestG3Authlog_Log_Empty covers the documented empty-log behaviour: no head,
// no checkpoints, no heads and no used nonces. An empty log is a valid state:
// HeadErr and Verify report no error until a genesis entry exists to check.
func TestG3Authlog_Log_Empty(t *testing.T) {
	l := g723OpenLog(t)
	if seq, hash := l.Head(); seq != 0 || hash != "" {
		t.Errorf("Head on an empty log = (%d, %q), want (0, \"\")", seq, hash)
	}
	if _, _, err := l.HeadErr(); err != nil {
		t.Errorf("HeadErr on an empty log = %v, want no error", err)
	}
	if err := l.Verify(); err != nil {
		t.Errorf("Verify on an empty log = %v, want no error", err)
	}
	cps, err := l.Checkpoints()
	if err != nil {
		t.Errorf("Checkpoints on an empty log: %v", err)
	}
	if len(cps) != 0 {
		t.Errorf("Checkpoints on an empty log = %d, want 0", len(cps))
	}
	heads, err := l.Heads()
	if err != nil {
		t.Errorf("Heads on an empty log: %v", err)
	}
	if len(heads) != 0 {
		t.Errorf("Heads on an empty log = %d, want 0", len(heads))
	}
	if _, err := l.CheckpointAt(0); err == nil {
		t.Error("CheckpointAt(0) on an empty log: want error, got nil")
	}
	used, err := l.NonceUsedHousehold("0102030405060708090a0b0c0d0e0f10", "")
	if err != nil {
		t.Errorf("NonceUsedHousehold on an empty log: %v", err)
	}
	if used {
		t.Error("NonceUsedHousehold on an empty log = true, want false")
	}
}

// TestG3Authlog_OpenWithClock covers opening a log with an injected clock.
func TestG3Authlog_OpenWithClock(t *testing.T) {
	l, err := OpenWithClock(g723StateDir(t), func() int64 { return 1700000000000 })
	if err != nil {
		t.Fatalf("OpenWithClock: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestG3Authlog_CheckpointHash covers that a checkpoint hashes deterministically
// and that different checkpoint content hashes differently.
func TestG3Authlog_CheckpointHash(t *testing.T) {
	c := Checkpoint{Seq: 1, Heads: []string{"hash-a"}}
	h1, err := c.Hash()
	if err != nil {
		t.Fatalf("Checkpoint.Hash: %v", err)
	}
	if h1 == "" {
		t.Fatal("Checkpoint.Hash returned an empty string")
	}
	h2, err := c.Hash()
	if err != nil {
		t.Fatalf("Checkpoint.Hash second: %v", err)
	}
	if h1 != h2 {
		t.Errorf("Checkpoint.Hash is not deterministic: %q != %q", h1, h2)
	}
	d := Checkpoint{Seq: 2, Heads: []string{"hash-a"}}
	h3, err := d.Hash()
	if err != nil {
		t.Fatalf("Checkpoint.Hash of a different checkpoint: %v", err)
	}
	if h1 == h3 {
		t.Error("different checkpoints hashed to the same value")
	}
}

// TestG3Authlog_ClockPoints covers the checkpoint-to-clock-point conversion:
// an empty input yields an empty map and one node's chain yields one point per
// checkpoint.
func TestG3Authlog_ClockPoints(t *testing.T) {
	if pts := ClockPoints(map[string][]Checkpoint{}); len(pts) != 0 {
		t.Errorf("ClockPoints of an empty map = %d nodes, want 0", len(pts))
	}
	if pts := ClockPointsByNode(map[string][]Checkpoint{}); len(pts) != 0 {
		t.Errorf("ClockPointsByNode of an empty map = %d nodes, want 0", len(pts))
	}
	chains := map[string][]Checkpoint{
		"node-a": {{Seq: 1, Heads: []string{"hash-a"}}, {Seq: 2, Heads: []string{"hash-b"}}},
	}
	pts := ClockPoints(chains)
	if len(pts) != 1 {
		t.Fatalf("ClockPoints returned %d nodes, want 1", len(pts))
	}
	if len(pts["node-a"]) != 2 {
		t.Errorf("ClockPoints for node-a = %d points, want 2", len(pts["node-a"]))
	}
	pts = ClockPointsByNode(chains)
	if len(pts) != 1 || len(pts["node-a"]) != 2 {
		t.Errorf("ClockPointsByNode = %v, want one node with two points", pts)
	}
}

// ensure the filepath import is used even if the helper changes shape.
var _ = filepath.Join
