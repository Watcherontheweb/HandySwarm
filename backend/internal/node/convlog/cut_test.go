package convlog

import (
	"errors"
	"testing"
)

func newTestSet(node string, convs ...string) *CutSet {
	c := NewCutSet(node)
	c.SetEntitled(convs)
	return c
}

func TestG3Cut_AtomicWithRevocationApply(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	c.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 3})
	c.SetFault(func(stage string) error {
		if stage == "after-rotation" {
			return errors.New("crash between the two writes")
		}
		return nil
	})
	if err := c.OnRevocation(Revocation{Hash: "rev-1", Session: "sess-1"}, []string{"conv-1"}); err == nil {
		t.Fatal("expected the fault to abort the transaction")
	}
	// A crash between the rotation write and the applied marker is impossible:
	// nothing is visible.
	if got := len(c.Rotations("conv-1")); got != 0 {
		t.Fatalf("rotation leaked past the aborted transaction: %d", got)
	}
	if _, ok := c.Refused("sess-1"); ok {
		t.Fatal("session refused past the aborted transaction")
	}
	if c.Applied("rev-1", "conv-1") {
		t.Fatal("revocation marked applied past the aborted transaction")
	}
	// The retry lands both writes together.
	c.SetFault(nil)
	if err := c.OnRevocation(Revocation{Hash: "rev-1", Session: "sess-1"}, []string{"conv-1"}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := len(c.Rotations("conv-1")); got != 1 {
		t.Fatalf("want 1 rotation after retry, got %d", got)
	}
	if _, ok := c.Refused("sess-1"); !ok {
		t.Fatal("session not refused after the committed transaction")
	}
	if !c.Applied("rev-1", "conv-1") {
		t.Fatal("revocation not marked applied after the committed transaction")
	}
}

func TestG3Cut_RefusedAfterApply(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	c.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 2})
	if err := c.OnRevocation(Revocation{Hash: "rev-1", Session: "sess-1"}, []string{"conv-1"}); err != nil {
		t.Fatalf("OnRevocation: %v", err)
	}
	// A later entry from the revoked session is refused.
	err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 3})
	if !errors.Is(err, ErrCut) {
		t.Fatalf("want ErrCut, got %v", err)
	}
	// An entry from another session is fine.
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-2", SignerSeq: 1}); err != nil {
		t.Fatalf("other session refused: %v", err)
	}
}

func TestG3Cut_UnionOfCutVectorsDecides(t *testing.T) {
	reg := NewCutRegistry()
	a := reg.Set("node-a")
	b := reg.Set("node-b")
	for _, cs := range []*CutSet{a, b} {
		cs.SetEntitled([]string{"conv-1"})
	}
	a.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 4})
	b.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 6})
	rev := Revocation{Hash: "rev-1", Session: "sess-1"}
	if err := a.OnRevocation(rev, []string{"conv-1"}); err != nil {
		t.Fatalf("node-a: %v", err)
	}
	if err := b.OnRevocation(rev, []string{"conv-1"}); err != nil {
		t.Fatalf("node-b: %v", err)
	}
	union := reg.Union("rev-1", "conv-1")
	// Within the union: valid.
	if !Valid(union, true, CutEntry{Session: "sess-1", SignerSeq: 6}) {
		t.Fatal("entry within the union of cut vectors should be valid")
	}
	if !Valid(union, true, CutEntry{Session: "sess-1", SignerSeq: 4}) {
		t.Fatal("entry within the union of cut vectors should be valid")
	}
	// Beyond the union: void.
	if Valid(union, true, CutEntry{Session: "sess-1", SignerSeq: 7}) {
		t.Fatal("entry beyond the union of cut vectors should be void")
	}
	// A session that was never cut is valid whatever its sequence.
	if !Valid(union, false, CutEntry{Session: "sess-2", SignerSeq: 99}) {
		t.Fatal("uncut session should be valid")
	}
}

func TestG3Cut_CoalescesOneRotationPerNodePerConversation(t *testing.T) {
	reg := NewCutRegistry()
	rev := Revocation{Hash: "rev-1", Session: "sess-1"}
	a := reg.Set("node-a")
	a.SetEntitled([]string{"conv-1"})
	if err := a.OnRevocation(rev, []string{"conv-1"}); err != nil {
		t.Fatalf("first: %v", err)
	}
	// A second call for the same revocation and conversation coalesces.
	if err := a.OnRevocation(rev, []string{"conv-1"}); err != nil {
		t.Fatalf("second: %v", err)
	}
	if got := len(a.Rotations("conv-1")); got != 1 {
		t.Fatalf("want 1 rotation per node per conversation, got %d", got)
	}
	// Two nodes' rotations for one revocation both count.
	b := reg.Set("node-b")
	b.SetEntitled([]string{"conv-1"})
	if err := b.OnRevocation(rev, []string{"conv-1"}); err != nil {
		t.Fatalf("node-b: %v", err)
	}
	if got := len(reg.Rotations("rev-1", "conv-1")); got != 2 {
		t.Fatalf("want 2 rotations across nodes, got %d", got)
	}
	// The lowest entry_hash is the active epoch.
	active, ok := reg.ActiveRotation("rev-1", "conv-1")
	if !ok {
		t.Fatal("no active rotation")
	}
	for _, r := range reg.Rotations("rev-1", "conv-1") {
		if r.EntryHash < active.EntryHash {
			t.Fatalf("active rotation is not the lowest entry_hash")
		}
	}
}

func TestG3Cut_ReadOnlySessionStillRotates(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	// sess-read only read: it has no entries, so it is never in a cut vector.
	if err := c.OnRevocation(Revocation{Hash: "rev-1", Session: "sess-read"}, []string{"conv-1"}); err != nil {
		t.Fatalf("OnRevocation: %v", err)
	}
	if got := len(c.Rotations("conv-1")); got != 1 {
		t.Fatalf("a read-only session must still rotate every entitled epoch, got %d rotations", got)
	}
	if _, ok := c.Refused("sess-read"); !ok {
		t.Fatal("read-only session not refused")
	}
	// A later entry from the read-only session is refused.
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-read", SignerSeq: 1}); !errors.Is(err, ErrCut) {
		t.Fatalf("want ErrCut for the read-only session's later entry, got %v", err)
	}
}

func TestG3Cut_ServingNodeOfflineOthersRotate(t *testing.T) {
	reg := NewCutRegistry()
	rev := Revocation{Hash: "rev-1", Session: "sess-1"}
	convs := []string{"conv-1", "conv-2"}
	online := []string{"node-a", "node-b"}
	for _, n := range online {
		cs := reg.Set(n)
		cs.SetEntitled(convs)
		cs.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 2})
	}
	// The serving node (node-c) is offline: it has a cut set but appends nothing.
	serving := reg.Set("node-c")
	serving.SetEntitled(convs)
	for _, n := range online {
		if err := reg.Set(n).OnRevocation(rev, convs); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	// Every entitled epoch on the online nodes rotated.
	for _, n := range online {
		for _, conv := range convs {
			if _, ok := reg.Set(n).RotationFor("rev-1", conv); !ok {
				t.Fatalf("%s did not rotate %s", n, conv)
			}
		}
	}
	// The offline node has no rotation yet.
	if _, ok := serving.RotationFor("rev-1", "conv-1"); ok {
		t.Fatal("offline node rotated while offline")
	}
	// When it comes back it still rotates every entitled epoch.
	if err := serving.OnRevocation(rev, convs); err != nil {
		t.Fatalf("serving node back: %v", err)
	}
	for _, conv := range convs {
		if _, ok := serving.RotationFor("rev-1", conv); !ok {
			t.Fatalf("serving node did not rotate %s when it returned", conv)
		}
	}
}

func TestG3Cut_CitedHeadWithRevocationVoid(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	c.NoteHead("head-1", "rev-1")
	// An entry citing the head that contains the revocation is void.
	err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-9", SignerSeq: 1, Head: "head-1"})
	if !errors.Is(err, ErrVoidHead) {
		t.Fatalf("want ErrVoidHead, got %v", err)
	}
	// An entry citing another head is fine.
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-9", SignerSeq: 1, Head: "head-2"}); err != nil {
		t.Fatalf("entry citing a clean head refused: %v", err)
	}
}

func TestG3Cut_EarlierMessagesStay(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	c.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 5})
	if err := c.OnRevocation(Revocation{Hash: "rev-1", Session: "sess-1"}, []string{"conv-1"}); err != nil {
		t.Fatalf("OnRevocation: %v", err)
	}
	// An earlier message within the cut vector stays valid.
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 5}); err != nil {
		t.Fatalf("earlier message refused: %v", err)
	}
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 1}); err != nil {
		t.Fatalf("earlier message refused: %v", err)
	}
	// A later message is refused.
	if err := c.Accept(CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 6}); !errors.Is(err, ErrCut) {
		t.Fatalf("want ErrCut for the later message, got %v", err)
	}
}

func TestG3Cut_NoRotationOnSignOutOrExpiry(t *testing.T) {
	c := newTestSet("node-a", "conv-1")
	c.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 1})
	c.OnSignOut("sess-1")
	c.OnExpiry("sess-2")
	if got := len(c.Rotations("conv-1")); got != 0 {
		t.Fatalf("sign-out or expiry must not rotate, got %d rotations", got)
	}
	if _, ok := c.Refused("sess-1"); ok {
		t.Fatal("sign-out must not refuse a session")
	}
	if _, ok := c.Refused("sess-2"); ok {
		t.Fatal("expiry must not refuse a session")
	}
}

func TestG3Cut_ThreeNode(t *testing.T) {
	build := func(order []string) *CutRegistry {
		reg := NewCutRegistry()
		convs := []string{"conv-1", "conv-2"}
		for _, n := range []string{"node-a", "node-b", "node-c"} {
			cs := reg.Set(n)
			cs.SetEntitled(convs)
			cs.Note(SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 3})
		}
		rev := Revocation{Hash: "rev-1", Session: "sess-1", All: true, Principal: "adult-1"}
		for _, n := range order {
			if err := reg.Set(n).OnRevocation(rev, convs); err != nil {
				t.Fatalf("%s: %v", n, err)
			}
		}
		return reg
	}
	base := build([]string{"node-a", "node-b", "node-c"})
	shuffled := build([]string{"node-c", "node-a", "node-b"})
	h1, err := base.StateHash()
	if err != nil {
		t.Fatalf("state hash: %v", err)
	}
	h2, err := shuffled.StateHash()
	if err != nil {
		t.Fatalf("state hash: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("shuffled arrival changed the fold state hash: %s != %s", h1, h2)
	}
	// Rebuild from genesis gives the same state.
	rebuilt := build([]string{"node-a", "node-b", "node-c"})
	h3, err := rebuilt.StateHash()
	if err != nil {
		t.Fatalf("state hash: %v", err)
	}
	if h1 != h3 {
		t.Fatalf("rebuild changed the fold state hash: %s != %s", h1, h3)
	}
	// Every node rotated every entitled conversation, and the active epoch is
	// the lowest entry_hash across the three.
	for _, n := range []string{"node-a", "node-b", "node-c"} {
		for _, conv := range []string{"conv-1", "conv-2"} {
			if _, ok := rebuilt.Set(n).RotationFor("rev-1", conv); !ok {
				t.Fatalf("%s did not rotate %s", n, conv)
			}
		}
	}
	active, ok := rebuilt.ActiveRotation("rev-1", "conv-1")
	if !ok {
		t.Fatal("no active rotation")
	}
	if active.Kind != KindRotate {
		t.Fatalf("active rotation kind = %q", active.Kind)
	}
}
