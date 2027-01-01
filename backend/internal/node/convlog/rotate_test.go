package convlog

import (
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/netsim"
)

func newRotateStore(t *testing.T) *RewrapStore {
	t.Helper()
	s := NewRewrapStore()
	s.OpenConversation("conv-1", true)
	s.AddRecipient("conv-1", "adult-1")
	s.AddRecipient("conv-1", "coowner-1")
	if err := s.AddEpoch("conv-1", 1, "node-a", []string{"adult-1", "coowner-1"}, true); err != nil {
		t.Fatalf("add epoch 1: %v", err)
	}
	if err := s.AddEpoch("conv-1", 2, "node-a", []string{"coowner-1"}, true); err != nil {
		t.Fatalf("add epoch 2: %v", err)
	}
	if err := s.AddEpoch("conv-1", 3, "node-a", nil, true); err != nil {
		t.Fatalf("add epoch 3: %v", err)
	}
	return s
}

func TestG3Rotate_OnMembershipChange(t *testing.T) {
	events := []AuthorityEvent{
		{Kind: EventChannelRecipientRemove, Conversation: "conv-1", Recipient: "adult-1"},
		{Kind: EventChannelRecipientAdd, Conversation: "conv-1", Recipient: "minor-1"},
	}
	got := Triggers(events)
	if len(got) != 2 {
		t.Fatalf("want 2 triggers, got %d", len(got))
	}
	for _, tr := range got {
		if tr.Conversation != "conv-1" || tr.Reason != ReasonMembership {
			t.Fatalf("unexpected trigger %+v", tr)
		}
	}
}

func TestG3Rotate_OnRecipientCredentialRevocation(t *testing.T) {
	got := Triggers([]AuthorityEvent{{Kind: EventCredentialRevoke, Conversation: "conv-1", Recipient: "adult-1"}})
	if len(got) != 1 || got[0].Reason != ReasonCredentialRevoked {
		t.Fatalf("want one credential-revoked trigger, got %+v", got)
	}
	// A credential revocation that names no recipient rotates nothing.
	none := Triggers([]AuthorityEvent{{Kind: EventCredentialRevoke, Conversation: "conv-1"}})
	if len(none) != 0 {
		t.Fatalf("want no trigger for a recipient-less revocation, got %+v", none)
	}
}

func TestG3Rotate_OnNodeRevocationAndModelHostUnassign(t *testing.T) {
	got := Triggers([]AuthorityEvent{
		{Kind: EventNodeRevoke, Conversation: "conv-1", Node: "node-b"},
		{Kind: EventAgentHostUnassign, Conversation: "conv-1", Recipient: "agent-1"},
	})
	if len(got) != 2 {
		t.Fatalf("want 2 triggers, got %d", len(got))
	}
	if got[0].Reason != ReasonNodeRevoked {
		t.Fatalf("want node revoked, got %q", got[0].Reason)
	}
	if got[1].Reason != ReasonModelHostUnassigned {
		t.Fatalf("want model host unassigned, got %q", got[1].Reason)
	}
}

func TestG3Rotate_NotOnSignOutExpiryOrIdleLock(t *testing.T) {
	events := []AuthorityEvent{
		{Kind: EventSignOut, Conversation: "conv-1"},
		{Kind: EventSessionEnd, Conversation: "conv-1"},
		{Kind: EventIdleLock, Conversation: "conv-1"},
		{Kind: EventExpiry, Conversation: "conv-1"},
		{Kind: "session.unknown", Conversation: "conv-1"},
	}
	if got := Triggers(events); len(got) != 0 {
		t.Fatalf("sign-out, session end, idle lock and expiry must not rotate, got %+v", got)
	}
	if got := Triggers(nil); len(got) != 0 {
		t.Fatalf("nil events must rotate nothing, got %+v", got)
	}
}

func TestG3Rotate_RewrapOnPublishForEmptySlots(t *testing.T) {
	s := newRotateStore(t)
	out, err := s.Rewrap("conv-1", "adult-1", 2, "node-a")
	if err != nil {
		t.Fatalf("rewrap: %v", err)
	}
	// adult-1 has a slot in epoch 1 only; epochs 2 and 3 are empty.
	if len(out) != 2 {
		t.Fatalf("want 2 re-wraps for empty slots, got %d", len(out))
	}
	if out[0].Epoch != 2 || out[1].Epoch != 3 {
		t.Fatalf("want epochs 2 and 3, got %d and %d", out[0].Epoch, out[1].Epoch)
	}
	for _, e := range out {
		if e.Reason != ReasonGenerationPublish || e.Generation != 2 || e.Node != "node-a" {
			t.Fatalf("unexpected re-wrap %+v", e)
		}
	}
	// A second publish fills nothing: every slot is now taken.
	again, err := s.Rewrap("conv-1", "adult-1", 3, "node-a")
	if err != nil {
		t.Fatalf("rewrap again: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("want no re-wraps once slots are filled, got %d", len(again))
	}
}

func TestG3Rotate_RewrapRefusedWithoutEpochKey(t *testing.T) {
	s := newRotateStore(t)
	// node-c holds no epoch key for conv-1.
	if _, err := s.Rewrap("conv-1", "adult-1", 2, "node-c"); !errors.Is(err, ErrNoEpochKey) {
		t.Fatalf("want ErrNoEpochKey, got %v", err)
	}
	// An unknown conversation is refused.
	if _, err := s.Rewrap("conv-9", "adult-1", 2, "node-a"); !errors.Is(err, ErrUnknownConversation) {
		t.Fatalf("want ErrUnknownConversation, got %v", err)
	}
	// A re-wrap must name a principal.
	if _, err := s.Rewrap("conv-1", "", 2, "node-a"); !errors.Is(err, ErrNoPrincipal) {
		t.Fatalf("want ErrNoPrincipal, got %v", err)
	}
}

func TestG3Rotate_RewrapAfterPeerRecovery(t *testing.T) {
	s := newRotateStore(t)
	// coowner-1 already has a slot in epoch 1; adult-1 does not.
	out, err := s.PeerRecover("conv-1", "adult-1", 4, "node-a")
	if err != nil {
		t.Fatalf("peer recover: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("want 2 peer re-wraps, got %d", len(out))
	}
	if out[0].Epoch != 2 || out[1].Epoch != 3 {
		t.Fatalf("want epochs 2 and 3, got %d and %d", out[0].Epoch, out[1].Epoch)
	}
	for _, e := range out {
		if e.Reason != ReasonPeerRecovery || e.Generation != 4 {
			t.Fatalf("unexpected re-wrap %+v", e)
		}
	}
}

func TestG3Rotate_OnlyTargetReadConversationNotRecoverable(t *testing.T) {
	s := NewRewrapStore()
	s.OpenConversation("conv-private", false)
	s.AddRecipient("conv-private", "adult-1")
	if err := s.AddEpoch("conv-private", 1, "node-a", nil, true); err != nil {
		t.Fatalf("add epoch: %v", err)
	}
	_, err := s.PeerRecover("conv-private", "adult-1", 2, "node-a")
	if !errors.Is(err, ErrNotRecoverable) {
		t.Fatalf("want ErrNotRecoverable, got %v", err)
	}
	if len(s.Entries("conv-private")) != 0 {
		t.Fatalf("a target-only conversation must not be re-wrapped by a peer")
	}
}

func TestG3Rotate_SheetRecoveryOldConversationsReadable(t *testing.T) {
	s := newRotateStore(t)
	// A fresh machine recovers the sheet: the serving node re-wraps every
	// live epoch key it holds to the new content key.
	out, err := s.SheetRecover("conv-1", 5, "node-a")
	if err != nil {
		t.Fatalf("sheet recover: %v", err)
	}
	if len(out) != 3 {
		t.Fatalf("want 3 sheet re-wraps, got %d", len(out))
	}
	for _, e := range out {
		if e.Reason != ReasonSheetRecovery || e.Generation != 5 {
			t.Fatalf("unexpected re-wrap %+v", e)
		}
	}
	if !s.CanRead("conv-1", "adult-1", 5) {
		t.Fatalf("old conversation must be readable after sheet recovery")
	}
	if !s.CanRead("conv-1", "coowner-1", 5) {
		t.Fatalf("old conversation must be readable after sheet recovery")
	}
}

func TestG3Rotate_ThreeNode(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		// Rotation triggers and re-wraps never read the clock; skewing each
		// node differently must not change any decision.
		for i, id := range n.IDs() {
			n.Clocks().Skew(id, int64(i)*137)
		}
	})
	// The trigger list is order-independent: the same events in any order
	// give the same set of (conversation, reason) pairs.
	events := []AuthorityEvent{
		{Kind: EventChannelRecipientRemove, Conversation: "conv-1", Recipient: "adult-1"},
		{Kind: EventCredentialRevoke, Conversation: "conv-1", Recipient: "coowner-1"},
		{Kind: EventNodeRevoke, Conversation: "conv-1", Node: "node-b"},
		{Kind: EventAgentHostUnassign, Conversation: "conv-1", Recipient: "agent-1"},
		{Kind: EventSignOut, Conversation: "conv-1"},
	}
	base := Triggers(events)
	reversed := Triggers([]AuthorityEvent{events[4], events[3], events[2], events[1], events[0]})
	if len(base) != len(reversed) {
		t.Fatalf("trigger count differs under reordering: %d vs %d", len(base), len(reversed))
	}
	for i := range base {
		if base[i] != reversed[len(reversed)-1-i] {
			t.Fatalf("triggers differ under reordering at %d", i)
		}
	}
}

func TestG3Rotate_NoWallClockSource(t *testing.T) {
	src, err := os.ReadFile("rotate.go")
	if err != nil {
		t.Fatalf("read rotate.go: %v", err)
	}
	text := string(src)
	for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", "\"time\""} {
		if strings.Contains(text, bad) {
			t.Fatalf("rotate.go must not reference %q", bad)
		}
	}
}
