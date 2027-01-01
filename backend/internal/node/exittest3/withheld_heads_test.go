package exittest3

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fresh"
)

const exitHousehold = "household-1"

type exitMember struct {
	node   string
	heads  []string
	err    error
	called int
}

func (m *exitMember) Challenge(nonce string) (authlog.Checkpoint, error) {
	m.called++
	if m.err != nil {
		return authlog.Checkpoint{}, m.err
	}
	return authlog.Checkpoint{
		Household: exitHousehold,
		Node:      m.node,
		Seq:       1,
		Heads:     append([]string(nil), m.heads...),
		Nonce:     nonce,
	}, nil
}

type exitFetcher struct {
	have map[string]bool
}

func (f *exitFetcher) Fetch(hash string) (entry.Entry, error) {
	if !f.have[hash] {
		return entry.Entry{}, errors.New("exittest3: head not held")
	}
	return entry.Entry{Kind: "test", Household: exitHousehold}, nil
}

func TestG3Exit_WithheldHeads(t *testing.T) {
	// Three nodes. node-b withholds a head it cites ("h-withheld"); node-a and
	// node-c do not cite it.
	a := &exitMember{node: "node-a", heads: []string{"h-a", "h-shared"}}
	b := &exitMember{node: "node-b", heads: []string{"h-b", "h-shared", "h-withheld"}}
	c := &exitMember{node: "node-c", heads: []string{"h-c", "h-shared"}}
	members := map[string]fresh.Member{"node-a": a, "node-b": b, "node-c": c}
	quorum := []string{"node-a", "node-b", "node-c"}

	// A copy that holds everything except the withheld head.
	local := &exitFetcher{have: map[string]bool{"h-a": true, "h-b": true, "h-c": true, "h-shared": true}}

	base := fresh.Action{
		ID:        "exit-withheld",
		Household: exitHousehold,
		Quorum:    quorum,
		Members:   members,
		Fetcher:   local,
	}

	// Neither other node is frozen: medium risk still succeeds for node-a and
	// node-c even though node-b withholds a head.
	for _, self := range []string{"node-a", "node-c"} {
		ctx := base
		ctx.Self = self
		if ok, reason := fresh.Medium(ctx); !ok {
			t.Fatalf("node %s must not be frozen by a withheld head: %q", self, reason)
		}
	}

	// A head cited by a majority that is missing locally refuses only above
	// chat until fetched. Here node-b alone cites it, so above chat is allowed.
	if ok, reason := fresh.AboveChat(base); !ok {
		t.Fatalf("a head cited by one member alone must not refuse above chat: %q", reason)
	}

	// Now make the withheld head cited by a majority: node-a and node-b both
	// cite it, and the local copy is missing it. Above chat must refuse.
	a.heads = []string{"h-a", "h-shared", "h-withheld"}
	if ok, reason := fresh.AboveChat(base); ok || reason != fresh.ReasonWithheldHead {
		t.Fatalf("a majority-cited missing head must refuse above chat, got ok=%v reason=%q", ok, reason)
	}

	// Once fetched, above chat is allowed again.
	local.have["h-withheld"] = true
	if ok, reason := fresh.AboveChat(base); !ok {
		t.Fatalf("once the head is fetched, above chat must be allowed: %q", reason)
	}
}
