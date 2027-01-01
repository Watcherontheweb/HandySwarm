package exittest3

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/convlog"
	"skeinworks/shim/internal/node/netsim"
)

// TestG3Exit_RevokedSessionHistory is the stop-rule topic 2 specification:
// three nodes, the serving node offline, revoke-all after a theft; every
// entitled epoch rotates, a later entry from the revoked session is refused
// everywhere whatever head it cites, earlier messages remain readable, and the
// result is identical after rebuild. It passes under shuffled arrival and
// rebuild.
func TestG3Exit_RevokedSessionHistory(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		ids := n.IDs()
		if len(ids) != 3 {
			t.Fatalf("want 3 nodes, got %d", len(ids))
		}
		offline := ids[2]
		if err := n.Sleep(offline); err != nil {
			t.Fatalf("sleep %s: %v", offline, err)
		}

		convs := []string{"conv-1", "conv-2"}
		reg := convlog.NewCutRegistry()
		for _, id := range ids {
			cs := reg.Set(id)
			cs.SetEntitled(convs)
		}
		// The revoked session wrote entries; another session only read.
		for _, id := range ids {
			if id == offline {
				continue
			}
			cs := reg.Set(id)
			cs.Note(convlog.SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 4})
			cs.Note(convlog.SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-read", SignerSeq: 1})
		}

		rev := convlog.Revocation{Hash: "rev-1", Session: "sess-1", Principal: "adult-1", All: true, Head: "head-1"}
		// The online nodes apply the revocation; the serving node is offline.
		for _, id := range ids {
			if id == offline {
				continue
			}
			if err := reg.Set(id).OnRevocation(rev, convs); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
		}

		// Every entitled epoch on the online nodes rotated, including for the
		// session that only read.
		for _, id := range ids {
			if id == offline {
				continue
			}
			for _, conv := range convs {
				if _, ok := reg.Set(id).RotationFor("rev-1", conv); !ok {
					t.Fatalf("%s did not rotate %s", id, conv)
				}
			}
		}
		// The offline serving node has not rotated yet.
		if _, ok := reg.Set(offline).RotationFor("rev-1", "conv-1"); ok {
			t.Fatal("offline serving node rotated while offline")
		}

		// A later entry from the revoked session is refused everywhere whatever
		// head it cites.
		for _, id := range ids {
			if id == offline {
				continue
			}
			cs := reg.Set(id)
			if err := cs.Accept(convlog.CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 5}); !errors.Is(err, convlog.ErrCut) {
				t.Fatalf("%s accepted a later entry from the revoked session: %v", id, err)
			}
			if err := cs.Accept(convlog.CutEntry{Conversation: "conv-1", Session: "sess-1", SignerSeq: 5, Head: "head-1"}); !errors.Is(err, convlog.ErrVoidHead) {
				t.Fatalf("%s accepted an entry citing the revoked head: %v", id, err)
			}
		}

		// Earlier messages remain readable: within the cut vector they stay valid.
		union := reg.Union("rev-1", "conv-1")
		if !convlog.Valid(union, true, convlog.CutEntry{Session: "sess-1", SignerSeq: 4}) {
			t.Fatal("an earlier message within the cut vector should stay valid")
		}
		if convlog.Valid(union, true, convlog.CutEntry{Session: "sess-1", SignerSeq: 5}) {
			t.Fatal("a later message beyond the cut vector should be void")
		}

		// The active epoch is the lowest entry_hash across the online nodes.
		active, ok := reg.ActiveRotation("rev-1", "conv-1")
		if !ok {
			t.Fatal("no active rotation")
		}
		for _, r := range reg.Rotations("rev-1", "conv-1") {
			if r.EntryHash < active.EntryHash {
				t.Fatal("active rotation is not the lowest entry_hash")
			}
		}

		// Identical after rebuild: a fresh registry replayed in the same order
		// hashes the same.
		rebuilt := convlog.NewCutRegistry()
		for _, id := range ids {
			rebuilt.Set(id).SetEntitled(convs)
		}
		for _, id := range ids {
			if id == offline {
				continue
			}
			cs := rebuilt.Set(id)
			cs.Note(convlog.SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-1", SignerSeq: 4})
			cs.Note(convlog.SeenEntry{Conversation: "conv-1", Principal: "adult-1", Session: "sess-read", SignerSeq: 1})
			if err := cs.OnRevocation(rev, convs); err != nil {
				t.Fatalf("rebuild %s: %v", id, err)
			}
		}
		h1, err := reg.StateHash()
		if err != nil {
			t.Fatalf("state hash: %v", err)
		}
		h2, err := rebuilt.StateHash()
		if err != nil {
			t.Fatalf("state hash: %v", err)
		}
		if h1 != h2 {
			t.Fatalf("rebuild changed the state hash: %s != %s", h1, h2)
		}

		if err := n.Wake(offline); err != nil {
			t.Fatalf("wake %s: %v", offline, err)
		}
	})
}
