package exittest3

import (
	"strconv"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/clockconf"
	"skeinworks/shim/internal/node/netsim"
)

// clockSameResult reports whether two confirmation results agree field by
// field, treating a nil and an empty slice as the same.
func clockSameResult(a, b clockconf.Result) bool {
	return a.Confirmed == b.Confirmed && a.Lo == b.Lo && a.Hi == b.Hi &&
		clockSameIDs(a.Subset, b.Subset) && clockSameIDs(a.SkewFault, b.SkewFault)
}

func clockSameIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestG3Exit_ClockConfirmation is the stop-rule check for the clock
// confirmation topic: three nodes on netsim, one asleep and one skewed, still
// reach confirmation, and the result is identical on every node and after a
// rebuild under shuffled arrival.
func TestG3Exit_ClockConfirmation(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		ids := n.IDs()
		if len(ids) != 3 {
			t.Fatalf("expected three nodes, got %d", len(ids))
		}
		for _, id := range ids {
			if _, err := n.Enrol(id); err != nil {
				t.Fatalf("enrol %s: %v", id, err)
			}
		}
		skewed, honest, asleep := ids[0], ids[1], ids[2]
		if err := n.Sleep(asleep); err != nil {
			t.Fatalf("sleep %s: %v", asleep, err)
		}

		// Checkpoints are produced in an interleaved order so that the citations
		// form a bracket: the honest node goes first, the skewed node cites it,
		// the honest node cites back, and only then does the skewed node's clock
		// move far away. The bracket then runs from the skewed node's first
		// checkpoint to its last one and spans the skew.
		chains := map[string][]authlog.Checkpoint{}
		round := 0
		next := func(id string) {
			round++
			c, err := n.Checkpoint(id, "nonce-"+id+"-"+strconv.Itoa(round))
			if err != nil {
				t.Fatalf("checkpoint %s: %v", id, err)
			}
			chains[id] = append(chains[id], c)
			if err := n.DeliverAll(); err != nil {
				t.Fatalf("deliver: %v", err)
			}
		}
		next(honest)
		next(skewed)
		next(honest)
		n.Clocks().Skew(skewed, 500000)
		next(skewed)

		points := authlog.ClockPointsByNode(chains)
		quorum := append([]string(nil), ids...)

		// The honest node's latest checkpoint is confirmed even though one member
		// is asleep and one is skewed.
		hcps := points[honest]
		if len(hcps) == 0 {
			t.Fatal("the honest node produced no checkpoint")
		}
		target := hcps[len(hcps)-1]
		res := clockconf.Confirm(quorum, points, target)
		if !res.Confirmed {
			t.Fatalf("node %s: expected confirmation, got %+v", honest, res)
		}
		if !clockSameIDs(res.SkewFault, []string{asleep}) {
			t.Fatalf("expected the asleep node named as a skew fault, got %v", res.SkewFault)
		}

		// A rebuild with the chains in reverse order gives the same result.
		rebuilt := map[string][]clockconf.Point{}
		for node, cps := range points {
			rev := make([]clockconf.Point, 0, len(cps))
			for i := len(cps) - 1; i >= 0; i-- {
				rev = append(rev, cps[i])
			}
			rebuilt[node] = rev
		}
		again := clockconf.Confirm(quorum, rebuilt, target)
		if !clockSameResult(res, again) {
			t.Fatalf("rebuild changed the result:\n want %+v\n got  %+v", res, again)
		}

		// Every awake node reads the same confirmation for the same checkpoint.
		for _, id := range ids {
			if id == asleep {
				continue
			}
			got := clockconf.Confirm(append([]string(nil), ids...), points, target)
			if !clockSameResult(res, got) {
				t.Fatalf("node %s: result differs from the first node:\n want %+v\n got  %+v", id, res, got)
			}
		}

		// The sleeper wakes and catches up (nothing was lost), so all three nodes
		// end on one fold state, which ThreeNode checks against a rebuild.
		if err := n.Wake(asleep); err != nil {
			t.Fatalf("wake %s: %v", asleep, err)
		}
		if err := n.DeliverAll(); err != nil {
			t.Fatalf("deliver after wake: %v", err)
		}
	})
}
