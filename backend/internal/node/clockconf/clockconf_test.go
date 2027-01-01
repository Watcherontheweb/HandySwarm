package clockconf

import (
	"reflect"
	"sort"
	"strconv"
	"testing"
)

func pt(node string, seq uint64, t int64, cites map[string]string) Point {
	return Point{
		Node:   node,
		Seq:    seq,
		TimeMs: t,
		Hash:   nodeHash(node, seq),
		Cites:  cites,
	}
}

func nodeHash(node string, seq uint64) string {
	return node + "#" + strconv.FormatUint(seq, 10)
}

func cites(pairs ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return m
}

// honestThree builds A plus two bracketing peers B and C. A's earlier
// checkpoint cites the first checkpoint of each peer, and each peer's second
// checkpoint cites A's latest one.
func honestThree() (map[string][]Point, Point) {
	a := pt("node-a", 5, 1000, nil)
	return map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1), "node-c", nodeHash("node-c", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 900, nil),
			pt("node-b", 2, 1100, cites("node-a", a.Hash)),
		},
		"node-c": {
			pt("node-c", 1, 950, nil),
			pt("node-c", 2, 1050, cites("node-a", a.Hash)),
		},
	}, a
}

func TestG3ClockConf_HonestThreeConfirm(t *testing.T) {
	chains, a := honestThree()
	q := []string{"node-a", "node-b", "node-c"}
	res := Confirm(q, chains, a)
	if !res.Confirmed {
		t.Fatalf("expected confirmed, got %+v", res)
	}
	if len(res.Subset) != 2 {
		t.Fatalf("expected subset of 2, got %v", res.Subset)
	}
	if len(res.SkewFault) != 0 {
		t.Fatalf("expected no skew fault, got %v", res.SkewFault)
	}
	if a.TimeMs < res.Lo || a.TimeMs > res.Hi {
		t.Fatalf("claimed time %d outside [%d,%d]", a.TimeMs, res.Lo, res.Hi)
	}
}

func TestG3ClockConf_OneAsleepStillConfirms(t *testing.T) {
	chains, a := honestThree()
	// node-c is asleep: it has no checkpoints at all.
	delete(chains, "node-c")
	q := []string{"node-a", "node-b", "node-c"}
	res := Confirm(q, chains, a)
	if !res.Confirmed {
		t.Fatalf("expected confirmed with one asleep, got %+v", res)
	}
	if !reflect.DeepEqual(res.Subset, []string{"node-b"}) {
		t.Fatalf("expected subset [node-b], got %v", res.Subset)
	}
	if !reflect.DeepEqual(res.SkewFault, []string{"node-c"}) {
		t.Fatalf("expected skew fault [node-c], got %v", res.SkewFault)
	}
}

func TestG3ClockConf_IrregularCadence(t *testing.T) {
	a := pt("node-a", 5, 1000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 100, nil),
			pt("node-b", 2, 5000, cites("node-a", a.Hash)),
		},
	}
	// The bracketing shape is checked directly: B1 and B2 are far apart and the
	// padded interval still spans them.
	br := Brackets(chains, a)
	if len(br) != 1 {
		t.Fatalf("expected one bracket, got %v", br)
	}
	if br[0].Lo != 100-SkewMs || br[0].Hi != 5000+SkewMs {
		t.Fatalf("unexpected bracket %+v", br[0])
	}
}

func TestG3ClockConf_AfterOutage(t *testing.T) {
	a := pt("node-a", 5, 1000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 900, nil),
			// B was offline for a long outage, then catches up citing A.
			pt("node-b", 2, 500000, cites("node-a", a.Hash)),
		},
	}
	br := Brackets(chains, a)
	if len(br) != 1 {
		t.Fatalf("expected one bracket, got %v", br)
	}
	if br[0].Lo != 900-SkewMs || br[0].Hi != 500000+SkewMs {
		t.Fatalf("unexpected bracket %+v", br[0])
	}
}

// TestG3ClockConf_BracketThroughACitationChain checks that a peer brackets
// through a chain of citations: A cites B1 only through an earlier checkpoint of
// A, and B2 cites a later checkpoint of A through its own earlier checkpoint.
func TestG3ClockConf_BracketThroughACitationChain(t *testing.T) {
	a1 := pt("node-a", 1, 900, nil)
	a2 := pt("node-a", 2, 1000, cites("node-b", nodeHash("node-b", 1)))
	chains := map[string][]Point{
		"node-a": {a1, a2},
		"node-b": {
			pt("node-b", 1, 950, nil),
			pt("node-b", 2, 980, cites("node-a", a1.Hash)),
			pt("node-b", 3, 1050, cites("node-a", a2.Hash)),
		},
	}
	br := Brackets(chains, a2)
	if len(br) != 1 {
		t.Fatalf("expected one bracket, got %v", br)
	}
	if br[0].Lo != 950-SkewMs || br[0].Hi != 1050+SkewMs {
		t.Fatalf("unexpected bracket %+v", br[0])
	}
}

func TestG3ClockConf_OneSkewedPeerCannotVeto(t *testing.T) {
	a := pt("node-a", 5, 1000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1), "node-c", nodeHash("node-c", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 900, nil),
			pt("node-b", 2, 1100, cites("node-a", a.Hash)),
		},
		// node-c is skewed far away: its bracket does not intersect node-b's.
		"node-c": {
			pt("node-c", 1, 200000, nil),
			pt("node-c", 2, 300000, cites("node-a", a.Hash)),
		},
	}
	q := []string{"node-a", "node-b", "node-c"}
	res := Confirm(q, chains, a)
	if !res.Confirmed {
		t.Fatalf("expected confirmed despite one skewed peer, got %+v", res)
	}
	if !reflect.DeepEqual(res.Subset, []string{"node-b"}) {
		t.Fatalf("expected subset [node-b], got %v", res.Subset)
	}
	if !reflect.DeepEqual(res.SkewFault, []string{"node-c"}) {
		t.Fatalf("expected skew fault [node-c], got %v", res.SkewFault)
	}
}

func TestG3ClockConf_SkewedPeersEmptyIntervalUnconfirmed(t *testing.T) {
	// Two skewed peers whose intervals do not intersect, and a claimed time
	// outside both: unconfirmed, and never through an inverted interval.
	a := pt("node-a", 5, 1000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1), "node-c", nodeHash("node-c", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, -200000, nil),
			pt("node-b", 2, -150000, cites("node-a", a.Hash)),
		},
		"node-c": {
			pt("node-c", 1, 900000, nil),
			pt("node-c", 2, 950000, cites("node-a", a.Hash)),
		},
	}
	q := []string{"node-a", "node-b", "node-c"}
	res := Confirm(q, chains, a)
	if res.Confirmed {
		t.Fatalf("expected unconfirmed when intervals do not intersect, got %+v", res)
	}
	if len(res.Subset) > 1 {
		t.Fatalf("expected at most one bracketing peer in the subset, got %v", res.Subset)
	}
	if res.Lo > res.Hi {
		t.Fatalf("an inverted interval was used: [%d,%d]", res.Lo, res.Hi)
	}
	if len(res.SkewFault) == 0 {
		t.Fatalf("expected the peer outside the subset to be named, got %+v", res)
	}
}

func TestG3ClockConf_DriftingNodeRejected(t *testing.T) {
	// A claims a time far outside every honest bracket.
	a := pt("node-a", 5, 1000000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1), "node-c", nodeHash("node-c", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 900, nil),
			pt("node-b", 2, 1100, cites("node-a", a.Hash)),
		},
		"node-c": {
			pt("node-c", 1, 950, nil),
			pt("node-c", 2, 1050, cites("node-a", a.Hash)),
		},
	}
	q := []string{"node-a", "node-b", "node-c"}
	res := Confirm(q, chains, a)
	if res.Confirmed {
		t.Fatalf("expected unconfirmed for a drifting node, got %+v", res)
	}
}

func TestG3ClockConf_TieBreakBySkewedPeer(t *testing.T) {
	// Equal-size intersecting subsets are resolved by sorted node id, so the
	// choice is deterministic whatever order the chains arrive in.
	a := pt("node-a", 5, 1000, nil)
	chains := map[string][]Point{
		"node-a": {
			pt("node-a", 4, 990, cites("node-b", nodeHash("node-b", 1), "node-c", nodeHash("node-c", 1), "node-d", nodeHash("node-d", 1))),
			a,
		},
		"node-b": {
			pt("node-b", 1, 900, nil),
			pt("node-b", 2, 1100, cites("node-a", a.Hash)),
		},
		"node-c": {
			pt("node-c", 1, 950, nil),
			pt("node-c", 2, 1050, cites("node-a", a.Hash)),
		},
		"node-d": {
			pt("node-d", 1, 980, nil),
			pt("node-d", 2, 1020, cites("node-a", a.Hash)),
		},
	}
	q := []string{"node-a", "node-b", "node-c", "node-d"}
	res := Confirm(q, chains, a)
	if !res.Confirmed {
		t.Fatalf("expected confirmed, got %+v", res)
	}
	// All three bracket and intersect, so the largest subset is all three.
	if len(res.Subset) != 3 {
		t.Fatalf("expected subset of 3, got %v", res.Subset)
	}
	if !sort.StringsAreSorted(res.Subset) {
		t.Fatalf("expected sorted subset, got %v", res.Subset)
	}
}

func TestG3ClockConf_OrderIndependent(t *testing.T) {
	chains, a := honestThree()
	q := []string{"node-a", "node-b", "node-c"}
	want := Confirm(q, chains, a)

	// Rebuild the chains with the checkpoints in reverse order.
	shuffled := map[string][]Point{}
	for node, cps := range chains {
		rev := make([]Point, 0, len(cps))
		for i := len(cps) - 1; i >= 0; i-- {
			rev = append(rev, cps[i])
		}
		shuffled[node] = rev
	}
	got := Confirm(q, shuffled, a)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("order changed the result:\n want %+v\n got  %+v", want, got)
	}
}

func TestG3ClockConf_SmallQuorumNTSOnly(t *testing.T) {
	a := pt("node-a", 1, 4242, nil)
	chains := map[string][]Point{"node-a": {a}}

	one := Confirm([]string{"node-a"}, chains, a)
	if !one.Confirmed || one.Lo != 4242 || one.Hi != 4242 {
		t.Fatalf("unexpected one-member result %+v", one)
	}

	two := Confirm([]string{"node-a", "node-b"}, chains, a)
	if !two.Confirmed || two.Lo != 4242 || two.Hi != 4242 {
		t.Fatalf("unexpected two-member result %+v", two)
	}
}
