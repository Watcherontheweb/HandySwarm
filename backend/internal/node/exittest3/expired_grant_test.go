package exittest3

import (
	"strconv"
	"testing"

	"skeinworks/shim/internal/node/clockconf"
	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/netsim"
)

// TestG3Exit_ExpiredGrantFloor is the stop-rule topic 5 exit test: on three
// nodes, a node claiming an early time and a node omitting citations cannot
// keep an expired grant alive, and an unexpired grant is not killed by one
// skewed peer. It is the specification of the topic and runs under the
// netsim.ThreeNode harness (three shuffled arrivals plus rebuild).
const (
	exitGrantEnd int64 = 1_000_000                         // the grant's end, in milliseconds
	exitEarly          = exitGrantEnd - 3*clockconf.SkewMs // the skewed peer's early claim
	exitLate           = exitGrantEnd + 3*clockconf.SkewMs // the honest peers' claim, past the end
	exitStep     int64 = 1000                              // gap between checkpoint rounds
)

func exitQuorum() []string { return []string{"node-a", "node-b", "node-c"} }

func exitHash(node string, seq uint64) string { return node + "#" + strconv.FormatUint(seq, 10) }

// exitPoint is checkpoint seq of node at time at. Every round after the first
// cites the previous round of every other quorum node, so the honest mesh
// brackets each checkpoint that has a successor round.
func exitPoint(node string, at int64, seq uint64) clockconf.Point {
	var c map[string]string
	if seq > 1 {
		c = map[string]string{}
		for _, o := range exitQuorum() {
			if o != node {
				c[o] = exitHash(o, seq-1)
			}
		}
	}
	return clockconf.Point{Node: node, Seq: seq, TimeMs: at, Hash: exitHash(node, seq), Cites: c}
}

// exitHonestAt is the honest peers' claimed time for a round.
func exitHonestAt(seq uint64) int64 { return exitLate + int64(seq)*exitStep }

func exitChain(node string, at func(uint64) int64) []clockconf.Point {
	out := make([]clockconf.Point, 0, 4)
	for s := uint64(1); s <= 4; s++ {
		out = append(out, exitPoint(node, at(s), s))
	}
	return out
}

// exitChains builds the three nodes' checkpoint chains. skew is the instant
// node-c claims on every checkpoint; omit drops node-c's chain entirely.
func exitChains(skew int64, omit bool) map[string][]clockconf.Point {
	chains := map[string][]clockconf.Point{
		"node-a": exitChain("node-a", exitHonestAt),
		"node-b": exitChain("node-b", exitHonestAt),
	}
	if !omit {
		chains["node-c"] = exitChain("node-c", func(uint64) int64 { return skew })
	}
	return chains
}

// exitSpec runs the topic's specification over one citation picture and
// returns the floor, the eager answer and the conservative answer.
func exitSpec(t *testing.T, skew int64, omit bool) (floor int64, expired bool, usableOK, usableKnown bool) {
	t.Helper()
	chains := exitChains(skew, omit)

	// The causal past of the entry under test: the admission checkpoints of
	// its parents and the checkpoints those cite. Never the current heads.
	causalPast := []clockconf.Point{
		exitPoint("node-a", exitHonestAt(2), 2),
		exitPoint("node-b", exitHonestAt(2), 2),
	}
	if !omit {
		causalPast = append(causalPast, exitPoint("node-c", skew, 2))
	}
	floor = clockconf.Floor(causalPast, chains, exitQuorum())

	// The admission checkpoint of the entry itself, as the quorum confirms it.
	admission := clockconf.Confirm(exitQuorum(), chains, exitPoint("node-a", exitHonestAt(2), 2))

	expired = expiry.ExpiredForReduce(exitGrantEnd, exitHonestAt(2), floor)
	usableOK, usableKnown = expiry.Usable(exitGrantEnd, admission.Confirmed, admission.Hi)
	return floor, expired, usableOK, usableKnown
}

// TestG3Exit_ExpiredGrantFloor checks the bound in both directions and the
// rebuild: the same citation picture always gives the same answer.
func TestG3Exit_ExpiredGrantFloor(t *testing.T) {
	// An early claim and an omission cannot keep an expired grant alive.
	for _, skew := range []int64{exitEarly, 0, exitLate} {
		for _, omit := range []bool{false, true} {
			floor, expired, ok, known := exitSpec(t, skew, omit)
			if !expired {
				t.Errorf("skew %d omit %v: an expired grant stayed alive (floor %d)", skew, omit, floor)
			}
			if ok {
				t.Errorf("skew %d omit %v: an expired grant was reported usable", skew, omit)
			}
			if !known {
				t.Errorf("skew %d omit %v: a confirmed admission must give an answer", skew, omit)
			}
		}
	}

	// One skewed peer cannot kill an unexpired grant: with the end in the
	// future, the conservative check still grants and the eager check does
	// not fire.
	const futureEnd = exitLate + 10*clockconf.SkewMs
	chains := exitChains(exitEarly, false)
	causalPast := []clockconf.Point{
		exitPoint("node-a", exitHonestAt(2), 2),
		exitPoint("node-b", exitHonestAt(2), 2),
		exitPoint("node-c", exitEarly, 2),
	}
	floor := clockconf.Floor(causalPast, chains, exitQuorum())
	if expiry.ExpiredForReduce(futureEnd, exitHonestAt(2), floor) {
		t.Errorf("an unexpired grant was killed by one skewed peer (floor %d)", floor)
	}
	admission := clockconf.Confirm(exitQuorum(), chains, exitPoint("node-a", exitHonestAt(2), 2))
	ok, known := expiry.Usable(futureEnd, admission.Confirmed, admission.Hi)
	if !ok || !known {
		t.Errorf("Usable(future end, confirmed) = (%v, %v), want (true, true)", ok, known)
	}

	// Rebuild: the same picture gives the same answers, however often it is
	// recomputed.
	f1, e1, ok1, known1 := exitSpec(t, exitEarly, false)
	for i := 0; i < 3; i++ {
		f2, e2, ok2, known2 := exitSpec(t, exitEarly, false)
		if f2 != f1 || e2 != e1 || ok2 != ok1 || known2 != known1 {
			t.Fatalf("rebuild %d changed the answer", i)
		}
	}
}

// TestG3Exit_ExpiredGrantFloorThreeNode runs the same specification inside the
// netsim three-node harness, so shuffled arrival and rebuild give the same
// state hash and projection hash as every other fold rule (CONTRACTS 5).
func TestG3Exit_ExpiredGrantFloorThreeNode(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		// Each node gets its own skewable clock; the specification below uses
		// checkpoint sequence numbers and injected times only (CONTRACTS 4).
		n.Clocks().Skew("node-c", -3*clockconf.SkewMs)

		floor, expired, ok, known := exitSpec(t, exitEarly, false)
		if !expired {
			t.Errorf("an expired grant stayed alive under shuffled arrival (floor %d)", floor)
		}
		if ok || !known {
			t.Errorf("Usable = (%v, %v), want (false, true)", ok, known)
		}
	})
}
