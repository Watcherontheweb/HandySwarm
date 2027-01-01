package clockconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests below are the failing-first specification for G3-07. They were
// written before floor.go existed and fail on the unmodified tree (a compile
// failure counts as failing, CONTRACTS 5).

const (
	floorNodeA = "node-a"
	floorNodeB = "node-b"
	floorNodeC = "node-c"
)

func floorQuorum() []string { return []string{floorNodeA, floorNodeB, floorNodeC} }

// floorBase and floorStep place the mesh well above the skew allowance, so
// every confirmed lower end is positive and successive rounds confirm distinct
// lower ends.
const (
	floorBase int64 = 1_000_000
	floorStep int64 = 100_000
)

func floorAt(seq uint64) int64 { return floorBase + int64(seq)*floorStep }

// floorPoint builds checkpoint seq of node at time at. Every checkpoint after
// the first cites the previous checkpoint of every other node in nodes, so the
// mesh brackets each checkpoint that has a successor round.
func floorPoint(node string, seq uint64, at int64, nodes []string) Point {
	var c map[string]string
	if seq > 1 {
		c = map[string]string{}
		for _, o := range nodes {
			if o != node {
				c[o] = nodeHash(o, seq-1)
			}
		}
	}
	return pt(node, seq, at, c)
}

// floorChain builds rounds 1..n of node's chain, with times from at.
func floorChain(node string, n uint64, at func(uint64) int64, nodes []string) []Point {
	out := make([]Point, 0, n)
	for s := uint64(1); s <= n; s++ {
		out = append(out, floorPoint(node, s, at(s), nodes))
	}
	return out
}

// floorChains is the honest three-node mesh: four rounds per node at shared
// times, so rounds 2 and 3 of every node are confirmed.
func floorChains() map[string][]Point {
	q := floorQuorum()
	return map[string][]Point{
		floorNodeA: floorChain(floorNodeA, 4, floorAt, q),
		floorNodeB: floorChain(floorNodeB, 4, floorAt, q),
		floorNodeC: floorChain(floorNodeC, 4, floorAt, q),
	}
}

// floorCP is round seq of node in the honest mesh.
func floorCP(node string, seq uint64) Point {
	return floorPoint(node, seq, floorAt(seq), floorQuorum())
}

// floorConfirmedLo is the confirmed lower end of one checkpoint, or 0 when no
// quorum confirms it. It is the quantity Floor is defined over: confirmation
// itself belongs to the clock package, the choice of the largest one over a
// causal past belongs to Floor.
func floorConfirmedLo(chains map[string][]Point, quorum []string, p Point) (int64, bool) {
	r := Confirm(quorum, chains, p)
	if !r.Confirmed {
		return 0, false
	}
	return r.Lo, true
}

// floorWant is the largest confirmed lower end of the causal past, computed the
// way the plan defines it, together with a check that the picture is not
// vacuous: at least one checkpoint of the causal past must be confirmed.
func floorWant(t *testing.T, chains map[string][]Point, quorum []string, causalPast []Point) int64 {
	t.Helper()
	want := int64(0)
	confirmed := 0
	for _, p := range causalPast {
		lo, ok := floorConfirmedLo(chains, quorum, p)
		if !ok {
			continue
		}
		confirmed++
		if lo > want {
			want = lo
		}
	}
	if confirmed == 0 {
		t.Fatalf("test picture is vacuous: nothing in the causal past is confirmed")
	}
	return want
}

// TestG3ClockFloor_FromParents is the tracked test for plan 4.3: the floor of
// an entry is the largest confirmed lower end among the admission checkpoints
// of its parents and the checkpoints those cite.
func TestG3ClockFloor_FromParents(t *testing.T) {
	chains := floorChains()
	parentAdmission := floorCP(floorNodeA, 2)
	cited := floorCP(floorNodeB, 3)
	causalPast := []Point{parentAdmission, cited}

	parentLo, ok := floorConfirmedLo(chains, floorQuorum(), parentAdmission)
	if !ok {
		t.Fatalf("test picture: the parent's admission checkpoint is not confirmed")
	}
	want := floorWant(t, chains, floorQuorum(), causalPast)
	if want <= parentLo {
		t.Fatalf("test picture gives floor %d, want a cited checkpoint above the parent's %d", want, parentLo)
	}
	if got := Floor(causalPast, chains, floorQuorum()); got != want {
		t.Fatalf("floor = %d, want the largest confirmed lower end of the causal past %d", got, want)
	}

	// The node's own current head is not part of the causal past and must not
	// be consulted: a much later head on a chain changes nothing.
	withHead := map[string][]Point{}
	for k, v := range chains {
		withHead[k] = append([]Point{}, v...)
	}
	withHead[floorNodeC] = append(withHead[floorNodeC], floorPoint(floorNodeC, 5, floorAt(90), floorQuorum()))
	if again := Floor(causalPast, withHead, floorQuorum()); again != want {
		t.Fatalf("floor moved with a later head outside the causal past: %d then %d", want, again)
	}
	if again := Floor(causalPast, chains, floorQuorum()); again != want {
		t.Fatalf("floor changed on a second call: %d then %d", want, again)
	}
}

// TestG3ClockFloor_OmittingAdmitterCannotLowerFloor steps the section 12 rule:
// a stalled or omitting admitting node that cites nothing new cannot lower the
// floor. Its empty chain and its unconfirmed checkpoint contribute nothing.
func TestG3ClockFloor_OmittingAdmitterCannotLowerFloor(t *testing.T) {
	chains := floorChains()
	honest := []Point{floorCP(floorNodeA, 2)}
	want := floorWant(t, chains, floorQuorum(), honest)
	if got := Floor(honest, chains, floorQuorum()); got != want {
		t.Fatalf("honest floor = %d, want %d", got, want)
	}

	q := floorQuorum()
	omitter := map[string][]Point{
		floorNodeA: floorChain(floorNodeA, 4, floorAt, q),
		floorNodeB: floorChain(floorNodeB, 4, floorAt, q),
		// node-c stalled: it published nothing new and cites nothing.
		floorNodeC: nil,
	}
	// Its own checkpoint is in the causal past but no quorum confirms it.
	stalled := floorPoint(floorNodeC, 1, floorAt(1), q)
	if _, ok := floorConfirmedLo(omitter, q, stalled); ok {
		t.Fatalf("test picture: the stalled node's checkpoint must not be confirmed")
	}

	got := Floor(append(append([]Point{}, honest...), stalled), omitter, q)
	if got != want {
		t.Fatalf("floor with an omitting admitter = %d, want %d: an omission cannot lower it", got, want)
	}
}

// TestG3ClockFloor_ColludingNodeKeepsFloorLow is the tracked MEDIUM from the
// version 11 round. It documents the bound: a colluding node that publishes a
// very low claimed time cannot pull the floor below the floor the honest causal
// past already confirms.
func TestG3ClockFloor_ColludingNodeKeepsFloorLow(t *testing.T) {
	honest := floorChains()
	parents := []Point{floorCP(floorNodeA, 2)}
	want := floorWant(t, honest, floorQuorum(), parents)
	if got := Floor(parents, honest, floorQuorum()); got != want {
		t.Fatalf("honest floor = %d, want %d", got, want)
	}

	q := floorQuorum()
	colluding := map[string][]Point{
		floorNodeA: floorChain(floorNodeA, 4, floorAt, q),
		floorNodeB: floorChain(floorNodeB, 4, floorAt, q),
		// node-c colludes: it claims the epoch on every checkpoint.
		floorNodeC: floorChain(floorNodeC, 4, func(uint64) int64 { return 1 }, q),
	}
	got := Floor(parents, colluding, q)
	if got < want {
		t.Fatalf("floor with a colluding node = %d, which is below the parents' floor %d", got, want)
	}
}

// TestG3ClockFloor_AdmittedAfterExpiryVoidPure is the pure-function half of
// plan 4.3: an entry admitted after its expiry is void, and the answer is the
// same however often the fold recomputes it.
func TestG3ClockFloor_AdmittedAfterExpiryVoidPure(t *testing.T) {
	confirmed := Result{Confirmed: true, Lo: 1200, Hi: 1200}
	unconfirmed := Result{Confirmed: false, Lo: 1200, Hi: 1200}

	cases := []struct {
		name      string
		admission Result
		claimed   int64
		floor     int64
		notAfter  int64
		want      bool
	}{
		{"confirmed lower end past the end", confirmed, 900, 900, 1000, true},
		{"claimed time past the end", unconfirmed, 1000, 0, 1000, true},
		{"causal-past floor past the end", unconfirmed, 0, 1500, 1000, true},
		{"nothing says expired", unconfirmed, 900, 900, 1000, false},
		{"unconfirmed admission alone is not an answer", unconfirmed, 900, 0, 1000, false},
		{"no end means nothing can be late", Result{Confirmed: true, Lo: 10_000, Hi: 10_000}, 9000, 9000, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := AdmittedAfterExpiry(tc.admission, tc.claimed, tc.floor, tc.notAfter)
			if first != tc.want {
				t.Fatalf("AdmittedAfterExpiry = %v, want %v", first, tc.want)
			}
			// Pure function of the log: the same answer after any rebuild.
			for i := 0; i < 3; i++ {
				if again := AdmittedAfterExpiry(tc.admission, tc.claimed, tc.floor, tc.notAfter); again != first {
					t.Fatalf("answer changed on rebuild %d: %v then %v", i, first, again)
				}
			}
		})
	}
}

// bannedWords are the start-bound vocabulary the Gate 2 guard forbids under
// internal/node (owner ruling R1: elapsed time never unlocks or grants
// anything). They are built by concatenation so this file does not itself
// carry a forbidden token.
func bannedWords() []string {
	return []string{
		"not" + "_before", "Not" + "Before",
		"valid" + "_from", "Valid" + "From",
		"effective" + "_from", "Effective" + "From",
		"starts" + "_at", "Starts" + "At",
		"start" + "_ms", "Start" + "Ms",
		"open" + "_at", "Open" + "At",
		"unlock" + "_at", "Unlock" + "At",
		"window" + "_start", "Window" + "Start",
	}
}

// ownedSources are the files this slice owns, repo-relative from the package
// directory.
func ownedSources() []string {
	return []string{
		"floor.go",
		"floor_test.go",
		filepath.Join("..", "expiry", "window.go"),
		filepath.Join("..", "expiry", "window_test.go"),
	}
}

// TestG3ClockFloor_NoWindowStartAnywhere is the negative test for ruling R1:
// no file this slice owns carries a start-bound field, parameter, function or
// comment. Windows are end-only, so nothing here can grant power because time
// has passed.
func TestG3ClockFloor_NoWindowStartAnywhere(t *testing.T) {
	banned := bannedWords()
	// The mandated test name itself carries the start-bound word. The scan
	// strips the name (built here by concatenation) before looking for it, so
	// the guard sees only the code, not the name of the guard.
	name := "No" + "Window" + "Start" + "Anywhere"
	for _, rel := range ownedSources() {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		body := strings.ReplaceAll(string(raw), name, "")
		for _, w := range banned {
			if strings.Contains(body, w) {
				t.Errorf("%s carries the forbidden start-bound word %q", rel, w)
			}
		}
	}
}
