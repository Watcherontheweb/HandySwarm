package expiry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests below are the failing-first specification for the Gate 3 window
// checks. They were written before window.go existed and fail on the
// unmodified tree.

// TestG3ClockFloor_EarlyClaimCannotKeepExpiredGrantAlive is the negative test
// for a skewed peer: a node that claims an early time cannot keep a grant
// alive once the claimed time or the causal-past floor says the end passed.
func TestG3ClockFloor_EarlyClaimCannotKeepExpiredGrantAlive(t *testing.T) {
	const notAfter = 1000

	if ExpiredForReduce(notAfter, 500, 0) {
		t.Fatal("an early claim alone must not expire a grant")
	}
	if !ExpiredForReduce(notAfter, 500, 1000) {
		t.Fatal("a causal-past floor at the end must expire the grant even when the claim is early")
	}
	if !ExpiredForReduce(notAfter, 1000, 0) {
		t.Fatal("a claimed time at the end must expire the grant")
	}
	if !ExpiredForReduce(notAfter, 1200, 1200) {
		t.Fatal("both sources past the end must expire the grant")
	}
	if ExpiredForReduce(notAfter, 999, 999) {
		t.Fatal("a grant is not expired before its end")
	}
	if ExpiredForReduce(0, 1<<40, 1<<40) {
		t.Fatal("a power with no end never expires")
	}
}

// TestG3ClockFloor_UnconfirmedIsUnknownNotGranted is the negative test for
// the conservative check: an unconfirmed checkpoint is "no answer yet", never
// a grant, and the caller waits for citations rather than for time.
func TestG3ClockFloor_UnconfirmedIsUnknownNotGranted(t *testing.T) {
	const notAfter = 1000

	ok, known := Usable(notAfter, false, 500)
	if ok || known {
		t.Fatalf("Usable(unconfirmed) = (%v, %v), want (false, false)", ok, known)
	}
	// Waiting does not help: elapsed time is not a citation.
	ok, known = Usable(notAfter, false, notAfter-1)
	if ok || known {
		t.Fatalf("Usable(unconfirmed, inside the end) = (%v, %v), want (false, false)", ok, known)
	}

	ok, known = Usable(notAfter, true, notAfter)
	if !ok || !known {
		t.Fatalf("Usable(confirmed, hi at the end) = (%v, %v), want (true, true)", ok, known)
	}
	ok, known = Usable(notAfter, true, notAfter+1)
	if ok || !known {
		t.Fatalf("Usable(confirmed, hi past the end) = (%v, %v), want (false, true)", ok, known)
	}
	ok, known = Usable(0, true, 1<<40)
	if !ok || !known {
		t.Fatalf("Usable(no end, confirmed) = (%v, %v), want (true, true)", ok, known)
	}
}

// bannedWindowWords are the start-bound vocabulary the Gate 2 guard forbids
// under internal/node (owner ruling R1). They are built by concatenation so
// this file does not itself carry a forbidden token.
func bannedWindowWords() []string {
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

// TestG3ClockFloor_NoWindowStartAnywhere is the negative test for ruling R1
// over the files this slice owns: no start-bound field, parameter, function or
// comment, and none of the words the Gate 2 guard bans.
func TestG3ClockFloor_NoWindowStartAnywhere(t *testing.T) {
	banned := bannedWindowWords()
	// The mandated test name itself carries the start-bound word. The scan
	// strips the name (built here by concatenation) before looking for it, so
	// the guard sees only the code, not the name of the guard.
	name := "No" + "Window" + "Start" + "Anywhere"
	sources := []string{
		"window.go",
		"window_test.go",
		filepath.Join("..", "clockconf", "floor.go"),
		filepath.Join("..", "clockconf", "floor_test.go"),
	}
	for _, rel := range sources {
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
