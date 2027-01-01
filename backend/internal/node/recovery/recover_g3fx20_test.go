package recovery

import (
	"errors"
	"strings"
	"testing"
)

// G3-FX20 (D109, trace G6): the terminal checks that its recovery is the active sheet before it shows the new words,
// and again before it says "Recovered". A lost race is reported plainly; nobody is left holding a dead key.

func TestG3FX20_LostRaceBeforeShowingPrintsNoWords(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	n.mutate = func(_ int, a *Active) {
		if len(n.submitted) > 0 {
			a.Generation = 3
			a.SignPub = keysOf(t, 0x34, testHousehold, 3).SignPub
		}
	}
	o := happyOwner(t, n)
	err := RunTerminal(depsFor(o, n))
	if !errors.Is(err, ErrRecoveryLost) {
		t.Fatalf("got %v, want ErrRecoveryLost", err)
	}
	out := o.out.String()
	if strings.Contains(out, promptShow) || strings.Contains(out, "Recovered.") {
		t.Fatalf("the new words were shown or recovery declared after a lost race:\n%s", out)
	}
	if !strings.Contains(out, "another holder") {
		t.Fatalf("a lost race is not reported plainly:\n%s", out)
	}
}

func TestG3FX20_LostRaceAfterShowingIsNotDeclaredRecovered(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	checks := 0
	n.mutate = func(_ int, a *Active) {
		if len(n.submitted) > 0 {
			checks++
			if checks >= 2 {
				a.Generation = 3
				a.SignPub = keysOf(t, 0x34, testHousehold, 3).SignPub
			}
		}
	}
	o := happyOwner(t, n)
	err := RunTerminal(depsFor(o, n))
	if !errors.Is(err, ErrRecoveryLost) {
		t.Fatalf("got %v, want ErrRecoveryLost", err)
	}
	if strings.Contains(o.out.String(), "Recovered.") {
		t.Fatal("recovery was declared final after a lost race")
	}
}

func TestG3FX20_AppliedRecoveryIsDeclaredAfterTheCheck(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	if !strings.Contains(o.out.String(), "Recovered.") {
		t.Fatal("the applied recovery was not declared")
	}
}
