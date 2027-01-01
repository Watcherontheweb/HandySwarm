package initflow

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/sheet"
)

func (e *env) householdMarker() string {
	b, err := os.ReadFile(filepath.Join(e.initDir(), "household.id"))
	if err != nil {
		return ""
	}
	return string(b)
}

// The words shown at step 3 carry the household fingerprint, and the genesis is built for the same household.
func TestG2FX3_ShownWordsCarryTheHouseholdFingerprintOfTheGenesis(t *testing.T) {
	e := newEnv(t)
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if len(e.gen.households) != 1 {
		t.Fatalf("Build was called %d times", len(e.gen.households))
	}
	hh := e.gen.households[0]
	if len(hh) != 32 {
		t.Fatalf("household id %q is not 32 characters", hh)
	}
	if got := e.householdMarker(); got != hh {
		t.Errorf("household.id marker = %q, genesis household = %q", got, hh)
	}
	p, err := sheet.Decode(e.disp.shown[0])
	if err != nil {
		t.Fatalf("Decode of the shown words: %v", err)
	}
	defer p.Seed.Zero()
	if p.Fingerprint != sheet.HouseholdFingerprint(hh) {
		t.Errorf("shown words carry fingerprint %x, want the household fingerprint %x", p.Fingerprint, sheet.HouseholdFingerprint(hh))
	}
	if p.Fingerprint == ([8]byte{}) {
		t.Error("the fingerprint field is still all zero")
	}
	if p.Generation != 1 {
		t.Errorf("generation = %d, want 1", p.Generation)
	}
}

func TestG2FX3_HouseholdIDIsGeneratedBeforeTheWordsAreShown(t *testing.T) {
	e := newEnv(t)
	seen := ""
	e.disp.onShow = func() { seen = e.householdMarker() }
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if seen == "" || seen != e.gen.households[0] {
		t.Errorf("household id when Show ran = %q, genesis household = %q", seen, e.gen.households[0])
	}
}

// A household id that is already there (a crash before the words were shown) is kept, not replaced.
func TestG2FX3_AnExistingHouseholdIDIsKept(t *testing.T) {
	e := newEnv(t)
	e.crashAt(PointAfterHousehold)
	if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	first := e.householdMarker()
	if len(first) != 32 || e.has("sheet.shown") {
		t.Fatalf("after the crash: household %q, sheet.shown %v", first, e.has("sheet.shown"))
	}
	e.fault = nil
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if e.householdMarker() != first || e.gen.households[len(e.gen.households)-1] != first {
		t.Errorf("the household id changed: %q -> %q / %q", first, e.householdMarker(), e.gen.households)
	}
	p, err := sheet.Decode(e.disp.shown[0])
	if err != nil {
		t.Fatal(err)
	}
	defer p.Seed.Zero()
	if p.Fingerprint != sheet.HouseholdFingerprint(first) {
		t.Error("the shown words do not carry the fingerprint of the kept household")
	}
}

// A restart that voids an earlier sheet makes a new household id, so the void sheet's words no longer match.
func TestG2FX3_AVoidedAttemptGetsANewHouseholdAndTheOldWordsDoNotMatch(t *testing.T) {
	e := newEnv(t)
	e.crashAt(PointAfterStep5a)
	if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	old := e.householdMarker()
	oldWords := e.disp.shown[0]
	e.fault = nil
	res, err := Run(e.deps())
	if err != nil || res.Notice == "" {
		t.Fatalf("restart = %+v, %v", res, err)
	}
	now := e.householdMarker()
	if now == old || len(now) != 32 {
		t.Fatalf("household id after voiding = %q, before = %q", now, old)
	}
	if e.gen.households[len(e.gen.households)-1] != now {
		t.Error("the genesis was not built for the new household")
	}
	po, err := sheet.Decode(oldWords)
	if err != nil {
		t.Fatal(err)
	}
	defer po.Seed.Zero()
	pn, err := sheet.Decode(e.disp.shown[len(e.disp.shown)-1])
	if err != nil {
		t.Fatal(err)
	}
	defer pn.Seed.Zero()
	if po.Fingerprint == sheet.HouseholdFingerprint(now) || pn.Fingerprint != sheet.HouseholdFingerprint(now) {
		t.Error("the void sheet or the new sheet carries the wrong household fingerprint")
	}
	e.noSecrets(1)
}

func TestG2FX3_MissingHouseholdRandomIsRefused(t *testing.T) {
	d := newEnv(t).deps()
	d.HouseholdRandom = nil
	if _, err := Run(d); !errors.Is(err, ErrBadDeps) {
		t.Errorf("Run without HouseholdRandom = %v, want ErrBadDeps", err)
	}
}

func TestG2FX3_HouseholdPointSitsBetweenTheSeedAndTheShownMarker(t *testing.T) {
	i := func(p Point) int {
		for k, q := range Points {
			if q == p {
				return k
			}
		}
		return -1
	}
	if i(PointAfterHousehold) < 0 || !(i(PointAfterStep2) < i(PointAfterHousehold) && i(PointAfterHousehold) < i(PointBeforeStep3)) {
		t.Errorf("Points = %v", Points)
	}
	_ = reflect.DeepEqual
}
