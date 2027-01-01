package perms_test

import (
	"testing"

	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/seed"
)

// The Go catalogue must equal the TypeScript one (exported into seed.json).
func TestCatalogueMatchesFrontend(t *testing.T) {
	d := seed.Load()
	if len(d.Perms) != len(perms.Catalogue) {
		t.Fatalf("frontend has %d bits, Go has %d", len(d.Perms), len(perms.Catalogue))
	}
	for i, p := range d.Perms {
		g := perms.Catalogue[i]
		if p.Key != g.Key || p.Bit != g.Bit || p.HumanOnly != g.HumanOnly || p.Label != g.Label {
			t.Errorf("bit %d: frontend %+v, Go %+v", i, p, g)
		}
	}
	if d.HumanOnly != perms.HumanOnly || d.All != perms.All {
		t.Errorf("masks differ: human_only %d/%d all %d/%d", d.HumanOnly, perms.HumanOnly, d.All, perms.All)
	}
}
