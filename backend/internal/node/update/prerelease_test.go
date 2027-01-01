package update

import "testing"

func TestPrereleaseVersionsAreAcceptedAndOrdered(t *testing.T) {
	parse := func(s string) version {
		v, err := parseVersion(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return v
	}
	if _, err := parseVersion("0.1.0-alpha"); err != nil {
		t.Fatalf("0.1.0-alpha rejected: %v", err)
	}
	order := []string{"0.1.0-alpha", "0.1.0-alpha.1", "0.1.0-beta", "0.1.0", "0.1.1-alpha", "0.2.0"}
	for i := 0; i+1 < len(order); i++ {
		if !parse(order[i+1]).above(parse(order[i])) {
			t.Fatalf("%s should be above %s", order[i+1], order[i])
		}
		if parse(order[i]).above(parse(order[i+1])) {
			t.Fatalf("%s should not be above %s", order[i], order[i+1])
		}
	}
	if parse("0.1.0-alpha").above(parse("0.1.0-alpha")) {
		t.Fatal("same prerelease counted as newer")
	}
	for _, bad := range []string{"0.1", "0.1.0-", "alpha", "0.1.0-al pha"} {
		if _, err := parseVersion(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
