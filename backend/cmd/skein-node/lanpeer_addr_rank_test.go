package main

import (
	"net"
	"reflect"
	"testing"
)

func v4(a, b, c, d byte) string {
	return net.IPv4(a, b, c, d).String()
}

func TestRankLANAddrsPrefersPrivateLANOverTailscale(t *testing.T) {
	cgnat := v4(100, 64, 0, 2)
	lan := v4(192, 168, 0, 2)
	got := rankLANAddrs([]string{cgnat, lan})
	want := []string{lan, cgnat}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rankLANAddrs = %v, want %v", got, want)
	}
	if got[0] != lan {
		t.Fatalf("advertised address %s, want %s before %s", got[0], lan, cgnat)
	}
}

func TestRankLANAddrsOrdersRFC1918AheadOfCGNAT(t *testing.T) {
	cgnat := v4(100, 64, 0, 1)
	got := rankLANAddrs([]string{cgnat, "8.8.8.8", v4(10, 0, 0, 4), v4(172, 16, 5, 9), v4(192, 168, 0, 2)})
	if got[len(got)-1] != cgnat {
		t.Fatalf("CGNAT address should sort last, got %v", got)
	}
	for _, addr := range got[:3] {
		if lanAddrRank(addr) != 0 {
			t.Fatalf("expected RFC-1918 first, got %v", got)
		}
	}
}
