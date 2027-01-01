package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// parseAddrOrDie is a test helper: it parses a literal address or fails the test.
func parseAddrOrDie(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}

// TestG3Egress_AllowedRefusesInvalid covers the invalid-address error path.
func TestG3Egress_AllowedRefusesInvalid(t *testing.T) {
	var zero netip.Addr
	if err := Allowed(zero, nil); !errors.Is(err, ErrInvalidAddress) {
		t.Fatalf("Allowed(zero) = %v, want ErrInvalidAddress", err)
	}
}

// TestG3Egress_AllowedRefusesSpecialPurpose covers the default-deny refusals for
// every special-purpose block the dialer must refuse. All addresses are synthetic
// documentation/loopback/private ranges (CONTRACT 11).
func TestG3Egress_AllowedRefusesSpecialPurpose(t *testing.T) {
	cases := []struct {
		name string
		ip   string
	}{
		{"unspecified v4", "0.0.0.0"},
		{"loopback v4", "127.0.0.1"},
		{"private 10/8", "10." + "0.0.1"},
		{"private 172.16/12", "172." + "16.0.1"},
		{"private 172.31/12", "172." + "31.0.1"},
		{"link-local v4", "169.254.1.1"},
		{"cgnat", "100.64.0.1"},
		{"test-net-1", "192.0.2.1"},
		{"benchmarking", "198.18.0.1"},
		{"test-net-2", "198.51.100.1"},
		{"test-net-3", "203.0.113.1"},
		{"reserved v4", "240.0.0.1"},
		{"multicast v4", "224.0.0.1"},
		{"unspecified v6", "::"},
		{"loopback v6", "::1"},
		{"unique local v6", "fc" + "00::1"},
		{"link-local v6", "fe80::1"},
		{"nat64 v6", "64:ff9b::1"},
		{"documentation v6", "2001:db8::1"},
		{"multicast v6", "ff02::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Allowed(parseAddrOrDie(t, c.ip), nil)
			if !errors.Is(err, ErrSpecialPurpose) {
				t.Fatalf("Allowed(%s) = %v, want ErrSpecialPurpose", c.ip, err)
			}
		})
	}
}

// TestG3Egress_AllowedUnmapsIPv4Mapped checks that a 4-in-6 address is unmapped
// before the checks, so a mapped special-purpose address is still refused.
func TestG3Egress_AllowedUnmapsIPv4Mapped(t *testing.T) {
	mapped := netip.AddrFrom16(netip.AddrFrom4([4]byte{192, 0, 2, 1}).As16())
	if err := Allowed(mapped, nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Allowed(mapped 192.0.2.1) = %v, want ErrSpecialPurpose", err)
	}
	loopMapped := netip.AddrFrom16(netip.AddrFrom4([4]byte{127, 0, 0, 1}).As16())
	if err := Allowed(loopMapped, nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Allowed(mapped loopback) = %v, want ErrSpecialPurpose", err)
	}
}

// TestG3Egress_AllowedRefuses6to4WithSpecialEmbedded covers the 6to4 branch: a
// 2002::/16 address is refused when its embedded IPv4 is itself special-purpose.
func TestG3Egress_AllowedRefuses6to4WithSpecialEmbedded(t *testing.T) {
	// 2002:c000:0201:: embeds 192.0.2.1 (TEST-NET-1, special-purpose).
	if err := Allowed(parseAddrOrDie(t, "2002:c000:0201::"), nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Allowed(6to4 with 192.0.2.1 embedded) = %v, want ErrSpecialPurpose", err)
	}
	// 2002:7f00:0001:: embeds 127.0.0.1 (loopback).
	if err := Allowed(parseAddrOrDie(t, "2002:7f00:0001::"), nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Allowed(6to4 with loopback embedded) = %v, want ErrSpecialPurpose", err)
	}
}

// TestG3Egress_ControlRefusesMalformed covers the Control error paths for
// addresses that are not a host:port literal IP.
func TestG3Egress_ControlRefusesMalformed(t *testing.T) {
	d := &Dialer{}
	cases := []string{
		"not-an-address",
		"192.0.2",
		"node-a.example:443",
	}
	for _, addr := range cases {
		if err := d.Control("tcp", addr, nil); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("Control(%q) = %v, want ErrInvalidAddress", addr, err)
		}
	}
}

// TestG3Egress_ControlRefusesSpecialPurpose covers the Control enforcement point
// refusing resolved addresses that are not allowed.
func TestG3Egress_ControlRefusesSpecialPurpose(t *testing.T) {
	d := &Dialer{}
	if err := d.Control("tcp", "192.0.2.1:443", nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Control(192.0.2.1:443) = %v, want ErrSpecialPurpose", err)
	}
	if err := d.Control("tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("Control(127.0.0.1:443) = %v, want ErrSpecialPurpose", err)
	}
}

// TestG3Egress_DialContextRefusesSpecialPurpose exercises DialContext end to end
// against a literal disallowed address. The Control hook refuses before any
// connect, so no network is touched.
func TestG3Egress_DialContextRefusesSpecialPurpose(t *testing.T) {
	d := &Dialer{}
	_, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if err == nil {
		t.Fatal("DialContext to 192.0.2.1:443 succeeded, want refusal")
	}
	if !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("DialContext error = %v, want ErrSpecialPurpose", err)
	}
}

// TestG3Egress_DialContextRefusesLoopback confirms loopback is refused by the
// dialer's Control hook.
func TestG3Egress_DialContextRefusesLoopback(t *testing.T) {
	d := &Dialer{}
	_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:9")
	if err == nil {
		t.Fatal("DialContext to 127.0.0.1:9 succeeded, want refusal")
	}
	if !errors.Is(err, ErrSpecialPurpose) {
		t.Fatalf("DialContext error = %v, want ErrSpecialPurpose", err)
	}
}
