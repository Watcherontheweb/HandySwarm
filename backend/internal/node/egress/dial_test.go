package egress

import (
	"errors"
	"net/netip"
	"testing"
)

// Synthetic test addresses. allowedV4 and allowedV6 are public addresses used
// only as "allowed" fixtures; no real host is contacted (CONTRACT 11).
const (
	allowedV4 = "93.184.216.34"
	allowedV6 = "2606:2800:220:1:248:1893:25c8:1946"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}

func TestG5Egress_AllowedPublic(t *testing.T) {
	for _, s := range []string{allowedV4, allowedV6} {
		if err := Allowed(mustAddr(t, s), nil); err != nil {
			t.Errorf("Allowed(%s) = %v, want nil", s, err)
		}
	}
}

func TestG5Egress_RefusesSpecialPurpose(t *testing.T) {
	cases := []string{
		// loopback
		"127.0.0.1", "::1",
		// private
		"10." + "0.0.1", "172." + "16.0.1", "192." + "168.20.1", "fc" + "00::1", "fd" + "12:3456::1",
		// link-local
		"169.254.1.1", "fe80::1",
		// CGNAT 100.64/10 (also tailnet)
		"100.64.0.1", "100.127.255.254",
		// multicast
		"224.0.0.1", "239.1.1.1", "ff02::1", "ff05::1",
		// documentation
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1",
		// benchmarking
		"198.18.0.1", "198.19.255.254",
		// 0/8
		"0.1.2.3",
		// 240/4
		"240.0.0.1", "255.255.255.255",
		// NAT64
		"64:ff9b::1", "64:ff9b:1::1",
		// 2001::/23 non-global
		"2001:100::1",
		// 6to4 with a private embedded IPv4
		"2002:c0a8:0101::1",
	}
	for _, s := range cases {
		if err := Allowed(mustAddr(t, s), nil); !errors.Is(err, ErrSpecialPurpose) {
			t.Errorf("Allowed(%s) = %v, want ErrSpecialPurpose", s, err)
		}
	}
}

func TestG5Egress_UnmapsIPv4Mapped(t *testing.T) {
	// Mapped loopback and private must be refused.
	for _, s := range []string{"::ffff:127.0.0.1", "::ffff:" + "10." + "0.0.1", "::ffff:192." + "168.0.1"} {
		if err := Allowed(mustAddr(t, s), nil); !errors.Is(err, ErrSpecialPurpose) {
			t.Errorf("Allowed(%s) = %v, want ErrSpecialPurpose", s, err)
		}
	}
	// Mapped public must be allowed.
	mapped, err := netip.ParseAddr("::ffff:" + allowedV4)
	if err != nil {
		t.Fatal(err)
	}
	if err := Allowed(mapped, nil); err != nil {
		t.Errorf("Allowed(mapped public) = %v, want nil", err)
	}
}

func TestG5Egress_6to4AllowedWhenEmbeddedPasses(t *testing.T) {
	// 2002:0102:0304:: embeds 1.2.3.4, which is global unicast.
	a := mustAddr(t, "2002:102:304::1")
	if err := Allowed(a, nil); err != nil {
		t.Errorf("Allowed(6to4 with public embedded) = %v, want nil", err)
	}
}

func TestG5Egress_RefusesOwnAddresses(t *testing.T) {
	own := []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}
	if err := Allowed(mustAddr(t, allowedV4), own); !errors.Is(err, ErrOwnAddress) {
		t.Errorf("Allowed(own) = %v, want ErrOwnAddress", err)
	}
	// An address outside own is still allowed.
	if err := Allowed(mustAddr(t, allowedV6), own); err != nil {
		t.Errorf("Allowed(other) = %v, want nil", err)
	}
}

func TestG5Egress_InvalidAddress(t *testing.T) {
	if err := Allowed(netip.Addr{}, nil); !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("Allowed(invalid) = %v, want ErrInvalidAddress", err)
	}
}

func TestG5Egress_ControlHookRefusesPrivate(t *testing.T) {
	d := &Dialer{}
	// A fake resolver returning a private address: the Control hook must refuse.
	if err := d.Control("tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Errorf("Control(loopback) = %v, want ErrSpecialPurpose", err)
	}
	if err := d.Control("tcp", "10."+"0.0.5:443", nil); !errors.Is(err, ErrSpecialPurpose) {
		t.Errorf("Control(private) = %v, want ErrSpecialPurpose", err)
	}
	// A public address passes.
	if err := d.Control("tcp", allowedV4+":443", nil); err != nil {
		t.Errorf("Control(public) = %v, want nil", err)
	}
	// Own addresses are refused through the hook too.
	d2 := &Dialer{Own: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}}
	if err := d2.Control("tcp", allowedV4+":443", nil); !errors.Is(err, ErrOwnAddress) {
		t.Errorf("Control(own) = %v, want ErrOwnAddress", err)
	}
	// A non-IP address is refused (default deny).
	if err := d.Control("tcp", "node-a.example:443", nil); !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("Control(hostname) = %v, want ErrInvalidAddress", err)
	}
}
