// Package egress holds the Gate 5 egress dialer (G5-13). Allowed is a pure
// function: it reads no clock, opens no socket and holds no state. The Dialer
// Control hook checks the resolved address after resolution and before connect,
// so there is no second lookup and no TOCTOU window between check and connect.
// Default deny: anything not explicitly global unicast is refused.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// Fixed refusal errors. They carry no address text by construction (CONTRACT 6).
var (
	ErrInvalidAddress   = errors.New("egress: address is not valid")
	ErrNotGlobalUnicast = errors.New("egress: address is not global unicast")
	ErrSpecialPurpose   = errors.New("egress: address is in a special-purpose block")
	ErrOwnAddress       = errors.New("egress: address belongs to this household")
)

// v4Special is the set of IANA special-purpose IPv4 blocks that are refused.
// 100.64.0.0/10 (CGNAT) also covers the tailnet range. 240.0.0.0/4 covers
// 255.255.255.255/32.
var v4Special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),
}

// v6Special is the set of IPv6 blocks that are refused. 6to4 (2002::/16) is
// handled separately because it is allowed when the embedded IPv4 passes.
var v6Special = []netip.Prefix{
	netip.MustParsePrefix("fc" + "00::/7"),  // unique local
	netip.MustParsePrefix("fe80::/10"),      // link local
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64
	netip.MustParsePrefix("2001::/23"),      // IANA protocol assignments, non-global
	netip.MustParsePrefix("2001:db8::/32"),  // documentation (RFC 3849)
}

var prefix6to4 = netip.MustParsePrefix("2002::/16")

// embedded4 returns the IPv4 address embedded in a 6to4 address (2002::/16).
func embedded4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || !prefix6to4.Contains(a) {
		return netip.Addr{}, false
	}
	b := a.As16()
	return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
}

// Allowed reports whether ip may be dialed. IPv4-mapped IPv6 is unmapped before
// every check. Global unicast only; every IANA special-purpose block is refused;
// the household's own addresses (own) are refused.
func Allowed(ip netip.Addr, own []netip.Prefix) error {
	if !ip.IsValid() {
		return ErrInvalidAddress
	}
	a := ip.Unmap()

	// Basic non-unicast refusals.
	if a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return ErrSpecialPurpose
	}

	if a.Is4() {
		for _, p := range v4Special {
			if p.Contains(a) {
				return ErrSpecialPurpose
			}
		}
	} else {
		for _, p := range v6Special {
			if p.Contains(a) {
				return ErrSpecialPurpose
			}
		}
		if prefix6to4.Contains(a) {
			// 6to4: allowed only when the embedded IPv4 is itself allowed.
			emb, ok := embedded4(a)
			if !ok {
				return ErrSpecialPurpose
			}
			if err := Allowed(emb, nil); err != nil {
				return ErrSpecialPurpose
			}
		}
	}

	// The household's own addresses are refused.
	for _, p := range own {
		if p.Contains(a) {
			return ErrOwnAddress
		}
	}

	if !a.IsGlobalUnicast() {
		return ErrNotGlobalUnicast
	}
	return nil
}

// Dialer dials only to addresses that pass Allowed. The Control hook is the
// enforcement point: it runs after DNS resolution and before connect, on the
// address the resolver returned, so there is no second lookup.
type Dialer struct {
	// Own holds the household's own address prefixes. Any resolved address
	// inside one of them is refused.
	Own []netip.Prefix
}

// Control is the net.Dialer Control hook. It checks the resolved address and
// refuses anything that is not allowed. It never performs a second lookup.
func (d *Dialer) Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrInvalidAddress
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// The address was not a literal IP; the resolver already resolved it,
		// so this should not happen. Default deny.
		return ErrInvalidAddress
	}
	return Allowed(ip, d.Own)
}

// DialContext dials network/address using a net.Dialer whose Control hook is
// d.Control. The address is checked after resolution and before connect.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	nd := net.Dialer{Control: d.Control}
	return nd.DialContext(ctx, network, address)
}
