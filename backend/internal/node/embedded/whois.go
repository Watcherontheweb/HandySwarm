package embedded

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"skeinworks/shim/internal/node/peer"
)

// EmbeddedWhois implements peer.Whois over a Driver. It is given the connection's own remote address and
// nothing else; it reads no request header, so a caller cannot choose who it is.
type EmbeddedWhois struct {
	d Driver
}

// NewWhois returns the whois for a driver.
func NewWhois(d Driver) *EmbeddedWhois { return &EmbeddedWhois{d: d} }

var _ peer.Whois = (*EmbeddedWhois)(nil)

func unknown(why string) error { return fmt.Errorf("%w: %s", peer.ErrUnknownPeer, why) }

// Lookup checks that the host part of remoteAddr is an IP address (host:port, [v6]:port, or a bare address),
// then asks the driver about the address exactly as given. Any failure, an empty node id, or an unparseable
// address is peer.ErrUnknownPeer.
func (w *EmbeddedWhois) Lookup(ctx context.Context, remoteAddr string) (peer.Peer, error) {
	if w == nil || w.d == nil {
		return peer.Peer{}, unknown("no driver")
	}
	if !validRemote(remoteAddr) {
		return peer.Peer{}, unknown("unparseable address")
	}
	id, tags, err := w.d.WhoIs(ctx, remoteAddr)
	if err != nil {
		return peer.Peer{}, unknown("whois failed")
	}
	if id == "" {
		return peer.Peer{}, unknown("no node id")
	}
	return peer.Peer{NodeID: id, Tags: append([]string(nil), tags...)}, nil
}

func validRemote(addr string) bool {
	host := addr
	if h, port, err := net.SplitHostPort(addr); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
		host = h
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == ""
}
