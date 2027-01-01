package server

import (
	"testing"

	"skeinworks/shim/internal/store"
)

// G2-57 peer identity tests. G3-55m retired the users mirror feed, so a caller whose device is not in the GUI mirror
// is refused straight away: there is no catch-up to retry through. A refusal stays a refusal.
func TestG3Mirror_PeerIdentityDoesNotCatchUpThroughAFeed(t *testing.T) {
	code, _, reached := tnServe(t, func(o *Options) {
		o.Devices = &stubDirectory{rows: map[string][]store.MirrorDevice{}}
	}, "/api/auth/session")
	if code != 403 || reached {
		t.Fatalf("unknown device: status %d reached %v", code, reached)
	}

	// A device the mirror already knows still resolves, with no catch-up in between.
	code, p, reached := tnServe(t, func(o *Options) {
		withRows(tnDevice("node-a", "active"))(o)
	}, "/api/auth/session")
	if code != 200 || !reached || p.NodeID != "node-a" {
		t.Fatalf("known device: status %d reached %v peer %+v", code, reached, p)
	}
}
