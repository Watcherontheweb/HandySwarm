package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
)

// G2-54: whois resolves a tailnet stable node id to a device through the fold binding, and refuses an unknown one.

const (
	twA = "nTESTA1CNTRL"
	twB = "nTESTB2CNTRL"
)

type twInner struct {
	id   string
	tags []string
	err  error
}

func (w twInner) Lookup(context.Context, string) (peer.Peer, error) {
	if w.err != nil {
		return peer.Peer{}, w.err
	}
	return peer.Peer{NodeID: w.id, Tags: w.tags}, nil
}

func twState() *fold.State {
	return &fold.State{Devices: map[string]*fold.Device{
		"node-a": {ID: "node-a", Node: "node-a", Principal: "owner-1", Tier: "personal", TailnetID: twA},
		"node-u": {ID: "node-u", Node: "node-u", Principal: "owner-1", Tier: "shared"},
	}, Nodes: map[string]*fold.Node{}}
}

func twLookup(st *fold.State, inner twInner, ctx context.Context) (peer.Peer, error) {
	w := foldWhois{inner: inner, state: func() *fold.State { return st }}
	return w.Lookup(ctx, "100.64.0.9:5555")
}

func TestG2Whois54_BoundTailnetIdResolvesToTheDevice(t *testing.T) {
	p, err := twLookup(twState(), twInner{id: twA, tags: []string{"tag:skein"}}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.NodeID != "node-a" || p.Tailnet != twA || len(p.Tags) != 1 || p.Tags[0] != "tag:skein" {
		t.Fatalf("peer %+v", p)
	}
}

func TestG2Whois54_UnknownBindingIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		st    *fold.State
		inner twInner
	}{
		"unbound tailnet id":                            {twState(), twInner{id: twB}},
		"the device's own node key is not a tailnet id": {twState(), twInner{id: "node-a"}},
		"unbound device":                                {twState(), twInner{id: "node-u"}},
		"no fold":                                       {nil, twInner{id: twA}},
		"whois failed":                                  {twState(), twInner{err: errors.New("down")}},
		"empty id":                                      {twState(), twInner{id: ""}},
	} {
		if p, err := twLookup(c.st, c.inner, context.Background()); !errors.Is(err, peer.ErrUnknownPeer) {
			t.Errorf("%s: want ErrUnknownPeer, got %+v %v", name, p, err)
		}
	}
}

func TestG2Whois54_RevokedDeviceIsRefused(t *testing.T) {
	st := twState()
	st.Devices["node-a"].Status = "revoked"
	if p, err := twLookup(st, twInner{id: twA}, context.Background()); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Fatalf("revoked: %+v %v", p, err)
	}
}

func TestG2Whois54_ReEnrolmentMovesTheBinding(t *testing.T) {
	st := twState()
	st.Devices["node-a"].TailnetID = twB
	if p, err := twLookup(st, twInner{id: twA}, context.Background()); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Fatalf("the old id still resolves: %+v %v", p, err)
	}
	if p, err := twLookup(st, twInner{id: twB}, context.Background()); err != nil || p.NodeID != "node-a" {
		t.Fatalf("the new id: %+v %v", p, err)
	}
}

func TestG2Whois54_EnrolmentRoutesSeeTheRawTailnetId(t *testing.T) {
	ctx := peer.AllowUnbound(context.Background())
	// Unbound callers pass, and so do bound ones, always as the raw tailnet id, so a ceremony keeps one identity
	// from its first request to its last even when it enrols the device part-way.
	for _, id := range []string{twB, twA} {
		p, err := twLookup(twState(), twInner{id: id}, ctx)
		if err != nil || p.NodeID != id || p.Tailnet != id {
			t.Fatalf("%s: %+v %v", id, p, err)
		}
	}
	if _, err := twLookup(twState(), twInner{err: errors.New("down")}, ctx); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Fatalf("a failed whois is refused even on an enrolment route: %v", err)
	}
	if _, err := twLookup(twState(), twInner{id: ""}, ctx); !errors.Is(err, peer.ErrUnknownPeer) {
		t.Fatalf("an empty id is refused even on an enrolment route: %v", err)
	}
}

func TestG2Whois54_OnlyRecoveryAndStaticPathsAllowUnbound(t *testing.T) {
	for path, want := range map[string]bool{
		"/recover/sheet/start":    true,
		"/recover/sheet/register": true,
		"/recover/sheet/page":     true,
		"/static/shell.js":        true,
		"/sign/exchange":          false,
		"/sign/submit":            false,
		"/signin/open":            false,
		"/signin/unlock/open":     false,
		"/recoverx":               false,
		"/recover":                false,
		"/static":                 false,
		"/":                       false,
	} {
		var got bool
		h := enrolmentRoutes(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = peer.UnboundAllowed(r.Context()) }))
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path = path
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != want {
			t.Errorf("%s: unbound allowed = %v, want %v", path, got, want)
		}
	}
}
