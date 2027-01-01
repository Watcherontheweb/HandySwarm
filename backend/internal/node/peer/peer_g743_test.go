package peer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// g743Whois is a synthetic Whois fake: it records what it was asked and
// returns a canned result.
type g743Whois struct {
	gotCtx  context.Context
	gotAddr string
	calls   int
	peer    Peer
	err     error
}

func (w *g743Whois) Lookup(ctx context.Context, remoteAddr string) (Peer, error) {
	w.calls++
	w.gotCtx = ctx
	w.gotAddr = remoteAddr
	return w.peer, w.err
}

type g743CtxKey struct{}

// g743Request builds a request whose RemoteAddr is the only address the
// resolver may see; the forwarded headers carry a different address and must
// be ignored.
func g743Request(remote string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/peer", nil)
	r.RemoteAddr = remote
	r.Header.Set("X-Forwarded-For", "192.0.2.99")
	r.Header.Set("Forwarded", "for=192.0.2.99")
	r.Header.Set("X-Real-IP", "192.0.2.99")
	return r
}

func TestG3Peer_IdentifyUsesRemoteAddrOnly(t *testing.T) {
	w := &g743Whois{peer: Peer{NodeID: "node-a", Tailnet: "tail-a", Tags: []string{"peer-tag"}}}
	ctx := context.WithValue(context.Background(), g743CtxKey{}, "marker")
	p, err := Identify(ctx, g743Request("192.0.2.10:4321"), w)
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if p.NodeID != "node-a" || p.Tailnet != "tail-a" || len(p.Tags) != 1 || p.Tags[0] != "peer-tag" {
		t.Fatalf("peer = %+v, want node-a/tail-a with one tag", p)
	}
	if w.gotAddr != "192.0.2.10:4321" {
		t.Fatalf("lookup address = %q, want the request RemoteAddr only", w.gotAddr)
	}
	if w.calls != 1 {
		t.Fatalf("lookup calls = %d, want 1", w.calls)
	}
	if got, _ := w.gotCtx.Value(g743CtxKey{}).(string); got != "marker" {
		t.Fatalf("context not passed to the resolver: %v", w.gotCtx)
	}
}

func TestG3Peer_IdentifyRefusesUnknownCallers(t *testing.T) {
	emptyAddr := g743Request("192.0.2.10:4321")
	emptyAddr.RemoteAddr = ""
	cases := []struct {
		name string
		req  *http.Request
		w    Whois
	}{
		{"nil request", nil, &g743Whois{peer: Peer{NodeID: "node-a"}}},
		{"nil whois", g743Request("192.0.2.10:4321"), nil},
		{"empty remote addr", emptyAddr, &g743Whois{peer: Peer{NodeID: "node-a"}}},
		{"lookup error", g743Request("192.0.2.10:4321"), &g743Whois{err: errors.New("no binding")}},
		{"empty node id", g743Request("192.0.2.10:4321"), &g743Whois{peer: Peer{Tailnet: "tail-a"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Identify(context.Background(), tc.req, tc.w)
			if !errors.Is(err, ErrUnknownPeer) {
				t.Fatalf("err = %v, want ErrUnknownPeer", err)
			}
			if err.Error() != "unknown peer" {
				t.Fatalf("error text = %q, want %q", err.Error(), "unknown peer")
			}
			if p.NodeID != "" || p.Tailnet != "" || len(p.Tags) != 0 {
				t.Fatalf("peer = %+v, want the zero Peer", p)
			}
		})
	}
}

func TestG3Peer_UnboundMark(t *testing.T) {
	if UnboundAllowed(nil) {
		t.Fatal("nil context reports unbound allowed")
	}
	if UnboundAllowed(context.Background()) {
		t.Fatal("plain context reports unbound allowed")
	}
	other := context.WithValue(context.Background(), g743CtxKey{}, true)
	if UnboundAllowed(other) {
		t.Fatal("an unrelated context value reports unbound allowed")
	}
	if !UnboundAllowed(AllowUnbound(context.Background())) {
		t.Fatal("AllowUnbound mark is not visible through UnboundAllowed")
	}
}

func TestG3Peer_PeerFromEmptyContext(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		got := PeerFrom(ctx)
		if got.NodeID != "" || got.Tailnet != "" || len(got.Tags) != 0 {
			t.Fatalf("PeerFrom = %+v, want the zero Peer", got)
		}
	}
}

func TestG3Peer_RequirePassesIdentifiedPeer(t *testing.T) {
	w := &g743Whois{peer: Peer{NodeID: "node-a", Tailnet: "tail-a"}}
	var seen Peer
	var seenRemote string
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		seen = PeerFrom(r.Context())
		seenRemote = r.RemoteAddr
		rw.WriteHeader(http.StatusOK)
	})
	rw := httptest.NewRecorder()
	Require(w, nil, next).ServeHTTP(rw, g743Request("192.0.2.10:4321"))
	if rw.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rw.Code)
	}
	if seen.NodeID != "node-a" || seen.Tailnet != "tail-a" {
		t.Fatalf("peer in context = %+v, want node-a/tail-a", seen)
	}
	if seenRemote != "192.0.2.10:4321" {
		t.Fatalf("remote addr seen by next = %q", seenRemote)
	}
	if w.gotAddr != "192.0.2.10:4321" {
		t.Fatalf("lookup address = %q, forwarded headers must be ignored", w.gotAddr)
	}
}

func TestG3Peer_RequireForbiddenWhenIdentityFails(t *testing.T) {
	w := &g743Whois{err: errors.New("no binding")}
	called := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { called = true })
	rw := httptest.NewRecorder()
	Require(w, nil, next).ServeHTTP(rw, g743Request("192.0.2.10:4321"))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rw.Code)
	}
	if !strings.Contains(rw.Body.String(), "forbidden") {
		t.Fatalf("body = %q, want it to mention forbidden", rw.Body.String())
	}
	if called {
		t.Fatal("next ran despite the identity refusal")
	}
}

func TestG3Peer_RequireRateLimitsPerPeer(t *testing.T) {
	w := &g743Whois{peer: Peer{NodeID: "node-a"}}
	now := int64(1000)
	b := NewBucket(1, 1, func() int64 { return now })
	calls := 0
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls++
		rw.WriteHeader(http.StatusOK)
	})
	h := Require(w, b, next)

	rw1 := httptest.NewRecorder()
	h.ServeHTTP(rw1, g743Request("192.0.2.10:4321"))
	if rw1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rw1.Code)
	}

	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, g743Request("192.0.2.10:4321"))
	if rw2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rw2.Code)
	}
	if got := rw2.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	if !strings.Contains(rw2.Body.String(), "rate limited") {
		t.Fatalf("body = %q, want it to mention rate limiting", rw2.Body.String())
	}
	if calls != 1 {
		t.Fatalf("next calls = %d, want 1", calls)
	}
}

func TestG3Peer_RequireNilNextIsNotFound(t *testing.T) {
	w := &g743Whois{peer: Peer{NodeID: "node-a"}}
	rw := httptest.NewRecorder()
	Require(w, nil, nil).ServeHTTP(rw, g743Request("192.0.2.10:4321"))
	if rw.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rw.Code)
	}
}

func TestG3Peer_BucketRefillsFromInjectedClock(t *testing.T) {
	now := int64(0)
	b := NewBucket(1, 1, func() int64 { return now })
	if !b.Allow("node-a") {
		t.Fatal("first Allow for node-a = false, want true")
	}
	if b.Allow("node-a") {
		t.Fatal("second Allow for node-a = true, want false before the clock moves")
	}
	if !b.Allow("node-b") {
		t.Fatal("Allow for node-b = false, want true: the bucket is per key")
	}
	now = 10_000_000
	if !b.Allow("node-a") {
		t.Fatal("Allow for node-a = false after the clock advanced, want true")
	}
}

func TestG3Peer_FailureDelayGrowsAndResets(t *testing.T) {
	d := NewFailureDelay()
	other := d.Delay("node-b")
	d.Record("node-a")
	first := d.Delay("node-a")
	if first <= 0 {
		t.Fatalf("delay after one failure = %v, want a positive backoff", first)
	}
	if got := d.Delay("node-b"); got != other {
		t.Fatalf("delay for the untouched key = %v, want %v", got, other)
	}
	d.Record("node-a")
	second := d.Delay("node-a")
	if second < first {
		t.Fatalf("delay shrank after a second failure: %v then %v", first, second)
	}
	d.Reset("node-a")
	if got := d.Delay("node-a"); got != 0 {
		t.Fatalf("delay after Reset = %v, want 0", got)
	}
}

func TestG3Peer_FailureDelayWaitSleepsCurrentDelay(t *testing.T) {
	d := NewFailureDelay()
	d.Record("node-a")
	want := d.Delay("node-a")
	var got []time.Duration
	d.Wait("node-a", func(dd time.Duration) { got = append(got, dd) })
	if len(got) != 1 {
		t.Fatalf("sleeper calls = %d, want 1", len(got))
	}
	if got[0] != want {
		t.Fatalf("slept %v, want the current delay %v", got[0], want)
	}
}
