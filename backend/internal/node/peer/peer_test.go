package peer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type recordingWhois struct {
	mu     sync.Mutex
	asked  []string
	peer   Peer
	err    error
	called bool
}

func (w *recordingWhois) Lookup(ctx context.Context, remoteAddr string) (Peer, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.called = true
	w.asked = append(w.asked, remoteAddr)
	if w.err != nil {
		return Peer{}, w.err
	}
	return w.peer, nil
}

func (w *recordingWhois) requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.asked))
	copy(out, w.asked)
	return out
}

func TestG2Peer_ForwardedHeadersHaveNoEffect(t *testing.T) {
	w := &recordingWhois{peer: Peer{NodeID: "owner-1"}}
	r := &http.Request{
		RemoteAddr: "node-a.example:5000",
		Header:     make(http.Header),
	}
	r.Header.Set("X-Forwarded-For", "node-b.example:6000")
	r.Header.Set("Forwarded", "for=node-c.example")
	r.Header.Set("X-Real-IP", "node-d.example")

	got, err := Identify(context.Background(), r, w)
	if err != nil {
		t.Fatalf("Identify returned error: %v", err)
	}
	if got.NodeID != "owner-1" {
		t.Fatalf("NodeID = %q, want owner-1", got.NodeID)
	}
	asked := w.requests()
	if len(asked) != 1 || asked[0] != "node-a.example:5000" {
		t.Fatalf("Whois asked for %v, want [node-a.example:5000]", asked)
	}
}

func TestG2Peer_WhoisFailureRefusedWith403(t *testing.T) {
	w := &recordingWhois{err: errors.New("lookup failed")}
	nextCalled := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		nextCalled = true
		rw.WriteHeader(http.StatusOK)
	})
	h := Require(w, NewBucket(1, 1, func() int64 { return 1000 }), next)

	rw := httptest.NewRecorder()
	r := &http.Request{RemoteAddr: "node-a.example:5000", Header: make(http.Header)}
	h.ServeHTTP(rw, r)

	if nextCalled {
		t.Fatal("next handler ran after whois failure")
	}
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rw.Code)
	}
}

func TestG2Peer_EmptyNodeRefusedWith403(t *testing.T) {
	w := &recordingWhois{peer: Peer{NodeID: ""}}
	nextCalled := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		nextCalled = true
		rw.WriteHeader(http.StatusOK)
	})
	h := Require(w, NewBucket(1, 1, func() int64 { return 1000 }), next)

	rw := httptest.NewRecorder()
	r := &http.Request{RemoteAddr: "node-a.example:5000", Header: make(http.Header)}
	h.ServeHTTP(rw, r)

	if nextCalled {
		t.Fatal("next handler ran after empty node")
	}
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rw.Code)
	}
}

func TestG2Peer_BucketRefillsWithInjectedClock(t *testing.T) {
	now := int64(1000)
	b := NewBucket(1, 1, func() int64 { return now })

	if !b.Allow("owner-1") {
		t.Fatal("first Allow = false, want true")
	}
	if b.Allow("owner-1") {
		t.Fatal("second Allow = true, want false")
	}
	now = 1999
	if b.Allow("owner-1") {
		t.Fatal("Allow before refill = true, want false")
	}
	now = 2000
	if !b.Allow("owner-1") {
		t.Fatal("Allow after refill = false, want true")
	}
}

func TestG2Peer_BucketKeysIndependent(t *testing.T) {
	now := int64(1000)
	b := NewBucket(1, 1, func() int64 { return now })

	if !b.Allow("owner-1") {
		t.Fatal("owner-1 first Allow = false, want true")
	}
	if !b.Allow("agent-1") {
		t.Fatal("agent-1 first Allow = false, want true")
	}
	if b.Allow("owner-1") {
		t.Fatal("owner-1 second Allow = true, want false")
	}
	if b.Allow("agent-1") {
		t.Fatal("agent-1 second Allow = true, want false")
	}
	now = 2000
	if !b.Allow("owner-1") {
		t.Fatal("owner-1 after refill = false, want true")
	}
	if !b.Allow("agent-1") {
		t.Fatal("agent-1 after refill = false, want true")
	}
}

func TestG2Peer_BucketBound10000Keys(t *testing.T) {
	b := NewBucket(1, 1, func() int64 { return 1000 })
	for i := 0; i < 10001; i++ {
		b.Allow(fmt.Sprintf("peer-%d", i))
	}
	b.mu.Lock()
	n := len(b.items)
	b.mu.Unlock()
	if n > 10000 {
		t.Fatalf("tracked keys = %d, want <= 10000", n)
	}
}

func TestG2Peer_FailureDelayValuesBounded(t *testing.T) {
	d := NewFailureDelay()
	prev := time.Duration(0)
	for n := 1; n <= 60; n++ {
		d.Record("owner-1")
		got := d.Delay("owner-1")
		var want time.Duration
		if n >= 5 {
			want = 4000 * time.Millisecond
		} else {
			want = 250 * time.Millisecond << (n - 1)
		}
		if got != want {
			t.Fatalf("Delay after %d failures = %v, want %v", n, got, want)
		}
		if got > 4000*time.Millisecond {
			t.Fatalf("Delay after %d failures = %v, exceeds 4000 ms", n, got)
		}
		if got < prev {
			t.Fatalf("Delay decreased at failure %d: %v < %v", n, got, prev)
		}
		prev = got
	}
	d.Reset("owner-1")
	if got := d.Delay("owner-1"); got != 0 {
		t.Fatalf("Delay after Reset = %v, want 0", got)
	}
}

func TestG2Peer_FailureDelayNeverRefuses(t *testing.T) {
	d := NewFailureDelay()
	slept := 0
	sleep := func(dur time.Duration) {
		slept++
		if dur > 4000*time.Millisecond {
			t.Fatalf("slept %v, exceeds 4000 ms", dur)
		}
	}
	for i := 0; i < 1000; i++ {
		d.Record("owner-1")
		d.Wait("owner-1", sleep)
	}
	if slept != 1000 {
		t.Fatalf("sleeper calls = %d, want 1000", slept)
	}
}

func TestG2Peer_MiddlewareBucketBeforeHandler(t *testing.T) {
	w := &recordingWhois{peer: Peer{NodeID: "owner-1"}}
	now := int64(1000)
	b := NewBucket(1, 1, func() int64 { return now })
	nextCalls := 0
	var gotPeer Peer
	next := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		nextCalls++
		gotPeer = PeerFrom(r.Context())
		rw.WriteHeader(http.StatusOK)
	})
	h := Require(w, b, next)

	r1 := &http.Request{RemoteAddr: "node-a.example:5000", Header: make(http.Header)}
	rw1 := httptest.NewRecorder()
	h.ServeHTTP(rw1, r1)
	if nextCalls != 1 {
		t.Fatalf("next calls after first request = %d, want 1", nextCalls)
	}
	if gotPeer.NodeID != "owner-1" {
		t.Fatalf("PeerFrom NodeID = %q, want owner-1", gotPeer.NodeID)
	}

	r2 := &http.Request{RemoteAddr: "node-a.example:5000", Header: make(http.Header)}
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, r2)
	if nextCalls != 1 {
		t.Fatalf("next calls after second request = %d, want 1", nextCalls)
	}
	if rw2.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rw2.Code)
	}
	if got := rw2.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
}
