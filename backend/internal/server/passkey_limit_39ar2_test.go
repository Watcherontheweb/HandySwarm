package server

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"
)

// G2-39aR2 (M4): passkeyStart is limited per device. The limit counts events and refills by the injected clock; it only
// refuses, it never grants. Memory is bounded.

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

func TestG239aR2_StartIsLimitedPerDeviceAndRefillsByTheClock(t *testing.T) {
	p := newPKEnv(t, true, nil)
	start := func(addr string) pkResp {
		return p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": "personal"}, pkReq{addr: addr})
	}
	for i := 0; i < startBurst; i++ {
		if r := start(pkAddr); r.status != http.StatusOK {
			t.Fatalf("start %d: %d %s", i, r.status, r.body)
		}
	}
	r := start(pkAddr)
	if r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" {
		t.Fatalf("over the burst: %d %v", r.status, r.header)
	}
	if n := p.openCount(); n != startBurst {
		t.Fatalf("the node opened %d sign-ins, want %d (a refused start must not reach it)", n, startBurst)
	}
	if r := start(pkAddrOther); r.status != http.StatusOK {
		t.Fatalf("another device is limited by this one: %d", r.status)
	}
	p.advance(startRefill)
	if r := start(pkAddr); r.status != http.StatusOK {
		t.Fatalf("after one refill period: %d", r.status)
	}
	if r := start(pkAddr); r.status != http.StatusTooManyRequests {
		t.Fatalf("one token only: %d", r.status)
	}
}

func TestG239aR2_LimiterIsBoundedAndNeverGrantsPower(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	l := newStartLimiter(clk, 2, time.Minute, 4)
	for _, k := range []string{"a", "b", "c", "d"} {
		if ok, _ := l.allow(k); !ok {
			t.Fatalf("%s refused", k)
		}
	}
	if l.size() != 4 {
		t.Fatalf("size %d", l.size())
	}
	// full of devices that spent a token: a fifth is refused rather than evicting one (which would hand it a fresh budget)
	if ok, wait := l.allow("e"); ok || wait <= 0 {
		t.Fatalf("a new key on a full table: %v %v", ok, wait)
	}
	if l.size() != 4 {
		t.Fatalf("size grew to %d", l.size())
	}
	// once the buckets have refilled they hold nothing worth keeping: they are swept and the new key fits
	clk.t = clk.t.Add(2 * time.Minute)
	if ok, _ := l.allow("e"); !ok {
		t.Fatal("a refilled table still refuses a new key")
	}
	if l.size() > 4 {
		t.Fatalf("size %d", l.size())
	}
	// spending: burst 2, one per minute
	l2 := newStartLimiter(clk, 2, time.Minute, 4)
	l2.allow("x")
	l2.allow("x")
	if ok, wait := l2.allow("x"); ok || wait != time.Minute {
		t.Fatalf("third: %v %v", ok, wait)
	}
	clk.t = clk.t.Add(30 * time.Second)
	if ok, wait := l2.allow("x"); ok || wait != 30*time.Second {
		t.Fatalf("half a period: %v %v", ok, wait)
	}
	clk.t = clk.t.Add(30 * time.Second)
	if ok, _ := l2.allow("x"); !ok {
		t.Fatal("a full period gives one token")
	}
	// the clock going backwards never adds tokens
	clk.t = clk.t.Add(-time.Hour)
	if ok, _ := l2.allow("x"); ok {
		t.Fatal("a backwards clock granted a token")
	}
}
