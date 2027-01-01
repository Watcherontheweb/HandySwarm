package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/store"
)

type fakeWhois struct {
	mu    sync.Mutex
	table map[string]Peer
	err   error
	calls int
}

func (f *fakeWhois) Whois(addr string) (Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return Peer{}, f.err
	}
	p, ok := f.table[addr]
	if !ok {
		return Peer{}, errors.New("no node")
	}
	return p, nil
}

// peerServer serves behind w with the mirror as the device directory; bind maps tailnet id -> device node id.
func peerServer(t *testing.T, w Whois, bind map[string]string) *Server {
	t.Helper()
	e := newEnv(t, func(o *Options) { o.Whois = w })
	for tn, node := range bind {
		bindTailnet(t, e.db, tn, node, "active")
	}
	e.srv.opt.Devices = e.db
	return e.srv
}

// bindTailnet puts one device row into the mirror with its tailnet id.
func bindTailnet(t *testing.T, st *store.SQLite, tailnetID, node, status string) {
	t.Helper()
	if err := st.Exec("INSERT OR REPLACE INTO devices(node_id, tier, status, tailnet_id) VALUES (?, 'personal', ?, ?)", node, status, tailnetID); err != nil {
		t.Fatal(err)
	}
}

// On the Unix-socket listener a request whose whois fails (or names no node) is refused with 403 and never reaches
// the handler; a resolved peer is put in the request context.
func TestPeerIdentity_WhoisFailureRefused(t *testing.T) {
	f := &fakeWhois{table: map[string]Peer{"100.64.0.1": {NodeID: "nTEST1CNTRL", User: "member"}}}
	srv := peerServer(t, f, map[string]string{"nTEST1CNTRL": "node-1"})
	var reached bool
	h := srv.PeerIdentity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		p, ok := peerFrom(r)
		if !ok || p.NodeID != "node-1" || p.Tailnet != "nTEST1CNTRL" || p.User != "member" {
			t.Errorf("peer in context = %+v ok=%v", p, ok)
		}
		w.WriteHeader(200)
	}))
	for _, hdr := range []string{"", "192.0.2.9", "100.64.0.9, 100.64.0.1"} {
		reached = false
		r := httptest.NewRequest("GET", "/api/auth/session", nil)
		if hdr != "" {
			r.Header.Set("X-Forwarded-For", hdr)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		if rr.Code != 403 || reached {
			t.Fatalf("X-Forwarded-For %q: status %d reached=%v", hdr, rr.Code, reached)
		}
	}
	r := httptest.NewRequest("GET", "/api/auth/session", nil)
	r.Header.Set("X-Forwarded-For", "100.64.0.1:41234")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != 200 || !reached {
		t.Fatalf("resolved peer: status %d reached=%v", rr.Code, reached)
	}
	// a whois outage refuses everything
	f.err = errors.New("daemon down")
	r.Header.Set("X-Forwarded-For", "100.64.0.1")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != 403 {
		t.Fatalf("whois outage: status %d", rr.Code)
	}
}

// On a TCP listener all forwarded headers are ignored: the peer is never resolved and RemoteAddr is used.
func TestPeerIdentity_TCPIgnoresForwarded(t *testing.T) {
	f := &fakeWhois{table: map[string]Peer{"100.64.0.1": {NodeID: "nTEST1CNTRL"}}}
	srv := peerServer(t, f, nil)
	r := httptest.NewRequest("GET", "/api/auth/session", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "100.64.0.1")
	if _, ok := peerFrom(r); ok {
		t.Fatal("TCP request resolved a peer")
	}
	if got := clientIP(r); got != "127.0.0.1" {
		t.Fatalf("clientIP = %q", got)
	}
	if got := srv.limitKey(r, "owner"); !strings.Contains(got, "ip:127.0.0.1") {
		t.Fatalf("limit key = %q, want the remote address", got)
	}
	if f.calls != 0 {
		t.Fatalf("whois called %d times on a TCP listener", f.calls)
	}
}

// Limit keys separate two tailnet nodes using the same username, and repeated failures from one node never
// hard-block another node: the other node's first attempt is allowed.
func TestLimitsSeparateNodesSameUsername(t *testing.T) {
	now := time.Now()
	srv := New(Options{Now: func() time.Time { return now }, Logf: func(string, ...any) {}})
	defer srv.Close()
	mk := func(node string) *http.Request {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		return withPeer(r, Peer{NodeID: node})
	}
	ka := srv.limitKey(mk("node-a"), "owner")
	kb := srv.limitKey(mk("node-b"), "owner")
	if ka == kb {
		t.Fatal("two nodes share a limit key")
	}
	if !strings.Contains(ka, "node:node-a") || !strings.Contains(ka, "account:owner") {
		t.Fatalf("key %q lacks node or account", ka)
	}
	// node-a burns its login budget and accumulates failures
	for i := 0; i < 20; i++ {
		srv.limits.login.Allow(ka)
		srv.limits.account.Fail(ka)
	}
	if srv.limits.account.Delay(ka) <= 0 {
		t.Fatal("node-a has no delay after failures")
	}
	if srv.limits.account.Delay(kb) != 0 {
		t.Fatal("node-b inherits node-a's delay")
	}
	if ok, _ := srv.limits.login.Allow(kb); !ok {
		t.Fatal("node-b is blocked by node-a's failures")
	}
	// and the delay is bounded, never a hard block
	now = now.Add(10 * time.Second)
	if srv.limits.account.Delay(ka) != 0 {
		t.Fatal("delay never expires")
	}
}
