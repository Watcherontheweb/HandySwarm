package nodelink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
)

const testHousehold = "household-1"

// loopbackHost is the host part of every loopback address the tests use. The
// whois fake keys on it, because the server sees the caller's remote address,
// not the listener's.
const loopbackHost = "127.0.0.1"

type testNode struct {
	id       string
	tailnet  string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	status   string
	noDevice bool
}

func newTestNode(t *testing.T, id, tailnet string) *testNode {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("node key: %v", err)
	}
	return &testNode{id: id, tailnet: tailnet, priv: priv, pub: pub}
}

// state folds the enrol records of the given nodes into a state.
func state(t *testing.T, nodes ...*testNode) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Household = testHousehold
	for _, n := range nodes {
		key := hex.EncodeToString(n.pub)
		st.Nodes[n.id] = &fold.Node{
			Key:        key,
			Tier:       fold.TierTrusted,
			EnrolledBy: "owner-1",
			Status:     n.status,
		}
		if n.noDevice {
			continue
		}
		st.Devices[n.id+"-device"] = &fold.Device{
			ID:        n.id + "-device",
			Node:      key,
			Tier:      fold.TierTrusted,
			Status:    "active",
			TailnetID: n.tailnet,
		}
	}
	return st
}

func pinMap(st *fold.State) func() map[string]Pin {
	return func() map[string]Pin { return Pins(st) }
}

type fakeWhois map[string]string

func (f fakeWhois) Lookup(_ context.Context, remoteAddr string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	id, ok := f[host]
	if !ok {
		return "", errors.New("whois: unknown peer")
	}
	return id, nil
}

// countingWhois records how often it was asked.
type countingWhois struct {
	inner fakeWhois
	calls int
}

func (w *countingWhois) Lookup(ctx context.Context, remoteAddr string) (string, error) {
	w.calls++
	return w.inner.Lookup(ctx, remoteAddr)
}

// loopbackServer runs h on a loopback listener.
func loopbackServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/sync", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	return resp
}

func mustServer(t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	return s
}

// handshake runs the full challenge against srv as node caller and returns the
// final response. st must pin both the caller and the server node.
func handshake(t *testing.T, srv *httptest.Server, caller *testNode, st *fold.State, serverNode string) *http.Response {
	t.Helper()
	rt, err := NewRoundTripper(ClientConfig{
		Household: testHousehold,
		Node:      caller.id,
		Key:       caller.priv,
		Server:    serverNode,
		Pins:      pinMap(st),
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("round tripper: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/sync", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	return resp
}

func TestG3NodeLink_PinnedPeerAccepted(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := fakeWhois{}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who[loopbackHost] = a.tailnet
	resp := handshake(t, srv, a, st, "node-b")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if reached != 1 {
		t.Fatalf("next handler reached %d times, want 1", reached)
	}
}

func TestG3NodeLink_UnpinnedRefused(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := fakeWhois{}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who[loopbackHost] = a.tailnet
	resp := get(t, srv, map[string]string{HeaderNode: "node-c"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if reached != 0 {
		t.Fatalf("next handler reached %d times, want 0", reached)
	}
}

func TestG3NodeLink_WhoisMismatchRefused(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := fakeWhois{}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who[loopbackHost] = "tail-someone-else"
	resp := get(t, srv, map[string]string{HeaderNode: "node-a"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if reached != 0 {
		t.Fatalf("next handler reached %d times, want 0", reached)
	}
}

func TestG3NodeLink_RetiredNodeRefused(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	retired := newTestNode(t, "node-c", "tail-c")
	retired.status = fold.NodeRetired
	st := state(t, a, b, retired)
	if _, ok := PinFor(Pins(st), "node-c"); ok {
		t.Fatal("a retired node must have no pin")
	}
	who := fakeWhois{}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who[loopbackHost] = retired.tailnet
	resp := get(t, srv, map[string]string{HeaderNode: "node-c"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if reached != 0 {
		t.Fatalf("next handler reached %d times, want 0", reached)
	}
}

func TestG3NodeLink_ForwardedHeaderIgnored(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := fakeWhois{}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who[loopbackHost] = a.tailnet
	// A full handshake as node-a, but with forwarded headers that claim a
	// different source. The listener ignores them: the caller is node-a.
	rt, err := NewRoundTripper(ClientConfig{
		Household: testHousehold,
		Node:      a.id,
		Key:       a.priv,
		Server:    "node-b",
		Pins:      pinMap(st),
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("round tripper: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/sync", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.99")
	req.Header.Set("X-Forwarded-Host", "node-c.example")
	req.Header.Set("Forwarded", "for=192.0.2.99")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if reached != 1 {
		t.Fatalf("next handler reached %d times, want 1", reached)
	}
}

func TestG3NodeLink_BucketBeforeVerify(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := &countingWhois{inner: fakeWhois{}}
	var reached int
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       b.priv,
		Pins:      pinMap(st),
		Whois:     who,
		// A bucket that never refills: a frozen clock keeps the second request
		// over the limit without any sleep or wall-clock read.
		Bucket: peer.NewBucket(1, 1, func() int64 { return 0 }),
		Next:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }),
	}))
	who.inner[loopbackHost] = a.tailnet
	first := get(t, srv, map[string]string{HeaderNode: "node-a"})
	_, _ = io.Copy(io.Discard, first.Body)
	_ = first.Body.Close()
	second := get(t, srv, map[string]string{HeaderNode: "node-a"})
	_, _ = io.Copy(io.Discard, second.Body)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", second.StatusCode)
	}
	if who.calls != 1 {
		t.Fatalf("whois called %d times, want 1: the bucket must be spent before any expensive check", who.calls)
	}
	if reached != 0 {
		t.Fatalf("next handler reached %d times, want 0", reached)
	}
}

func TestG3NodeLink_ServerPinnedByClient(t *testing.T) {
	a := newTestNode(t, "node-a", "tail-a")
	b := newTestNode(t, "node-b", "tail-b")
	impostor := newTestNode(t, "node-b", "tail-b")
	st := state(t, a, b)
	who := fakeWhois{}
	srv := loopbackServer(t, mustServer(t, ServerConfig{
		Household: testHousehold,
		Node:      "node-b",
		Key:       impostor.priv,
		Pins:      pinMap(st),
		Whois:     who,
		Next:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
	}))
	who[loopbackHost] = a.tailnet
	rt, err := NewRoundTripper(ClientConfig{
		Household: testHousehold,
		Node:      "node-a",
		Key:       a.priv,
		Server:    "node-b",
		Pins:      pinMap(st),
		Transport: srv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("round tripper: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/sync", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrBadProof) {
		t.Fatalf("err = %v, want %v", err, ErrBadProof)
	}
}

func TestG3NodeLink_NoWallClockSource(t *testing.T) {
	for _, name := range []string{"link.go", "pin.go"} {
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick"} {
			if strings.Contains(string(raw), bad) {
				t.Fatalf("%s mentions %s", name, bad)
			}
		}
	}
}
func TestPinFor_MatchesCanonicalNodeID(t *testing.T) {
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hexA := hex.EncodeToString(pubA)
	hexB := hex.EncodeToString(pubB)
	idA := keystore.NodeID(pubA)
	idB := keystore.NodeID(pubB)

	st := fold.NewState()
	st.Household = "hh-canon"
	st.Nodes[hexA] = &fold.Node{Key: hexA}
	st.Nodes[hexB] = &fold.Node{Key: hexB}
	st.Devices["dev-a"] = &fold.Device{ID: "dev-a", Node: hexA, TailnetID: "ts-a", Status: "active"}
	st.Devices["dev-b"] = &fold.Device{ID: "dev-b", Node: hexB, TailnetID: "ts-b", Status: "active"}

	pins := Pins(st)
	if _, ok := PinFor(pins, hexB); !ok {
		t.Fatal("PinFor missed exact 64-hex key")
	}
	if p, ok := PinFor(pins, idB); !ok || !p.Key.Equal(pubB) || p.TailnetID != "ts-b" {
		t.Fatalf("PinFor missed canonical keystore.NodeID: ok=%v pin=%+v", ok, p)
	}
	if _, ok := PinFor(pins, ""); ok {
		t.Fatal("PinFor matched empty node id")
	}

	// End-to-end mutual-auth handshake where both sides present canonical short NodeIDs
	// while fold.State.Nodes is keyed by 64-hex Ed25519 public keys.
	var reached bool
	srv, err := NewServer(ServerConfig{
		Household: st.Household,
		Node:      idB,
		Key:       privB,
		Pins:      func() map[string]Pin { return Pins(st) },
		Whois:     fakeWhois{"127.0.0.1": "ts-a", "::1": "ts-a"},
		Next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	rt, err := NewRoundTripper(ClientConfig{
		Household: st.Household,
		Node:      idA,
		Key:       privA,
		Server:    idB,
		Pins:      func() map[string]Pin { return Pins(st) },
		Transport: ts.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: rt}).Get(ts.URL + "/sync/v1/node/status")
	if err != nil {
		t.Fatalf("handshake with canonical NodeIDs failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !reached {
		t.Fatalf("status=%d reached=%v, want 200 and reached=true", resp.StatusCode, reached)
	}
}
